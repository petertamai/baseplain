"""
Variable trace mode for TypeScript/TSX codebases.

Follows a variable/identifier through the codebase: where it's defined,
imported, assigned, passed as parameter, returned, and used in calls.
Produces an ordered chain of locations showing the data flow.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set, Tuple
import sys

import re

from .symbol_table import (
    SymbolTable, ExportedSymbol, ImportedSymbol,
    extract_references, reparse_file,
)


def trace_variable(
    variable_name: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    max_depth: int = 10,
    source_file: Optional[str] = None,
) -> Dict:
    """Trace a variable through the codebase.

    Finds all locations where the variable is defined, imported, assigned,
    used as a parameter, returned, or called across files.

    If variable_name is not found as an export AND source_file is provided,
    falls back to local function/variable search within that file.

    Returns:
        {
            'variable': str,
            'flow_chain': [step_dict],
            'total_files': int,
        }
    """
    steps = []
    seen_locations = set()  # (file, line) to avoid duplicates

    def add_step(file_path: str, line: int, flow_type: str,
                 code: str, detail: str = ''):
        key = (file_path, line)
        if key in seen_locations:
            return
        seen_locations.add(key)
        rel_path = str(Path(file_path).relative_to(scan_root))
        steps.append({
            'file': rel_path,
            'abs_file': file_path,
            'line': line,
            'flow_type': flow_type,
            'code': code.strip() if code else '',
            'detail': detail,
        })

    # 1. Find definitions: files that export this name
    #    Also resolve aliases: if tracing "myFoo" which is an alias for "foo",
    #    find the original export "foo" too.
    export_symbols = symbol_table.find_exports_by_name(variable_name)

    # Reverse alias lookup: if variable_name is a local alias, find the original
    original_names = {variable_name}
    for file_path, imports in symbol_table.imports.items():
        for imp in imports:
            if imp.local_name == variable_name and imp.original_name != variable_name:
                original_names.add(imp.original_name)
                # Also find exports under the original name
                for sym in symbol_table.find_exports_by_name(imp.original_name):
                    if sym not in export_symbols:
                        export_symbols.append(sym)
            elif imp.original_name == variable_name and imp.local_name != variable_name:
                original_names.add(imp.local_name)

    # Re-export alias lookup: if "bar" is re-exported as `export { foo as bar }`,
    # trace back to the original "foo" in the source file
    for file_path, exports in symbol_table.exports.items():
        for exp in exports:
            if exp.kind == 're-export' and exp.name == variable_name and exp.re_export_source:
                # This file re-exports something AS variable_name
                # Find what original name it maps to in the source
                for imp in symbol_table.imports.get(file_path, []):
                    if imp.source_specifier == exp.re_export_source:
                        original_names.add(imp.original_name)
                        for orig_sym in symbol_table.find_exports_by_name(imp.original_name):
                            if orig_sym not in export_symbols:
                                export_symbols.append(orig_sym)

    for sym in export_symbols:
        detail = f"{sym.kind}"
        if sym.params:
            detail += f"({', '.join(sym.params)})"
        if sym.return_type:
            detail += f" → {sym.return_type}"
        add_step(sym.file, sym.line, 'EXPORT', f"export {sym.kind} {sym.name}", detail)

        # If the export is a function, scan its body for serialization boundaries
        if sym.kind == 'function':
            _scan_function_body_serialization(sym.file, sym.name, add_step)

    # 1b. Fallback: if no exports found, search for local function definition
    if not export_symbols:
        local_file = source_file
        if not local_file:
            # Auto-discover: grep all parsed files for the function name
            local_file = _find_local_definition_file(
                variable_name, symbol_table, scan_root,
            )
        if local_file:
            return _trace_local_variable(
                variable_name, local_file, symbol_table, scan_root,
                add_step, steps, seen_locations,
            )

    # 2. Find all files that import this name (directly or via alias)
    import_files = set()
    for file_path, imports in symbol_table.imports.items():
        for imp in imports:
            if imp.original_name in original_names or imp.local_name in original_names:
                add_step(file_path, imp.line, 'IMPORT',
                         f"import {{ {imp.original_name} }} from '{imp.source_specifier}'",
                         f"as {imp.local_name}" if imp.local_name != imp.original_name else '')
                import_files.add(file_path)

    # 3. For each file that imports or exports this name, find all references
    files_to_scan = set()

    # Files that export it
    for sym in export_symbols:
        files_to_scan.add(sym.file)

    # Files that import it
    files_to_scan.update(import_files)

    # Build the set of local names to search for in each file
    for file_path in files_to_scan:
        local_names = set(original_names)  # start with all known names

        # Check if the variable is imported under an alias
        for imp in symbol_table.imports.get(file_path, []):
            if imp.original_name in original_names:
                local_names.add(imp.local_name)
            if imp.local_name in original_names:
                local_names.add(imp.original_name)

        try:
            root_node, source_bytes = reparse_file(file_path)
            refs = extract_references(root_node, source_bytes, file_path, local_names)

            for ref in refs:
                flow_type = _map_context_to_flow(ref.context)
                detail = f"in {ref.parent_function}()" if ref.parent_function else ''
                add_step(ref.file, ref.line, flow_type, ref.code_snippet, detail)

            # Serialization boundary scan (text-based, lightweight)
            _scan_serialization_boundaries(
                file_path, local_names, scan_root, add_step,
            )
        except Exception as e:
            print(f"  ⚠ Trace scan failed for {Path(file_path).name}: {e}",
                  file=sys.stderr)

    # Scan .md template files for {{variable}} references
    _scan_template_files(variable_name, scan_root, add_step)

    # 4. Class-method fallback: if normal resolution (export/import/local) found
    #    nothing AND the name is a class method, surface `receiver.method()`
    #    call sites with a confidence tier. This is the only way to find methods
    #    that are only ever called via an instance (singletons, service objects).
    method_resolution = None
    if not steps and symbol_table.method_index is not None \
            and symbol_table.method_index.is_method(variable_name):
        from .method_index import find_method_call_sites
        mi = symbol_table.method_index
        sites = find_method_call_sites(variable_name, None, symbol_table, mi)

        for (cls, def_file, def_line) in mi.method_defs.get(variable_name, []):
            add_step(def_file, def_line, 'METHOD_DEF',
                     f"{cls}.{variable_name}() {{ ... }}", f"method of class {cls}")

        for s in sites:
            tag = {'confirmed': 'confirmed',
                   'likely': 'likely (single owner)',
                   'unverified': 'unverified receiver'}[s['confidence']]
            add_step(s['file'], s['line'], 'METHOD_CALL', s['code'],
                     f"{s['receiver']}.{variable_name}() — {tag}")

        owners = sorted(mi.method_owners.get(variable_name, set()))
        method_resolution = {
            'owners': owners,
            'confirmed': sum(1 for s in sites if s['confidence'] == 'confirmed'),
            'likely': sum(1 for s in sites if s['confidence'] == 'likely'),
            'unverified': sum(1 for s in sites if s['confidence'] == 'unverified'),
        }

    # Sort by: definitions first, then by file and line
    def sort_key(step):
        type_order = {
            'EXPORT': 0, 'METHOD_DEF': 0, 'IMPORT': 1, 'ASSIGNMENT': 2, 'PARAM': 3,
            'CALL': 4, 'METHOD_CALL': 4, 'RETURN': 5, 'SERIALIZE': 6, 'DESERIALIZE': 7,
            'TEMPLATE': 8, 'REFERENCE': 9,
        }
        return (type_order.get(step['flow_type'], 99), step['file'], step['line'])

    steps.sort(key=sort_key)

    # Count unique files
    unique_files = set(s['abs_file'] for s in steps)

    return {
        'variable': variable_name,
        'flow_chain': steps,
        'total_files': len(unique_files),
        'total_references': len(steps),
        'method_resolution': method_resolution,
    }


def _find_local_definition_file(variable_name: str, symbol_table: SymbolTable,
                                 scan_root: Path) -> Optional[str]:
    """Search parsed files for a local (non-exported) function/variable definition.

    Does a quick text scan of files in the symbol table for patterns like
    'function varName(' or 'const varName =', then verifies with AST.
    """
    from .call_graph import _find_function_node

    # Collect all known files from the symbol table
    all_files = set(symbol_table.exports.keys()) | set(symbol_table.imports.keys())

    # Quick text match patterns
    patterns = [
        f'function {variable_name}',
        f'const {variable_name}',
        f'let {variable_name}',
        f'var {variable_name}',
    ]

    for file_path in all_files:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Read first 2000 lines (local functions are usually near the top or mid-file)
                head = f.read(200_000)  # ~200KB cap
            if not any(p in head for p in patterns):
                continue
            # Verify with AST
            root_node, source_bytes = reparse_file(file_path)
            func_node = _find_function_node(root_node, source_bytes, variable_name)
            if func_node:
                return file_path
        except Exception:
            continue

    return None


def _trace_local_variable(variable_name: str, source_file: str,
                           symbol_table: SymbolTable, scan_root: Path,
                           add_step, steps: list, seen_locations: set) -> Dict:
    """Trace a local (non-exported) variable within its file.

    Falls back to AST search when the variable isn't in the export index.
    Finds the definition, all references within the file, and any imported
    functions it calls (showing the outgoing call chain).
    """
    from .call_graph import _find_function_node, _get_text

    try:
        root_node, source_bytes = reparse_file(source_file)
    except Exception as e:
        return {
            'variable': variable_name,
            'flow_chain': [],
            'total_files': 0,
            'total_references': 0,
            'error': f'Could not parse {source_file}: {e}',
        }

    source_lines = source_bytes.decode('utf8', errors='ignore').split('\n')

    def get_snippet(line_num):
        idx = line_num - 1
        return source_lines[idx].strip() if 0 <= idx < len(source_lines) else ''

    # Find the function/variable definition via AST
    func_node = _find_function_node(root_node, source_bytes, variable_name)
    if func_node:
        def_line = func_node.start_point[0] + 1
        add_step(source_file, def_line, 'LOCAL_DEF',
                 get_snippet(def_line), 'local function (not exported)')

        # Scan for serialization inside the function body
        _scan_function_body_serialization(source_file, variable_name, add_step)

    # Find all references to this name within the file
    refs = extract_references(root_node, source_bytes, source_file, {variable_name})
    for ref in refs:
        flow_type = _map_context_to_flow(ref.context)
        detail = f"in {ref.parent_function}()" if ref.parent_function else ''
        add_step(ref.file, ref.line, flow_type, ref.code_snippet, detail)

    # Also trace what this function CALLS (imported functions)
    # This shows the outgoing connections from the local function
    if func_node:
        _trace_local_outgoing_calls(
            func_node, source_bytes, source_file,
            symbol_table, scan_root, add_step,
        )

    # Serialization boundary scan
    _scan_serialization_boundaries(source_file, {variable_name}, scan_root, add_step)

    # Scan .md templates
    _scan_template_files(variable_name, scan_root, add_step)

    # Sort
    def sort_key(step):
        type_order = {
            'LOCAL_DEF': 0, 'EXPORT': 0, 'IMPORT': 1, 'ASSIGNMENT': 2,
            'PARAM': 3, 'CALL': 4, 'RETURN': 5, 'SERIALIZE': 6,
            'DESERIALIZE': 7, 'TEMPLATE': 8, 'CALLS_INTO': 9, 'REFERENCE': 10,
        }
        return (type_order.get(step['flow_type'], 99), step['file'], step['line'])

    steps.sort(key=sort_key)
    unique_files = set(s['abs_file'] for s in steps)

    return {
        'variable': variable_name,
        'flow_chain': steps,
        'total_files': len(unique_files),
        'total_references': len(steps),
    }


def _trace_local_outgoing_calls(func_node, source_bytes: bytes, source_file: str,
                                  symbol_table: SymbolTable, scan_root: Path,
                                  add_step):
    """For a local function, find what imported functions it calls.

    Shows: handleSend calls getCurrentUser (from lib/auth/utils.ts:132)
    """
    from .call_graph import _extract_calls_in_function, _get_text, _find_function_node

    func_name_node = None
    for child in func_node.children:
        if child.type == 'identifier':
            func_name_node = child
            break
    if func_name_node is None:
        # For arrow functions, check parent variable_declarator
        parent = func_node.parent
        if parent and parent.type == 'variable_declarator':
            for child in parent.children:
                if child.type == 'identifier':
                    func_name_node = child
                    break

    func_name = _get_text(func_name_node, source_bytes) if func_name_node else '<anonymous>'

    calls = _extract_calls_in_function(
        func_node.parent if func_node.parent and func_node.parent.type == 'variable_declarator'
        else func_node.parent or func_node,
        source_bytes, func_name,
    )

    seen_targets = set()
    for call_name, call_line, is_member, *_ in calls:
        resolve_name = call_name.split('.')[-1] if '.' in call_name else call_name

        # Try to resolve to an imported function
        for imp in symbol_table.imports.get(source_file, []):
            if imp.local_name == resolve_name and imp.resolved_file:
                target_key = (imp.resolved_file, imp.original_name)
                if target_key in seen_targets:
                    continue
                seen_targets.add(target_key)

                # Find the export's line number
                exp = symbol_table.find_export(imp.original_name, imp.resolved_file)
                exp_line = exp.line if exp else 0
                rel_target = str(Path(imp.resolved_file).relative_to(scan_root))

                add_step(source_file, call_line, 'CALLS_INTO',
                         f"{call_name}() → {rel_target}:{exp_line}",
                         f"{imp.original_name} from {imp.source_specifier}")
                break


def _map_context_to_flow(context: str) -> str:
    """Map reference context to flow type."""
    mapping = {
        'call': 'CALL',
        'assignment': 'ASSIGNMENT',
        'param': 'PARAM',
        'return': 'RETURN',
        'argument': 'ARGUMENT',
        'member_access': 'MEMBER',
        'type_annotation': 'TYPE',
        'jsx_prop': 'JSX',
        'spread': 'SPREAD',
        'reference': 'REFERENCE',
    }
    return mapping.get(context, 'REFERENCE')


def _scan_function_body_serialization(file_path: str, func_name: str, add_step):
    """Scan an exported function's body AST for JSON.stringify/JSON.parse calls.

    When tracing a function, serialization inside its body means data crosses
    a boundary. We flag the exact lines without matching argument names.
    """
    try:
        from .call_graph import _find_function_node, _get_text
        root_node, source_bytes = reparse_file(file_path)
        func_node = _find_function_node(root_node, source_bytes, func_name)
        if func_node is None:
            return

        source_lines = source_bytes.decode('utf8', errors='ignore').split('\n')

        def get_snippet(line_num):
            idx = line_num - 1
            return source_lines[idx].strip() if 0 <= idx < len(source_lines) else ''

        def visit(node):
            if node.type == 'call_expression' and node.children:
                callee = node.children[0]
                if callee.type == 'member_expression':
                    text = _get_text(callee, source_bytes)
                    line_num = node.start_point[0] + 1
                    if text == 'JSON.stringify':
                        add_step(file_path, line_num, 'SERIALIZE',
                                 get_snippet(line_num), f'inside {func_name}()')
                    elif text == 'JSON.parse':
                        add_step(file_path, line_num, 'DESERIALIZE',
                                 get_snippet(line_num), f'inside {func_name}()')
            for child in node.children:
                visit(child)

        visit(func_node)
    except Exception:
        pass


def _scan_serialization_boundaries(file_path: str, local_names: set,
                                    scan_root: Path, add_step):
    """Detect when a traced variable crosses a serialization boundary.

    Two-pass approach:
    1. Find variables that receive the traced value (assignment targets).
       e.g., `const config = createFieldConfig(...)` → 'config' is derived.
    2. Check if the traced names OR their derived names appear in
       JSON.stringify/JSON.parse calls or template literal interpolation.
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except Exception:
        return

    # Pass 1: collect derived variable names (assignment targets)
    # Patterns: const X = tracedName(...), let X = tracedName, X = tracedName(...)
    derived_names = set()
    for name in local_names:
        assign_pattern = re.compile(
            rf'(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?{re.escape(name)}\b'
        )
        # Also: destructuring like `const { x } = tracedName(...)`
        destruct_pattern = re.compile(
            rf'(?:const|let|var)\s+\{{\s*([^}}]+)\}}\s*=\s*(?:await\s+)?{re.escape(name)}\b'
        )
        for line in lines:
            m = assign_pattern.search(line)
            if m:
                derived_names.add(m.group(1))
            m = destruct_pattern.search(line)
            if m:
                for part in m.group(1).split(','):
                    varname = part.strip().split(':')[0].split('=')[0].strip()
                    if varname and varname.isidentifier():
                        derived_names.add(varname)

    # Pass 2: check traced names + derived names against serialization calls
    all_names = local_names | derived_names
    for name in all_names:
        escaped = re.escape(name)
        for i, line in enumerate(lines):
            if name not in line:
                continue
            line_num = i + 1
            stripped = line.strip()

            # Skip import/export lines
            if stripped.startswith('import ') or stripped.startswith('export '):
                continue

            # JSON.stringify containing the variable
            if 'JSON.stringify' in line:
                add_step(file_path, line_num, 'SERIALIZE',
                         stripped, 'via JSON.stringify')

            # JSON.parse near the variable
            elif 'JSON.parse' in line:
                add_step(file_path, line_num, 'DESERIALIZE',
                         stripped, 'via JSON.parse')

            # Template literal interpolation: ${variable}
            elif re.search(rf'\$\{{[^}}]*{escaped}[^}}]*\}}', line):
                add_step(file_path, line_num, 'SERIALIZE',
                         stripped, 'via template literal')


def _scan_template_files(variable_name: str, scan_root: Path, add_step):
    """Scan .md files for {{variableName}} template references."""
    try:
        md_files = sorted(scan_root.rglob('*.md'))
    except Exception:
        return

    escaped = re.escape(variable_name)
    pattern = re.compile(rf'\{{\{{#?{escaped}\}}\}}')

    for md_path in md_files:
        # Skip node_modules, .next, etc.
        path_str = str(md_path)
        if 'node_modules' in path_str or '.next' in path_str:
            continue

        try:
            with open(md_path, 'r', encoding='utf-8', errors='ignore') as f:
                for i, line in enumerate(f):
                    if pattern.search(line):
                        add_step(str(md_path), i + 1, 'TEMPLATE',
                                 line.strip(), f'{{{{{{ {variable_name} }}}}}} in .md')
        except Exception:
            continue


def format_trace(result: Dict, max_steps: int = 80) -> str:
    """Format trace results for display."""
    var_name = result.get('variable', '')
    lines = [
        f"\n{'═' * 60}",
        f"  TRACE: {var_name}",
        f"{'═' * 60}",
        f"  Found {result['total_references']} references across {result['total_files']} files",
        "",
    ]

    # Class-method resolution banner: these references came from the
    # instanceVar.method() fallback, not normal export/import resolution.
    mr = result.get('method_resolution')
    if mr:
        owners = ', '.join(mr['owners']) or '?'
        lines.append(f"  ⓘ '{var_name}' is a class method (defined on: {owners}).")
        lines.append(f"    Resolved via instanceVar.{var_name}() call sites:")
        lines.append(f"      confirmed: {mr['confirmed']}  "
                     f"likely: {mr['likely']}  unverified: {mr['unverified']}")
        if mr['unverified']:
            lines.append(f"    (unverified = method name matches but the receiver's "
                         f"type couldn't be proven)")
        lines.append("")

    # Helpful hints when no results found
    if result['total_references'] == 0:
        # String constant / enum value
        if re.match(r'^[A-Z][A-Z0-9_]+$', var_name):
            lines.append(f"  Hint: \"{var_name}\" looks like a string constant or enum value.")
            lines.append(f"        --trace tracks code symbols, not string literals.")
            lines.append(f"        Try: grep -rn \"{var_name}\" ./src/")
            lines.append("")
        # Quoted string
        elif var_name.startswith("'") or var_name.startswith('"'):
            lines.append(f"  Hint: --trace tracks code symbols, not string values.")
            lines.append(f"        Try: grep -rn {var_name} ./src/")
            lines.append("")
        # Property/column name (lowercase, no match)
        elif re.match(r'^[a-z][a-zA-Z]+$', var_name) and not result.get('error'):
            lines.append(f"  Hint: \"{var_name}\" was not found as an export or local function.")
            lines.append(f"        It may be a property name, DB column, or local variable.")
            lines.append(f"        Try: --data-flow \"{var_name}\" --from-function FUNC --file FILE")
            lines.append(f"        Or:  grep -rn \"{var_name}\" ./src/")
            lines.append("")

    current_file = None
    displayed = 0
    in_import_block = False
    for step in result['flow_chain']:
        if displayed >= max_steps:
            remaining = result['total_references'] - displayed
            lines.append(f"\n  ... and {remaining} more references")
            break

        flow = step['flow_type']
        detail = f"  ({step['detail']})" if step['detail'] else ''
        code = step['code']
        if len(code) > 90:
            code = code[:87] + '...'

        # Pure imports: one compact line each (path:line + code)
        if flow == 'IMPORT':
            if not in_import_block:
                lines.append("")
                in_import_block = True
            lines.append(f"  {step['file']}:{step['line']}  [IMPORT] {code}{detail}")
            current_file = None
            displayed += 1
            continue
        in_import_block = False

        if step['file'] != current_file:
            current_file = step['file']
            lines.append(f"\n  {current_file}:")

        lines.append(f"    :{step['line']:<5} [{flow:10}]{detail}")
        lines.append(f"           {code}")
        displayed += 1

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'
