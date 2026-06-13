"""
Flow verification for baseplain.

Checks whether a sequence of expected function calls is reachable from an
entry point in the call graph. Catches missing wiring between planned steps.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import sys

from .symbol_table import SymbolTable
from .call_graph import build_call_graph


def verify_flow(
    entry_function: str,
    entry_file: str,
    expected_steps: List[str],
    symbol_table: SymbolTable,
    scan_root: Path,
    call_depth: int = 5,
) -> Dict:
    """Verify that expected functions are reachable from an entry point.

    Args:
        entry_function: name of the entry point function
        entry_file: absolute path to the file containing the entry point
        expected_steps: list of function names that should be in the call tree
        symbol_table: populated SymbolTable
        scan_root: scan root for relative paths
        call_depth: max depth for call graph traversal

    Returns:
        {
            'entry': {'name': str, 'file': str, 'line': int},
            'depth': int,
            'results': [{'name': str, 'status': 'reachable'|'not_reachable'|'not_found',
                         'path': [str], 'location': str, 'called_by': [str], 'hint': str}],
            'reachable_count': int,
            'total': int,
        }
    """
    if not expected_steps:
        return {'error': 'No expected steps provided'}

    # Build the call graph from entry point
    call_tree = build_call_graph(
        entry_function, entry_file, symbol_table, scan_root, depth=call_depth,
    )

    if call_tree.get('error'):
        return {'error': call_tree['error']}

    # Flatten into reachable set with paths
    reachable = {}       # function_name -> {'path': [...], 'file': str, 'line': int}
    _walk_tree(call_tree, [], reachable)

    # Deep resolution: follow callback arguments and typed parameter methods.
    # If the entry function receives callback params or typed object params,
    # trace through them to discover additional reachable functions.
    _resolve_callback_arguments(
        entry_function, entry_file, symbol_table, scan_root,
        reachable, call_depth,
    )
    _resolve_typed_parameter_methods(
        entry_function, entry_file, symbol_table, scan_root,
        reachable, call_depth,
    )

    # Read the entry function's source for text-level fallback matching.
    # This catches React patterns that static call graphs miss:
    #   - ref calls: dispatchRef.current(cmd) -> resolves "dispatchCommand" if imported in same file
    #   - array iteration: for (const fn of [fn1, fn2, fn3]) -> resolves fn1, fn2, fn3
    #   - hook returns: const { saveChanges } = useServiceBuilder() -> resolves "saveChanges"
    entry_source_lines = _read_function_source(entry_file, entry_function)
    entry_file_source = ''
    if entry_file and Path(entry_file).is_file():
        try:
            entry_file_source = Path(entry_file).read_text(encoding='utf-8', errors='replace')
        except Exception:
            pass

    # Check each expected step
    results = []
    reachable_count = 0

    for step_name in expected_steps:
        if step_name in reachable:
            info = reachable[step_name]
            reachable_count += 1
            results.append({
                'name': step_name,
                'status': 'reachable',
                'path': info['path'],
                'location': f"{info['file']}:{info['line']}",
                'called_by': [],
                'hint': '',
            })
        else:
            # Text-level fallback: check if the symbol name appears in the entry
            # function's source code. Catches ref indirection, array iteration,
            # destructured hook returns, and other patterns the call graph misses.
            text_match = _find_text_reference(step_name, entry_source_lines, entry_file_source, entry_file)

            if text_match:
                reachable_count += 1
                results.append({
                    'name': step_name,
                    'status': 'reachable_inferred',
                    'path': [entry_function, f'(text match) {step_name}'],
                    'location': text_match.get('location', ''),
                    'called_by': [],
                    'hint': text_match.get('hint', ''),
                })
            else:
                # Look up in symbol table - does it exist?
                exports = symbol_table.find_exports_by_name(step_name)
                if exports:
                    sym = exports[0]
                    rel_file = str(Path(sym.file).relative_to(scan_root))
                    location = f"{rel_file}:{sym.line}"

                    # Find who calls this function
                    callers = _find_callers(step_name, sym.file, symbol_table, scan_root)

                    hint = _generate_hint(
                        step_name, sym, callers, entry_function,
                        reachable, call_depth,
                    )

                    results.append({
                        'name': step_name,
                        'status': 'not_reachable',
                        'path': [],
                        'location': location,
                        'called_by': callers,
                        'hint': hint,
                    })
                else:
                    results.append({
                        'name': step_name,
                        'status': 'not_found',
                        'path': [],
                        'location': '',
                        'called_by': [],
                        'hint': f'Function "{step_name}" not found in codebase exports',
                    })

    entry_line = call_tree.get('line', 0)
    entry_rel = call_tree.get('file', '')

    return {
        'entry': {'name': entry_function, 'file': entry_rel, 'line': entry_line},
        'depth': call_depth,
        'results': results,
        'reachable_count': reachable_count,
        'total': len(expected_steps),
    }


def _resolve_callback_arguments(entry_function: str, entry_file: str,
                                  symbol_table: SymbolTable, scan_root: Path,
                                  reachable: Dict, call_depth: int):
    """Find call sites of the entry function, resolve callback arguments,
    and trace through them to discover additional reachable functions.

    For: startRabbitMQWorker(mgr, scrapePageAdapter) where scrapePageAdapter
    is a callback — trace into scrapePageAdapter's call graph.
    """
    from .call_graph import _resolve_call, reparse_file, _get_text

    # Find who calls the entry function
    consumers = symbol_table.get_consumers_of_symbol(entry_file, entry_function)
    if not consumers:
        # Also check if it's called from within the same file
        consumers = []
        for imp_file in symbol_table.imports:
            for imp in symbol_table.imports[imp_file]:
                if imp.resolved_file == entry_file and imp.original_name == entry_function:
                    consumers.append(imp_file)

    for caller_file in consumers[:5]:  # cap at 5 call sites
        try:
            root, src = reparse_file(caller_file)
            src_text = src.decode('utf8', errors='ignore')

            # Find lines that call the entry function
            for i, line in enumerate(src_text.split('\n')):
                if entry_function + '(' in line:
                    # Extract argument names from the call
                    import re
                    m = re.search(rf'{re.escape(entry_function)}\s*\(([^)]+)\)', line)
                    if not m:
                        continue
                    args_text = m.group(1)
                    arg_names = [a.strip().split(',') for a in args_text.split(',')]
                    arg_names = [a.strip() for sublist in arg_names for a in sublist if a.strip()]

                    for arg_name in arg_names:
                        # Skip non-identifiers
                        if not arg_name.isidentifier():
                            continue
                        # Try to resolve this argument to an imported function
                        resolved = _resolve_call(arg_name, caller_file, symbol_table)
                        resolved_file = resolved[0] if resolved else None
                        resolved_name = resolved[1] if resolved else None

                        # Also try local function in caller file
                        if not resolved:
                            from .call_graph import _find_function_node
                            local_func = _find_function_node(root, src, arg_name)
                            if local_func:
                                resolved_file = caller_file
                                resolved_name = arg_name

                        if resolved_file and resolved_name and resolved_name not in reachable:
                            try:
                                rel = str(Path(resolved_file).relative_to(scan_root))
                            except ValueError:
                                rel = resolved_file
                            reachable[resolved_name] = {
                                'path': [entry_function, f'(callback arg) {resolved_name}'],
                                'file': rel,
                                'line': 0,
                            }
                            # Follow into the callback's call graph
                            sub_tree = build_call_graph(
                                resolved_name, resolved_file, symbol_table,
                                scan_root, depth=max(1, call_depth - 1),
                            )
                            _walk_tree(sub_tree, [entry_function, resolved_name], reachable)
                    break  # only process first call site per file
        except Exception:
            continue


def _resolve_typed_parameter_methods(entry_function: str, entry_file: str,
                                      symbol_table: SymbolTable, scan_root: Path,
                                      reachable: Dict, call_depth: int):
    """Resolve typed parameters to their class definitions and follow methods.

    For: (sessionManager: EnhancedSessionManager) → resolve EnhancedSessionManager,
    find methods called on sessionManager, trace their call graphs.
    """
    from .call_graph import reparse_file, _find_function_node, _get_text, _extract_calls_in_function

    try:
        root, src = reparse_file(entry_file)
    except Exception:
        return

    func_node = _find_function_node(root, src, entry_function)
    if not func_node:
        return

    # Find typed parameters: name: TypeName
    import re
    for child in func_node.children:
        if child.type == 'formal_parameters':
            for param in child.children:
                if param.type in ('required_parameter', 'optional_parameter'):
                    param_name = None
                    type_name = None
                    for sub in param.children:
                        if sub.type == 'identifier' and param_name is None:
                            param_name = _get_text(sub, src)
                        elif sub.type == 'type_annotation':
                            # Extract the type name (first identifier in the annotation)
                            ann_text = _get_text(sub, src)
                            m = re.search(r':\s*([A-Z]\w+)', ann_text)
                            if m:
                                type_name = m.group(1)

                    if not param_name or not type_name:
                        continue

                    # Resolve the type to its definition file
                    type_file = None
                    for imp in symbol_table.imports.get(entry_file, []):
                        if imp.local_name == type_name and imp.resolved_file:
                            type_file = imp.resolved_file
                            break

                    if not type_file:
                        continue

                    # Find what methods are called on this parameter
                    calls = _extract_calls_in_function(root, src, entry_function)
                    for call_name, call_line, is_member, *_ in calls:
                        if '.' in call_name and call_name.split('.')[0] == param_name:
                            method_name = call_name.split('.')[-1]
                            # Resolve method in the type's class file
                            for exp in symbol_table.exports.get(type_file, []):
                                if exp.name == method_name:
                                    if method_name not in reachable:
                                        rel = str(Path(type_file).relative_to(scan_root))
                                        reachable[method_name] = {
                                            'path': [entry_function, f'{param_name}.{method_name}'],
                                            'file': rel,
                                            'line': exp.line,
                                        }
                                        # Follow into the method's call graph
                                        sub_tree = build_call_graph(
                                            method_name, type_file, symbol_table,
                                            scan_root, depth=max(1, call_depth - 1),
                                        )
                                        _walk_tree(sub_tree,
                                                   [entry_function, method_name],
                                                   reachable)
                                    break


def _walk_tree(node: Dict, path: List[str], reachable: Dict):
    """Recursively walk a call graph node, collecting reachable functions."""
    name = node.get('name', '')
    file = node.get('file', '')
    line = node.get('line', 0)

    if name and name not in reachable:
        reachable[name] = {
            'path': path + [name],
            'file': file,
            'line': line,
        }

    for child in node.get('calls', []):
        if not child.get('is_cycle'):
            _walk_tree(child, path + [name], reachable)


def _read_function_source(file_path: str, func_name: str) -> List[str]:
    """Read the source lines of a specific function from a file.

    Returns all lines from function declaration to end of file (conservative).
    For React components, the entire component body is returned.
    """
    if not file_path or not Path(file_path).is_file():
        return []

    try:
        lines = Path(file_path).read_text(encoding='utf-8', errors='replace').splitlines()
    except Exception:
        return []

    # Find the function declaration
    start = -1
    for i, line in enumerate(lines):
        stripped = line.strip()
        # Match: function X, const X = useCallback, export function X, async function X
        if (f'function {func_name}' in stripped or
            f'{func_name} = useCallback' in stripped or
            f'{func_name} = async' in stripped or
            f'{func_name} = (' in stripped):
            start = i
            break

    if start == -1:
        return []

    # Return from declaration to end of file (conservative - includes full function)
    return lines[start:]


def _find_text_reference(
    step_name: str,
    entry_source_lines: List[str],
    entry_file_source: str,
    entry_file: str,
) -> Optional[Dict]:
    """Check if a function name appears in the entry function's source code.

    Catches patterns the call graph misses:
      - Ref indirection: dispatchRef.current() where dispatchCommand is imported
      - Array iteration: for (const fn of [handleA, handleB, handleC])
      - Hook/destructured returns: const { saveChanges } = useServiceBuilder()
      - JSX prop passing: onSend={handleSend}

    Returns dict with 'location' and 'hint' if found, None otherwise.
    """
    if not entry_source_lines and not entry_file_source:
        return None

    # Check if the name appears in the function body
    found_line = -1
    found_text = ''
    for i, line in enumerate(entry_source_lines):
        if step_name in line:
            found_line = i
            found_text = line.strip()
            break

    if found_line == -1:
        # Also check the full file (for imports, destructuring at component level)
        if entry_file_source and step_name in entry_file_source:
            for i, line in enumerate(entry_file_source.splitlines()):
                if step_name in line:
                    found_line = i + 1
                    found_text = line.strip()
                    break

    if found_line == -1:
        return None

    # Determine the pattern type for a useful hint
    hint = ''
    if '.current' in found_text and step_name not in found_text.split('(')[0]:
        hint = f'Called via ref indirection ({found_text[:80]})'
    elif 'const {' in found_text or '} =' in found_text:
        hint = f'Destructured from hook/context ({found_text[:80]})'
    elif f'[{step_name}' in found_text or f', {step_name}' in found_text or f'{step_name}]' in found_text:
        hint = f'Called via array iteration ({found_text[:80]})'
    elif f'={step_name}' in found_text.replace(' ', '') or f'import' in found_text:
        hint = f'Imported/assigned ({found_text[:80]})'
    else:
        hint = f'Referenced in source ({found_text[:80]})'

    # Try to get file-relative location
    location = ''
    if entry_file:
        location = f'{entry_file}:{found_line}'

    return {'location': location, 'hint': hint}


def _find_callers(func_name: str, func_file: str,
                   symbol_table: SymbolTable, scan_root: Path) -> List[str]:
    """Find files that import and potentially call a function."""
    callers = []
    consumers = symbol_table.get_consumers_of_symbol(func_file, func_name)
    for consumer_file in consumers[:10]:  # cap at 10
        try:
            rel = str(Path(consumer_file).relative_to(scan_root))
            callers.append(rel)
        except ValueError:
            callers.append(consumer_file)
    return callers


def _generate_hint(step_name: str, sym, callers: List[str],
                    entry_function: str, reachable: Dict,
                    call_depth: int) -> str:
    """Generate an actionable hint for why a function is unreachable."""

    if not callers:
        return f'"{step_name}" is exported but never imported by any file'

    # Check if any caller is in the reachable set
    caller_in_tree = []
    caller_outside = []
    for c in callers:
        # Extract filename for matching against reachable set
        basename = Path(c).stem
        if any(basename in r for r in reachable):
            caller_in_tree.append(c)
        else:
            caller_outside.append(c)

    if caller_in_tree:
        return (
            f'Called by {caller_in_tree[0]} which IS in the call tree, '
            f'but the call may be in a callback, event handler, or conditional branch '
            f'that static analysis cannot resolve'
        )

    if caller_outside:
        return (
            f'Called by {caller_outside[0]} which is NOT in the {entry_function}() call tree. '
            f'This function is reachable from a different entry point.'
        )

    return f'May be reachable at depth > {call_depth}. Try increasing --call-depth'


def format_verify_flow(result: Dict) -> str:
    """Format flow verification results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    entry = result['entry']

    # Verdict first — output may be truncated from the bottom
    rc = result['reachable_count']
    total = result['total']
    if rc == total:
        verdict = f"RESULT: ALL {total} steps reachable from entry point"
    else:
        verdict = f"RESULT: {total - rc} of {total} steps NOT REACHABLE from entry point"

    lines = [
        f"\n{'═' * 60}",
        f"  FLOW VERIFICATION: {entry['name']} ({entry['file']}:{entry['line']})",
        f"{'═' * 60}",
        f"  {verdict}",
        f"  Entry: {entry['name']}()  {entry['file']}:{entry['line']}",
        f"  Expected steps: {result['total']}",
        f"  Call graph depth: {result['depth']}",
        "",
    ]

    # Failing steps first, then inferred, then reachable
    status_order = {'not_found': 0, 'not_reachable': 0, 'reachable_inferred': 1, 'reachable': 2}
    ordered = sorted(result['results'], key=lambda r: status_order.get(r['status'], 3))

    for r in ordered:
        if r['status'] == 'reachable':
            lines.append(f"  ✓ {r['name']}")
            if r['path'] and len(r['path']) > 1:
                chain = ' → '.join(r['path'])
                lines.append(f"    Path: {chain}")
            lines.append(f"    Location: {r['location']}")
            lines.append("")

        elif r['status'] == 'reachable_inferred':
            lines.append(f"  ~ {r['name']}  (inferred)")
            if r['hint']:
                lines.append(f"    {r['hint']}")
            if r['location']:
                lines.append(f"    Location: {r['location']}")
            lines.append("")

        elif r['status'] == 'not_reachable':
            lines.append(f"  ✗ {r['name']}")
            lines.append(f"    NOT REACHABLE from {entry['name']}()")
            if r['location']:
                lines.append(f"    Exists at: {r['location']}")
            if r['called_by']:
                lines.append(f"    Called by: {', '.join(r['called_by'][:3])}")
            if r['hint']:
                lines.append(f"    Hint: {r['hint']}")
            lines.append("")

        elif r['status'] == 'not_found':
            lines.append(f"  ✗ {r['name']}")
            lines.append(f"    NOT FOUND in codebase exports")
            if r['hint']:
                lines.append(f"    Hint: {r['hint']}")
            lines.append("")

    # Summary (repeated at the bottom for readers scanning the end)
    lines.append(f"  {'═' * 56}")
    lines.append(f"  {verdict}")
    lines.append(f"  {'═' * 56}")

    return '\n'.join(lines) + '\n'
