"""
Cross-file symbol table for TypeScript/TSX codebases.

Builds structured export/import data from tree-sitter ASTs and resolves
cross-file references using graph_resolver. Foundation for trace, impact
analysis, dead export detection, call graph, and type flow features.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Optional, Set, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys

import tree_sitter_typescript as ts_typescript
from tree_sitter import Language, Parser

from .graph_resolver import resolve_import
from .method_index import (
    extract_method_data, build_method_index, MethodIndex, FileMethodData,
)


# ─── Data classes ────────────────────────────────────────────────────────────

@dataclass
class ExportedSymbol:
    name: str
    file: str                         # absolute path
    kind: str                         # function|type|const|class|interface|enum|variable|default|re-export|namespace
    line: int
    is_type_only: bool = False
    is_default: bool = False
    params: List[str] = field(default_factory=list)
    return_type: Optional[str] = None
    re_export_source: Optional[str] = None   # for `export { X } from './other'`


@dataclass
class ImportedSymbol:
    local_name: str                   # name used in this file
    original_name: str                # name as exported (handles `import { X as Y }`)
    source_specifier: str             # raw import path string
    resolved_file: Optional[str] = None  # absolute path after resolution (None = external)
    is_type_only: bool = False
    line: int = 0


@dataclass
class SymbolReference:
    """A usage of a symbol within a file (call site, assignment, etc.)."""
    name: str
    file: str
    line: int
    col: int
    context: str        # call|assignment|param|return|type_annotation|jsx_prop|member_access
    code_snippet: str   # the relevant source line
    parent_function: Optional[str] = None  # enclosing function name if any


# ─── Symbol Table ────────────────────────────────────────────────────────────

class SymbolTable:
    """Cross-file symbol resolution table."""

    def __init__(self):
        # Primary data keyed by absolute file path
        self.exports: Dict[str, List[ExportedSymbol]] = {}
        self.imports: Dict[str, List[ImportedSymbol]] = {}

        # Derived indexes (built after primary data is populated)
        self.export_index: Dict[str, List[ExportedSymbol]] = {}     # symbol name -> all files exporting it
        self.import_consumers: Dict[str, Dict[str, List[str]]] = {} # resolved_file -> {symbol_name -> [importer_files]}
        self.reverse_imports: Dict[str, Set[str]] = {}              # resolved_file -> set of importer files

        # Class-method / instance-binding index for instanceVar.method()
        # resolution (populated by build_symbol_table). None until built.
        self.method_index: Optional[MethodIndex] = None

    def _build_indexes(self):
        """Build derived indexes from primary export/import data."""
        # Export index: name -> list of ExportedSymbol
        self.export_index.clear()
        for file_path, symbols in self.exports.items():
            for sym in symbols:
                self.export_index.setdefault(sym.name, []).append(sym)

        # Import consumers: which files import which symbols from which files
        self.import_consumers.clear()
        self.reverse_imports.clear()
        for importer_file, symbols in self.imports.items():
            for sym in symbols:
                if sym.resolved_file is None:
                    continue
                # import_consumers[source_file][symbol_name] -> [importer_files]
                source_map = self.import_consumers.setdefault(sym.resolved_file, {})
                source_map.setdefault(sym.original_name, []).append(importer_file)
                # reverse_imports[source_file] -> set of importer files
                self.reverse_imports.setdefault(sym.resolved_file, set()).add(importer_file)

    def get_importers_of(self, file_path: str) -> Set[str]:
        """Get all files that import anything from the given file."""
        return self.reverse_imports.get(file_path, set())

    def get_consumers_of_symbol(self, file_path: str, symbol_name: str) -> List[str]:
        """Get all files that import a specific symbol from the given file."""
        return self.import_consumers.get(file_path, {}).get(symbol_name, [])

    def find_export(self, name: str, file_path: str) -> Optional[ExportedSymbol]:
        """Find a specific export by name in a specific file."""
        for sym in self.exports.get(file_path, []):
            if sym.name == name:
                return sym
        return None

    def find_exports_by_name(self, name: str) -> List[ExportedSymbol]:
        """Find all exports with the given name across all files."""
        return self.export_index.get(name, [])

    def resolve_local_to_source(self, local_name: str, in_file: str) -> Optional[ExportedSymbol]:
        """Given a local name used in a file, resolve to the original exported symbol."""
        for imp in self.imports.get(in_file, []):
            if imp.local_name == local_name and imp.resolved_file:
                return self.find_export(imp.original_name, imp.resolved_file)
        return None


# ─── Tree-sitter extraction functions ────────────────────────────────────────

def _get_text(node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode('utf8')


def _extract_structured_exports(root_node, source: bytes, file_path: str) -> List[ExportedSymbol]:
    """Extract structured export information from a tree-sitter AST.

    Handles both ES module exports and CommonJS module.exports/exports.X patterns.
    """
    exports = []

    def visit(node):
        if node.type == 'export_statement':
            _process_export_statement(node, source, file_path, exports)
        elif node.type == 'expression_statement':
            _try_process_commonjs_export(node, source, file_path, exports)
        for child in node.children:
            visit(child)

    visit(root_node)
    return exports


def _process_export_statement(node, source: bytes, file_path: str, exports: list):
    """Process a single export_statement node."""
    line = node.start_point[0] + 1
    is_default = any(c.type == 'default' for c in node.children)

    for child in node.children:
        if child.type == 'function_declaration':
            name = _find_child_text(child, 'identifier', source)
            params = _extract_params(child, source)
            ret_type = _extract_return_type(child, source)
            if name:
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind='function',
                    line=line, is_default=is_default,
                    params=params, return_type=ret_type,
                ))

        elif child.type == 'lexical_declaration':
            for decl in child.children:
                if decl.type == 'variable_declarator':
                    name = _find_child_text(decl, 'identifier', source)
                    if name:
                        exports.append(ExportedSymbol(
                            name=name, file=file_path, kind='const',
                            line=line, is_default=is_default,
                        ))

        elif child.type == 'class_declaration':
            name = _find_child_text(child, 'type_identifier', source) or \
                   _find_child_text(child, 'identifier', source)
            if name:
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind='class',
                    line=line, is_default=is_default,
                ))

        elif child.type == 'type_alias_declaration':
            name = _find_child_text(child, 'type_identifier', source)
            if name:
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind='type',
                    line=line, is_type_only=True, is_default=is_default,
                ))

        elif child.type == 'interface_declaration':
            name = _find_child_text(child, 'type_identifier', source)
            if name:
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind='interface',
                    line=line, is_type_only=True, is_default=is_default,
                ))

        elif child.type == 'enum_declaration':
            name = _find_child_text(child, 'identifier', source)
            if name:
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind='enum',
                    line=line, is_default=is_default,
                ))

        elif child.type == 'export_clause':
            # Re-export: export { foo, bar as baz } from './other'
            # OR same-file: export { foo, bar }
            re_export_source = None
            for sibling in node.children:
                if sibling.type == 'string':
                    re_export_source = _get_text(sibling, source).strip('"\'')
                    break

            # For same-file re-exports, resolve to actual definition lines (Bug #5 fix)
            source_lines = None
            if re_export_source is None:
                source_lines = source.decode('utf8', errors='ignore').split('\n')

            for spec in child.children:
                if spec.type == 'export_specifier':
                    idents = [c for c in spec.children if c.type == 'identifier']
                    if len(idents) >= 2:
                        original = _get_text(idents[0], source)
                        exported = _get_text(idents[1], source)
                    elif len(idents) == 1:
                        original = exported = _get_text(idents[0], source)
                    else:
                        continue

                    if re_export_source is None and source_lines:
                        # Same-file re-export — find actual definition
                        def_line, kind = _find_commonjs_definition(source_lines, original)
                        exports.append(ExportedSymbol(
                            name=exported, file=file_path, kind=kind or 'const',
                            line=def_line or line, re_export_source=None,
                        ))
                    else:
                        exports.append(ExportedSymbol(
                            name=exported, file=file_path, kind='re-export',
                            line=line, re_export_source=re_export_source,
                        ))

        elif child.type == 'namespace_export':
            # export * as ns from './x' — register the namespace alias so
            # ns.foo() callers can be resolved into ./x
            alias = _find_child_text(child, 'identifier', source)
            re_export_source = None
            for sibling in node.children:
                if sibling.type == 'string':
                    re_export_source = _get_text(sibling, source).strip('"\'')
                    break
            if alias:
                exports.append(ExportedSymbol(
                    name=alias, file=file_path, kind='namespace',
                    line=line, re_export_source=re_export_source,
                ))

        elif child.type == 'identifier' and is_default:
            # export default someIdentifier
            name = _get_text(child, source)
            exports.append(ExportedSymbol(
                name=name, file=file_path, kind='default',
                line=line, is_default=True,
            ))


def _extract_structured_imports(root_node, source: bytes, file_path: str,
                                 scan_root: Path) -> List[ImportedSymbol]:
    """Extract structured import information from a tree-sitter AST.

    Handles:
      - ES module: import ... from '...' and dynamic import('...')
      - CommonJS: const X = require('...') and const { X } = require('...')
      - Re-exports: export { X } from '...'
    """
    imports = []

    def visit(node):
        if node.type == 'import_statement':
            _process_import_statement(node, source, file_path, scan_root, imports)
        elif node.type == 'call_expression':
            _try_process_dynamic_import(node, source, file_path, scan_root, imports)
            _try_process_require_import(node, source, file_path, scan_root, imports)
        elif node.type == 'export_statement':
            _try_process_reexport_as_import(node, source, file_path, scan_root, imports)
        for child in node.children:
            visit(child)

    visit(root_node)
    return imports


def _process_import_statement(node, source: bytes, file_path: str,
                               scan_root: Path, imports: list):
    """Process a single import_statement node."""
    line = node.start_point[0] + 1
    is_type_only = any(c.type == 'type' for c in node.children)

    # Get source specifier
    specifier = None
    for child in node.children:
        if child.type == 'string':
            specifier = _get_text(child, source).strip('"\'')
            break

    if specifier is None:
        return

    # Resolve import path
    resolved = resolve_import(specifier, file_path, str(scan_root))
    resolved_str = str(resolved) if resolved else None

    # Get imported names from import_clause
    for child in node.children:
        if child.type == 'import_clause':
            _process_import_clause(child, source, specifier, resolved_str,
                                    is_type_only, line, imports)


def _process_import_clause(clause_node, source: bytes, specifier: str,
                            resolved_file: Optional[str], is_type_only: bool,
                            line: int, imports: list):
    """Process import_clause to extract all imported names."""
    for child in clause_node.children:
        if child.type == 'identifier':
            # Default import: import Foo from '...'
            name = _get_text(child, source)
            imports.append(ImportedSymbol(
                local_name=name, original_name='default',
                source_specifier=specifier, resolved_file=resolved_file,
                is_type_only=is_type_only, line=line,
            ))

        elif child.type == 'named_imports':
            for spec in child.children:
                if spec.type == 'import_specifier':
                    idents = [c for c in spec.children if c.type == 'identifier']
                    if len(idents) >= 2:
                        original = _get_text(idents[0], source)
                        local = _get_text(idents[1], source)
                    elif len(idents) == 1:
                        original = local = _get_text(idents[0], source)
                    else:
                        continue
                    imports.append(ImportedSymbol(
                        local_name=local, original_name=original,
                        source_specifier=specifier, resolved_file=resolved_file,
                        is_type_only=is_type_only, line=line,
                    ))

        elif child.type == 'namespace_import':
            # import * as Foo from '...'
            name_node = None
            for c in child.children:
                if c.type == 'identifier':
                    name_node = c
                    break
            if name_node:
                name = _get_text(name_node, source)
                imports.append(ImportedSymbol(
                    local_name=name, original_name='*',
                    source_specifier=specifier, resolved_file=resolved_file,
                    is_type_only=is_type_only, line=line,
                ))


# ─── Re-export consumer tracking ─────────────────────────────────────────────

def _try_process_reexport_as_import(node, source: bytes, file_path: str,
                                      scan_root: Path, imports: list):
    """Register re-exports as import consumers.

    `export { X, Y } from './source'` means this file imports X and Y from source.
    `export * from './source'` means this file imports everything from source.
    `export * as ns from './source'` imports everything under the ns alias.
    `export type { X } from './source'` is a type-only re-export.

    Without this, the original definitions in source appear as dead exports.
    """
    # Must have a source string (the `from './source'` part)
    source_specifier = None
    for child in node.children:
        if child.type == 'string':
            source_specifier = _get_text(child, source).strip('"\'')
            break

    if source_specifier is None:
        return  # Not a re-export, just `export { X }` (local re-export)

    # Resolve the source path
    resolved = resolve_import(source_specifier, file_path, str(scan_root))
    resolved_str = str(resolved) if resolved else None

    line = node.start_point[0] + 1
    is_type_only = any(c.type == 'type' for c in node.children)

    # Handle `export * as ns from './source'` — the namespace consumes
    # everything from source (registered as a '*' import under the alias)
    for child in node.children:
        if child.type == 'namespace_export':
            alias = None
            for c in child.children:
                if c.type == 'identifier':
                    alias = _get_text(c, source)
                    break
            imports.append(ImportedSymbol(
                local_name=alias or '*', original_name='*',
                source_specifier=source_specifier,
                resolved_file=resolved_str,
                is_type_only=is_type_only, line=line,
            ))
            return

    # Handle `export * from './source'`
    has_star = any(child.type == '*' for child in node.children)
    if has_star:
        imports.append(ImportedSymbol(
            local_name='*', original_name='*',
            source_specifier=source_specifier,
            resolved_file=resolved_str,
            is_type_only=is_type_only, line=line,
        ))
        return

    # Handle `export { X, Y as Z } from './source'`
    for child in node.children:
        if child.type == 'export_clause':
            for spec in child.children:
                if spec.type == 'export_specifier':
                    idents = [c for c in spec.children if c.type == 'identifier']
                    if len(idents) >= 2:
                        original = _get_text(idents[0], source)
                    elif len(idents) == 1:
                        original = _get_text(idents[0], source)
                    else:
                        continue

                    imports.append(ImportedSymbol(
                        local_name=original, original_name=original,
                        source_specifier=source_specifier,
                        resolved_file=resolved_str,
                        is_type_only=is_type_only, line=line,
                    ))


# ─── Dynamic import extraction ───────────────────────────────────────────────

def _try_process_dynamic_import(node, source: bytes, file_path: str,
                                 scan_root: Path, imports: list):
    """Try to extract a dynamic import() from a call_expression node.

    Handles:
      - import('./Foo')                           → default from ./Foo
      - import('./Foo').then(m => m.Bar)          → Bar from ./Foo
      - import('./Foo').then(m => ({default:m.B}))→ B from ./Foo
      - await import('./Foo')                     → default from ./Foo
      - (await import('./Foo')).default           → default from ./Foo
      - const {X} = await import('./Foo')         → X from ./Foo
    """
    # Find the actual import() call — it may be nested inside a .then() chain
    import_call = _find_import_call(node, source)
    if import_call is None:
        return

    # Extract the specifier string from import('specifier')
    specifier = _extract_import_specifier(import_call, source)

    if specifier is None:
        # Try template literal expansion: import(`../${var}/content`)
        targets = _extract_template_import_targets(import_call, source, file_path, scan_root)
        if not targets:
            return
        line = node.start_point[0] + 1
        for target_path in targets:
            imports.append(ImportedSymbol(
                local_name='*', original_name='*',
                source_specifier='<template-literal>',
                resolved_file=target_path,
                is_type_only=False, line=line,
            ))
        return

    line = node.start_point[0] + 1

    # Resolve the import path
    resolved = resolve_import(specifier, file_path, str(scan_root))
    resolved_str = str(resolved) if resolved else None

    # Determine what symbols are being imported (may be multiple for destructuring)
    symbol_names = _extract_dynamic_symbol_names(node, import_call, source)

    for sym_name in symbol_names:
        imports.append(ImportedSymbol(
            local_name=sym_name, original_name=sym_name,
            source_specifier=specifier, resolved_file=resolved_str,
            is_type_only=False, line=line,
        ))


def _find_import_call(node, source: bytes):
    """Find the import() call_expression within a node tree.

    Searches the node and its descendants for a call_expression whose
    callee is the `import` keyword.
    """
    # Direct: this node IS import(...)
    if node.type == 'call_expression' and node.children:
        callee = node.children[0]
        if callee.type == 'import':
            return node
        # import(...).then(...) — the import is inside a member_expression
        if callee.type == 'member_expression':
            for child in callee.children:
                found = _find_import_call(child, source)
                if found:
                    return found

    # Search children (for cases wrapped in arrow functions, await, etc.)
    for child in node.children:
        if child.type in ('arrow_function', 'call_expression', 'await_expression',
                          'parenthesized_expression', 'member_expression', 'arguments'):
            found = _find_import_call(child, source)
            if found:
                return found

    return None


def _extract_import_specifier(import_call, source: bytes) -> Optional[str]:
    """Extract the string specifier from an import('specifier') call."""
    for child in import_call.children:
        if child.type == 'arguments':
            for arg in child.children:
                if arg.type == 'string':
                    text = _get_text(arg, source).strip('"\'')
                    return text
    return None


def _extract_template_import_targets(import_call, source: bytes,
                                      file_path: str, scan_root: Path) -> List[str]:
    """Expand a template literal import to all matching file paths.

    For import(`../${locale}/${page}/content`), extracts the static prefix,
    resolves it, then globs for all matching .ts/.tsx files.

    Returns list of absolute file path strings, or empty list.
    """
    # Find the template_string argument
    template_node = None
    for child in import_call.children:
        if child.type == 'arguments':
            for arg in child.children:
                if arg.type == 'template_string':
                    template_node = arg
                    break

    if template_node is None:
        return []

    # Parse template_string children: extract static prefix, variable count, static suffix
    static_prefix = ''
    static_suffix = ''
    variable_count = 0
    found_first_substitution = False

    for child in template_node.children:
        if child.type == 'string_fragment':
            text = _get_text(child, source)
            if not found_first_substitution:
                static_prefix += text
            else:
                static_suffix = text  # keep overwriting — last fragment is the suffix
        elif child.type == 'template_substitution':
            found_first_substitution = True
            variable_count += 1

    if variable_count == 0:
        return []  # no variables — shouldn't happen, but bail

    # Resolve the static prefix relative to importing file's directory
    importer_dir = Path(file_path).parent
    base_dir = (importer_dir / static_prefix).resolve()

    # Ensure base_dir is within scan_root
    try:
        base_dir.relative_to(scan_root.resolve())
    except ValueError:
        return []

    if not base_dir.exists():
        return []

    # Build glob: one wildcard per variable + suffix
    # e.g., 2 variables + suffix "/content" → "*/*/content"
    glob_middle = '/'.join(['*'] * variable_count)
    suffix_clean = static_suffix.lstrip('/')

    # Try each extension
    matched = []
    for ext in ('.ts', '.tsx', '.js', '.jsx'):
        pattern = f"{glob_middle}/{suffix_clean}{ext}" if suffix_clean else f"{glob_middle}{ext}"
        for match in base_dir.glob(pattern):
            if match.is_file():
                abs_path = str(match.resolve())
                # Must be within scan_root
                try:
                    match.resolve().relative_to(scan_root.resolve())
                    if abs_path not in matched:
                        matched.append(abs_path)
                except ValueError:
                    continue

        # Also try: suffix IS the filename (no extra segment)
        # e.g., "*/chrome" with ext → "*/chrome.ts"
        if suffix_clean:
            pattern_flat = f"{glob_middle}{static_suffix}{ext}"
            for match in base_dir.glob(pattern_flat):
                if match.is_file():
                    abs_path = str(match.resolve())
                    try:
                        match.resolve().relative_to(scan_root.resolve())
                        if abs_path not in matched:
                            matched.append(abs_path)
                    except ValueError:
                        continue

    return matched


def _extract_dynamic_symbol_names(outer_node, import_call, source: bytes) -> List[str]:
    """Determine what symbols a dynamic import is consuming.

    Returns a list of symbol names. Handles destructured imports with
    multiple symbols: const { X, Y, Z } = await import('./file')

    Walks up/around the import() call looking for:
    - .then(m => m.SymbolName)           → ['SymbolName']
    - .then(m => ({default: m.Symbol}))  → ['Symbol']
    - .default access                     → ['default']
    - const {X, Y} = await import(...)   → ['X', 'Y']
    - fallback                            → ['default']
    """
    # Check if the import is inside a .then() chain
    then_symbol = _find_then_symbol(outer_node, import_call, source)
    if then_symbol:
        return [then_symbol]

    # Check for .default member access: (await import(...)).default
    parent = outer_node.parent
    if parent and parent.type == 'member_expression':
        for child in parent.children:
            if child.type == 'property_identifier':
                prop = _get_text(child, source)
                if prop == 'default':
                    return ['default']

    # Check for destructuring: const { X, Y, Z } = await import(...)
    # Walk up to find variable_declarator with object_pattern
    check = outer_node
    for _ in range(5):  # max 5 levels up
        if check is None:
            break
        if check.type == 'variable_declarator':
            names = []
            for child in check.children:
                if child.type == 'object_pattern':
                    for pat_child in child.children:
                        if pat_child.type == 'shorthand_property_identifier_pattern':
                            names.append(_get_text(pat_child, source))
                        elif pat_child.type == 'pair_pattern':
                            # const { prisma: db } — prisma is the original name
                            for pc in pat_child.children:
                                if pc.type == 'property_identifier':
                                    names.append(_get_text(pc, source))
                                    break
            if names:
                return names
            break
        check = check.parent

    return ['default']


def _find_then_symbol(outer_node, import_call, source: bytes) -> Optional[str]:
    """Extract symbol name from .then(m => m.Symbol) or .then(m => ({default: m.Symbol}))."""
    # The outer_node should be the .then() call_expression
    # Structure: call_expression > member_expression(import().then) > arguments(callback)
    # We need to find the .then() call that wraps our import()

    def _search_then_callback(node) -> Optional[str]:
        """Search for .then() calls and extract the symbol from the callback."""
        if node.type == 'call_expression' and node.children:
            callee = node.children[0]
            # Check if this is a .then() call
            if callee.type == 'member_expression':
                prop = None
                for child in callee.children:
                    if child.type == 'property_identifier':
                        prop = _get_text(child, source)
                if prop == 'then':
                    # Found .then() — extract symbol from callback
                    for child in node.children:
                        if child.type == 'arguments':
                            return _extract_symbol_from_then_args(child, source)

        for child in node.children:
            result = _search_then_callback(child)
            if result:
                return result
        return None

    return _search_then_callback(outer_node)


def _extract_symbol_from_then_args(args_node, source: bytes) -> Optional[str]:
    """Extract symbol name from .then() callback arguments.

    Handles:
    - (mod) => mod.FormsTable           → 'FormsTable'
    - (mod) => ({ default: mod.Widget })→ 'Widget'
    """
    for child in args_node.children:
        if child.type == 'arrow_function':
            # Get the arrow function body
            body = None
            for ac in child.children:
                if ac.type not in ('formal_parameters', '=>'):
                    body = ac
            if body is None:
                continue

            # Case 1: mod.FormsTable (direct member_expression)
            if body.type == 'member_expression':
                for bc in body.children:
                    if bc.type == 'property_identifier':
                        return _get_text(bc, source)

            # Case 2: ({ default: mod.Widget }) — parenthesized object
            # Walk into parenthesized_expression > object > pair
            symbol = _search_object_default(body, source)
            if symbol:
                return symbol

            # Also search children for nested patterns
            for bc in body.children:
                if bc.type == 'member_expression':
                    for mc in bc.children:
                        if mc.type == 'property_identifier':
                            return _get_text(mc, source)
                symbol = _search_object_default(bc, source)
                if symbol:
                    return symbol

    return None


def _search_object_default(node, source: bytes) -> Optional[str]:
    """Search for { default: mod.SymbolName } pattern and extract SymbolName."""
    if node.type == 'object':
        for child in node.children:
            if child.type == 'pair':
                key = None
                value_symbol = None
                for pc in child.children:
                    if pc.type == 'property_identifier':
                        key = _get_text(pc, source)
                    if pc.type == 'member_expression':
                        for mc in pc.children:
                            if mc.type == 'property_identifier':
                                value_symbol = _get_text(mc, source)
                if key == 'default' and value_symbol:
                    return value_symbol

    # Recurse into parenthesized expressions
    for child in node.children:
        if child.type in ('parenthesized_expression', 'object'):
            result = _search_object_default(child, source)
            if result:
                return result
    return None


# ─── Reference extraction (on-demand, per-file) ─────────────────────────────

def extract_references(root_node, source: bytes, file_path: str,
                       target_names: Set[str]) -> List[SymbolReference]:
    """Extract all references to target_names within a file's AST.

    This is expensive (full AST walk) and should only be called for files
    that are known to import/use the target symbols.
    """
    refs = []
    source_lines = source.decode('utf8', errors='ignore').split('\n')
    current_function = [None]  # mutable for closure

    def get_snippet(line_num: int) -> str:
        idx = line_num - 1
        if 0 <= idx < len(source_lines):
            return source_lines[idx].strip()
        return ''

    def visit(node):
        # Track enclosing function
        old_func = current_function[0]
        if node.type in ('function_declaration', 'method_definition'):
            fname = _find_child_text(node, 'identifier', source)
            if fname:
                current_function[0] = fname
        elif node.type == 'arrow_function':
            # Check if arrow function is assigned to a variable
            parent = node.parent
            if parent and parent.type == 'variable_declarator':
                vname = _find_child_text(parent, 'identifier', source)
                if vname:
                    current_function[0] = vname

        if node.type == 'identifier' and node.is_named:
            name = _get_text(node, source)
            if name in target_names:
                ctx = _classify_reference_context(node, source)
                if ctx:
                    refs.append(SymbolReference(
                        name=name,
                        file=file_path,
                        line=node.start_point[0] + 1,
                        col=node.start_point[1],
                        context=ctx,
                        code_snippet=get_snippet(node.start_point[0] + 1),
                        parent_function=current_function[0],
                    ))

        for child in node.children:
            visit(child)

        current_function[0] = old_func

    visit(root_node)
    return refs


def _classify_reference_context(node, source: bytes) -> Optional[str]:
    """Classify what context an identifier is used in."""
    parent = node.parent
    if parent is None:
        return None

    # Skip import/export declarations (those are tracked separately)
    if parent.type in ('import_specifier', 'export_specifier', 'import_clause'):
        return None
    if parent.type == 'import_statement':
        return None

    # Call expression: foo(...)
    if parent.type == 'call_expression':
        # Check if this identifier is the function being called (not an argument)
        if parent.children and parent.children[0] == node:
            return 'call'
        return 'argument'

    # Member access: obj.foo or foo.bar
    if parent.type == 'member_expression':
        return 'member_access'

    # Assignment: foo = ... or ... = foo
    if parent.type in ('assignment_expression', 'augmented_assignment_expression'):
        return 'assignment'

    # Variable declarator: const foo = ...
    if parent.type == 'variable_declarator':
        return 'assignment'

    # Function parameter
    if parent.type in ('required_parameter', 'optional_parameter'):
        return 'param'

    # Return statement
    if parent.type == 'return_statement':
        return 'return'

    # Type annotation
    if parent.type in ('type_annotation', 'type_identifier', 'generic_type',
                        'type_alias_declaration', 'interface_declaration'):
        return 'type_annotation'

    # JSX
    if parent.type in ('jsx_attribute', 'jsx_expression'):
        return 'jsx_prop'

    # Spread
    if parent.type == 'spread_element':
        return 'spread'

    # Arguments list
    if parent.type == 'arguments':
        return 'argument'

    # Fallback: it's used somewhere
    return 'reference'


# ─── CommonJS export detection ──────────────────────────────────────────────

def _try_process_commonjs_export(node, source: bytes, file_path: str, exports: list):
    """Detect CommonJS exports: module.exports = {...}, exports.X = ...

    Patterns handled:
      module.exports = { fn1, fn2, fn3 }     → named exports
      module.exports = router                 → default export
      module.exports = function() {}          → default export
      exports.handler = async (req, res) => {}→ named export
      module.exports.handler = function() {}  → named export
    """
    if node.type != 'expression_statement':
        return

    for child in node.children:
        if child.type != 'assignment_expression':
            continue

        lhs = None
        rhs = None
        found_eq = False
        for part in child.children:
            if part.type == '=':
                found_eq = True
            elif not found_eq:
                lhs = part
            elif found_eq and rhs is None:
                rhs = part

        if not lhs or not rhs or lhs.type != 'member_expression':
            continue

        lhs_text = _get_text(lhs, source)
        line = child.start_point[0] + 1

        if lhs_text == 'module.exports':
            _extract_module_exports_rhs(rhs, source, file_path, line, exports)
        elif lhs_text.startswith('module.exports.'):
            name = lhs_text[15:]  # after 'module.exports.'
            if name and name.isidentifier():
                kind = _classify_commonjs_rhs(rhs)
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind=kind,
                    line=line, is_default=False,
                ))
        elif lhs_text.startswith('exports.') and not lhs_text.startswith('exports.default'):
            name = lhs_text[8:]  # after 'exports.'
            if name and name.isidentifier():
                kind = _classify_commonjs_rhs(rhs)
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind=kind,
                    line=line, is_default=False,
                ))


def _extract_module_exports_rhs(rhs, source: bytes, file_path: str,
                                 line: int, exports: list):
    """Extract exports from the right side of module.exports = <rhs>.

    For `module.exports = { fn1, fn2 }`, resolves each symbol's actual
    definition line instead of reporting the module.exports line.
    """
    if rhs.type == 'object':
        # Build a lookup of definition lines: name → (line, kind)
        source_lines = source.decode('utf8', errors='ignore').split('\n')

        for child in rhs.children:
            name = None
            if child.type == 'shorthand_property_identifier':
                name = _get_text(child, source)
            elif child.type == 'pair':
                for pc in child.children:
                    if pc.type == 'property_identifier':
                        name = _get_text(pc, source)
                        break

            if name:
                def_line, kind = _find_commonjs_definition(source_lines, name)
                exports.append(ExportedSymbol(
                    name=name, file=file_path, kind=kind,
                    line=def_line or line, is_default=False,
                ))
    elif rhs.type == 'identifier':
        # module.exports = router — default export
        name = _get_text(rhs, source)
        source_lines = source.decode('utf8', errors='ignore').split('\n')
        def_line, kind = _find_commonjs_definition(source_lines, name)
        exports.append(ExportedSymbol(
            name=name, file=file_path, kind=kind or 'default',
            line=def_line or line, is_default=True,
        ))
    elif rhs.type in ('function_expression', 'arrow_function'):
        exports.append(ExportedSymbol(
            name='default', file=file_path, kind='function',
            line=line, is_default=True,
        ))
    elif rhs.type == 'class_expression':
        name = _find_child_text(rhs, 'type_identifier', source) or \
               _find_child_text(rhs, 'identifier', source) or 'default'
        exports.append(ExportedSymbol(
            name=name, file=file_path, kind='class',
            line=line, is_default=True,
        ))


def _find_commonjs_definition(source_lines: list, name: str):
    """Find the actual definition line of a symbol in a CommonJS file.

    Searches for: function name(, const name =, async function name(,
    let name =, var name =, class name

    Returns (line_number, kind) or (None, 'const').
    """
    import re
    patterns = [
        (re.compile(rf'^(?:async\s+)?function\s+{re.escape(name)}\s*\('), 'function'),
        (re.compile(rf'^(?:const|let|var)\s+{re.escape(name)}\s*=\s*(?:async\s+)?\('), 'function'),
        (re.compile(rf'^(?:const|let|var)\s+{re.escape(name)}\s*=\s*async\s+function'), 'function'),
        (re.compile(rf'^(?:const|let|var)\s+{re.escape(name)}\s*='), 'const'),
        (re.compile(rf'^class\s+{re.escape(name)}\b'), 'class'),
    ]

    for i, line in enumerate(source_lines):
        stripped = line.strip()
        for pattern, kind in patterns:
            if pattern.search(stripped):
                return (i + 1, kind)

    return (None, 'const')


def _classify_commonjs_rhs(rhs) -> str:
    """Classify the kind of a CommonJS export value."""
    if rhs.type in ('function_expression', 'arrow_function', 'function_declaration'):
        return 'function'
    elif rhs.type == 'class_expression':
        return 'class'
    return 'const'


# ─── CommonJS require() import detection ────────────────────────────────────

def _try_process_require_import(node, source: bytes, file_path: str,
                                 scan_root: Path, imports: list):
    """Detect require() imports: const X = require('...'), const { X } = require('...')

    Only processes require() calls that resolve to internal files.
    External packages (react, express, etc.) are skipped by resolve_import.
    """
    if node.type != 'call_expression' or not node.children:
        return

    callee = node.children[0]
    if callee.type != 'identifier' or _get_text(callee, source) != 'require':
        return

    # Extract specifier string
    specifier = None
    for child in node.children:
        if child.type == 'arguments':
            for arg in child.children:
                if arg.type == 'string':
                    specifier = _get_text(arg, source).strip('"\'')
                    break
    if specifier is None:
        return

    # Resolve path
    resolved = resolve_import(specifier, file_path, str(scan_root))
    resolved_str = str(resolved) if resolved else None
    line = node.start_point[0] + 1

    # Check if require() is used via property access: require('./file').method
    # e.g., app.post('/path', require('./ctrl').handler)
    #        const fn = require('./ctrl').handler;
    # Without this, these fall through to '*' and mark ALL exports as consumed.
    parent = node.parent
    if parent and parent.type == 'member_expression':
        prop_name = None
        for child in parent.children:
            if child.type == 'property_identifier':
                prop_name = _get_text(child, source)
                break
        if prop_name and prop_name.isidentifier() and resolved_str:
            # Try to find local binding name if the member_expression is
            # assigned to a variable: const fn = require('./ctrl').handler
            local_name = prop_name
            gp = parent.parent
            if gp and gp.type == 'variable_declarator':
                for c in gp.children:
                    if c.type == 'identifier':
                        local_name = _get_text(c, source)
                        break
            imports.append(ImportedSymbol(
                local_name=local_name,
                original_name=prop_name,
                source_specifier=specifier,
                resolved_file=resolved_str,
                is_type_only=False,
                line=line,
            ))
            return

    # Walk up to find variable_declarator or assignment_expression for the binding names
    check = node
    for _ in range(5):
        if check is None:
            break
        if check.type == 'variable_declarator':
            _extract_require_bindings(check, source, specifier, resolved_str,
                                       line, imports)
            return
        # Bare destructuring assignment: ({ x } = require('...'))
        # Common in Jest tests: ({ fn } = require('../module'));
        if check.type == 'assignment_expression':
            _extract_require_bindings_from_assignment(check, source, specifier,
                                                       resolved_str, line, imports)
            return
        check = check.parent

    # No binding found — side-effect require (e.g., require('./config'))
    if resolved_str:
        imports.append(ImportedSymbol(
            local_name='*', original_name='*',
            source_specifier=specifier, resolved_file=resolved_str,
            is_type_only=False, line=line,
        ))


def _extract_require_bindings(var_declarator, source: bytes, specifier: str,
                               resolved_file: Optional[str], line: int,
                               imports: list):
    """Extract variable names from a require() variable declarator.

    Handles:
      const X = require('...')            → default import
      const { X, Y } = require('...')     → named imports
      const { X: alias } = require('...') → aliased import
    """
    for child in var_declarator.children:
        if child.type == 'identifier':
            # const X = require('...')
            name = _get_text(child, source)
            imports.append(ImportedSymbol(
                local_name=name, original_name='default',
                source_specifier=specifier, resolved_file=resolved_file,
                is_type_only=False, line=line,
            ))
            return

        elif child.type == 'object_pattern':
            # const { X, Y } = require('...')
            for pat_child in child.children:
                if pat_child.type == 'shorthand_property_identifier_pattern':
                    name = _get_text(pat_child, source)
                    imports.append(ImportedSymbol(
                        local_name=name, original_name=name,
                        source_specifier=specifier,
                        resolved_file=resolved_file,
                        is_type_only=False, line=line,
                    ))
                elif pat_child.type == 'pair_pattern':
                    original = None
                    local = None
                    for pc in pat_child.children:
                        if pc.type == 'property_identifier' and original is None:
                            original = _get_text(pc, source)
                        elif pc.type == 'identifier':
                            local = _get_text(pc, source)
                    if original:
                        imports.append(ImportedSymbol(
                            local_name=local or original,
                            original_name=original,
                            source_specifier=specifier,
                            resolved_file=resolved_file,
                            is_type_only=False, line=line,
                        ))
            return


def _extract_require_bindings_from_assignment(assign_node, source: bytes, specifier: str,
                                               resolved_file: Optional[str], line: int,
                                               imports: list):
    """Extract bindings from a bare destructuring assignment: ({ x, y } = require('...')).

    Common in Jest/Mocha tests where modules are re-required inside beforeEach:
      ({ fn } = require('../module'));
      ({ fn: alias } = require('../module'));
    """
    # LHS is the first child before '='
    lhs = None
    for child in assign_node.children:
        if child.type == '=':
            break
        lhs = child

    if lhs is None:
        return

    # Unwrap parenthesized_expression if present
    if lhs.type == 'parenthesized_expression':
        for c in lhs.children:
            if c.type == 'object_pattern':
                lhs = c
                break

    if lhs.type == 'object_pattern':
        for pat_child in lhs.children:
            if pat_child.type == 'shorthand_property_identifier_pattern':
                name = _get_text(pat_child, source)
                imports.append(ImportedSymbol(
                    local_name=name, original_name=name,
                    source_specifier=specifier,
                    resolved_file=resolved_file,
                    is_type_only=False, line=line,
                ))
            elif pat_child.type == 'pair_pattern':
                original = None
                local = None
                for pc in pat_child.children:
                    if pc.type == 'property_identifier' and original is None:
                        original = _get_text(pc, source)
                    elif pc.type == 'identifier':
                        local = _get_text(pc, source)
                if original:
                    imports.append(ImportedSymbol(
                        local_name=local or original,
                        original_name=original,
                        source_specifier=specifier,
                        resolved_file=resolved_file,
                        is_type_only=False, line=line,
                    ))
    elif lhs.type == 'identifier':
        name = _get_text(lhs, source)
        imports.append(ImportedSymbol(
            local_name=name, original_name='default',
            source_specifier=specifier, resolved_file=resolved_file,
            is_type_only=False, line=line,
        ))


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _find_child_text(node, child_type: str, source: bytes) -> Optional[str]:
    """Find the first child of a given type and return its text."""
    for child in node.children:
        if child.type == child_type:
            return _get_text(child, source)
    return None


def _extract_params(func_node, source: bytes) -> List[str]:
    """Extract parameter names from a function declaration."""
    params = []
    for child in func_node.children:
        if child.type == 'formal_parameters':
            for param in child.children:
                if param.type in ('required_parameter', 'optional_parameter'):
                    name = _find_child_text(param, 'identifier', source)
                    if name:
                        params.append(name)
            break
    return params


def _extract_return_type(func_node, source: bytes) -> Optional[str]:
    """Extract return type annotation from a function declaration."""
    for child in func_node.children:
        if child.type == 'type_annotation':
            # Get everything after the colon
            text = _get_text(child, source)
            if text.startswith(':'):
                text = text[1:].strip()
            return text
    return None


# ─── Builder ─────────────────────────────────────────────────────────────────

def _parse_and_extract(file_path: str, scan_root: Path,
                        ts_lang, tsx_lang) -> Tuple[str, List[ExportedSymbol], List[ImportedSymbol]]:
    """Parse a single file and extract structured exports/imports.

    Creates a thread-local parser (tree-sitter parsers are not thread-safe).
    """
    path = Path(file_path)
    language = tsx_lang if path.suffix in ('.tsx', '.jsx') else ts_lang
    parser = Parser(language)

    try:
        with open(file_path, 'rb') as f:
            source = f.read()
        tree = parser.parse(source)
        root = tree.root_node

        exports = _extract_structured_exports(root, source, file_path)
        imports = _extract_structured_imports(root, source, file_path, scan_root)
        method_data = extract_method_data(root, source, file_path)

        return file_path, exports, imports, method_data
    except Exception as e:
        print(f"  ⚠ Symbol extraction failed for {path.name}: {e}", file=sys.stderr)
        return file_path, [], [], FileMethodData(file=file_path)


def build_symbol_table(all_parsed: list, scan_root: Path, workers: int = 64) -> SymbolTable:
    """Build the cross-file symbol table from a list of parsed file results.

    Args:
        all_parsed: list of parse result dicts from CombinedBaseplainper.parse_file()
                    (only the 'file' key is used; ASTs are re-parsed for structured extraction)
        scan_root: absolute path to the scan root directory
        workers: number of parallel workers

    Returns:
        Populated SymbolTable with indexes built.
    """
    ts_lang = Language(ts_typescript.language_typescript())
    tsx_lang = Language(ts_typescript.language_tsx())

    file_paths = [r['file'] for r in all_parsed]
    table = SymbolTable()

    print(f"  🔗 Building symbol table for {len(file_paths)} files...", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(_parse_and_extract, fp, scan_root, ts_lang, tsx_lang): fp
            for fp in file_paths
        }

        method_data_list = []
        for future in as_completed(futures):
            file_path, exports, imports, method_data = future.result()
            method_data_list.append(method_data)
            if exports:
                table.exports[file_path] = exports
            if imports:
                table.imports[file_path] = imports

    table._build_indexes()
    table.method_index = build_method_index(method_data_list)

    total_exports = sum(len(v) for v in table.exports.values())
    total_imports = sum(len(v) for v in table.imports.values())
    internal_imports = sum(
        1 for imps in table.imports.values()
        for imp in imps if imp.resolved_file is not None
    )
    print(f"  ✓ Symbol table: {total_exports} exports, {total_imports} imports "
          f"({internal_imports} internal)", file=sys.stderr)

    return table


def reparse_file(file_path: str, ts_lang=None, tsx_lang=None):
    """Re-parse a single file and return (root_node, source_bytes).

    Convenience function for features that need AST access for specific files
    (e.g., reference extraction, call graph).
    """
    if ts_lang is None:
        ts_lang = Language(ts_typescript.language_typescript())
    if tsx_lang is None:
        tsx_lang = Language(ts_typescript.language_tsx())

    path = Path(file_path)
    language = tsx_lang if path.suffix in ('.tsx', '.jsx') else ts_lang
    parser = Parser(language)

    with open(file_path, 'rb') as f:
        source = f.read()

    tree = parser.parse(source)
    return tree.root_node, source
