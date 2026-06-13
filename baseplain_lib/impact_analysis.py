"""
Impact analysis for TypeScript/TSX exports.

Given an export name and source file, finds all call sites across the codebase,
showing how each consumer calls the function and what it does with the return value.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import sys

from .symbol_table import (
    SymbolTable, ExportedSymbol, SymbolReference,
    extract_references, reparse_file, _get_text,
)


def _reexports_symbol(file_path, export_name, from_file, symbol_table, scan_root):
    """True if file_path re-exports export_name from from_file.

    Covers `export { X } from './src'` (kind re-export) and
    `export * from './src'` (registered as a bare '*' import). Files that
    define their own symbol under the same name are NOT re-exporters.
    """
    from .graph_resolver import resolve_import

    own_definition = False
    for exp in symbol_table.exports.get(file_path, []):
        if exp.name != export_name:
            continue
        if exp.kind == 're-export' and exp.re_export_source:
            resolved = resolve_import(exp.re_export_source, file_path, str(scan_root))
            if resolved and str(resolved) == from_file:
                return True
        else:
            own_definition = True
    if own_definition:
        return False

    # `export * from from_file` — registered as a '*' import of from_file
    for imp in symbol_table.imports.get(file_path, []):
        if (imp.resolved_file == from_file and imp.local_name == '*'
                and imp.original_name == '*' and not imp.is_type_only):
            return True
    return False


def _analyze_method_impact(method_name, source_file, symbol_table, scan_root):
    """Impact for a class method called via instances (instanceVar.method()).

    Returns a result dict if `method_name` is a class method whose owning class
    is defined in source_file; otherwise None (caller falls through to the
    normal 'not found' error). Restricting to source_file's class keeps
    `--impact X --from <wrong file>` honest.
    """
    mi = getattr(symbol_table, 'method_index', None)
    if mi is None or not mi.is_method(method_name):
        return None
    from .method_index import find_method_call_sites

    # Which class(es) declared in source_file own this method?
    owners_here = {cls for (cls, f, _ln) in mi.method_defs.get(method_name, [])
                   if f == source_file}
    if not owners_here:
        return None

    def_line = next((ln for (cls, f, ln) in mi.method_defs.get(method_name, [])
                     if f == source_file), 0)
    cls_name = sorted(owners_here)[0]

    sites = find_method_call_sites(method_name, None, symbol_table, mi)
    # Keep only call sites that target THIS class (confirmed) or are
    # single-owner 'likely'; drop 'confirmed' hits on a different class and
    # 'unverified' when other classes share the name.
    kept = [s for s in sites
            if (s['resolved_class'] in owners_here)
            or (s['confidence'] == 'likely' and mi.method_owners.get(method_name) == owners_here)]

    call_sites = []
    consumer_files = set()
    for s in kept:
        try:
            rel = str(Path(s['file']).relative_to(scan_root))
        except ValueError:
            rel = s['file']
        consumer_files.add(rel)
        call_sites.append({
            'file': rel,
            'abs_file': s['file'],
            'line': s['line'],
            'col': 0,
            'code': s['code'],
            'context': f"method-call:{s['confidence']}",
            'parent_function': None,
            'local_name': f"{s['receiver']}.{method_name}",
        })
    call_sites.sort(key=lambda s: (s['file'], s['line']))

    export_stub = ExportedSymbol(
        name=method_name, file=source_file, kind=f"method of {cls_name}",
        line=def_line,
    )
    return {
        'export': export_stub,
        'total_consumers': len(consumer_files),
        'call_sites': call_sites,
        'consumer_files': sorted(consumer_files),
        'is_method': True,
    }


def analyze_impact(
    export_name: str,
    source_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
) -> Dict:
    """Analyze the impact of changing an export.

    Args:
        export_name: name of the export to analyze
        source_file: absolute path to the file containing the export
        symbol_table: populated SymbolTable
        scan_root: scan root for relative paths

    Returns:
        {
            'export': ExportedSymbol or None,
            'total_consumers': int,
            'call_sites': [{'file': str, 'line': int, 'code': str, 'context': str,
                           'parent_function': str}],
            'consumer_files': [str],
        }
    """
    # Find the export
    export_sym = symbol_table.find_export(export_name, source_file)
    if not export_sym:
        # Class-method fallback: not a plain export, but maybe a class method
        # only ever called via an instance (`redisClient.setCrawlSession()`).
        method_result = _analyze_method_impact(
            export_name, source_file, symbol_table, scan_root)
        if method_result is not None:
            return method_result
        return {
            'export': None,
            'total_consumers': 0,
            'call_sites': [],
            'consumer_files': [],
            'error': f"Export '{export_name}' not found in {source_file}",
        }

    # Find all files that import this symbol — following barrel re-export
    # chains transitively: Card.tsx imports formatName from lib/index.ts,
    # which re-exports it from lib/utils.ts. Track which file each consumer
    # imported the symbol FROM so call sites resolve against the right import.
    consumer_sources = {}   # consumer_file -> set of files it imports the symbol from
    visited_sources = set()
    pending = [source_file]
    while pending:
        src = pending.pop(0)
        if src in visited_sources:
            continue
        visited_sources.add(src)
        for consumer in symbol_table.get_consumers_of_symbol(src, export_name):
            consumer_sources.setdefault(consumer, set()).add(src)
            if consumer not in visited_sources and \
               _reexports_symbol(consumer, export_name, src, symbol_table, scan_root):
                pending.append(consumer)
        # Star re-export barrels (`export * from src`) never appear under the
        # symbol name in import_consumers — check their '*' imports directly
        for consumer in symbol_table.get_consumers_of_symbol(src, '*'):
            if consumer not in visited_sources and \
               _reexports_symbol(consumer, export_name, src, symbol_table, scan_root):
                pending.append(consumer)
    consumer_files = list(consumer_sources.keys())

    # Also check default import consumers if this is a default export
    if export_sym.is_default:
        default_consumers = symbol_table.get_consumers_of_symbol(source_file, 'default')
        for f in default_consumers:
            consumer_sources.setdefault(f, set()).add(source_file)
        consumer_files = list(set(consumer_files + default_consumers))

    # Namespace import: const service = require('./service'); service.method()
    # Registered as original_name='default' — text-search each default importer
    # for `localName.exportName` to catch CommonJS dot-access callers.
    if not export_sym.is_default:
        default_importers = symbol_table.get_consumers_of_symbol(source_file, 'default')
        consumer_set = set(consumer_files)
        for importer_file in default_importers:
            if importer_file in consumer_set:
                continue
            importer_content = None
            for imp in symbol_table.imports.get(importer_file, []):
                if imp.resolved_file == source_file and imp.original_name == 'default':
                    try:
                        if importer_content is None:
                            with open(importer_file, 'r', encoding='utf-8', errors='ignore') as f:
                                importer_content = f.read(100000)
                        if f'{imp.local_name}.{export_name}' in importer_content:
                            consumer_files.append(importer_file)
                            consumer_set.add(importer_file)
                            consumer_sources.setdefault(importer_file, set()).add(source_file)
                            break
                    except Exception:
                        pass

    # For each consumer file, find all references to the imported name
    call_sites = []

    for consumer_file in consumer_files:
        # Find what local name is used for this import
        local_names = set()        # direct/destructured: import { refund } or const { refund } =
        namespace_aliases = set()  # namespace: const paymentService = require(...)
        via_files = consumer_sources.get(consumer_file) or {source_file}

        for imp in symbol_table.imports.get(consumer_file, []):
            if imp.resolved_file in via_files:
                if imp.original_name == export_name or (export_sym.is_default and imp.original_name == 'default'):
                    local_names.add(imp.local_name)
                elif imp.original_name == 'default':
                    # Namespace import — will search for alias.exportName patterns
                    namespace_aliases.add(imp.local_name)

        if not local_names and not namespace_aliases:
            continue

        rel_path = str(Path(consumer_file).relative_to(scan_root))

        # Re-parse the consumer file and extract references
        try:
            root_node, source_bytes = reparse_file(consumer_file)

            if local_names:
                refs = extract_references(root_node, source_bytes, consumer_file, local_names)
                for ref in refs:
                    call_sites.append({
                        'file': rel_path,
                        'abs_file': consumer_file,
                        'line': ref.line,
                        'col': ref.col,
                        'code': ref.code_snippet,
                        'context': ref.context,
                        'parent_function': ref.parent_function,
                        'local_name': ref.name,
                    })

            # Namespace aliases: scan text for alias.exportName call sites
            if namespace_aliases:
                try:
                    with open(consumer_file, 'r', encoding='utf-8', errors='ignore') as f:
                        lines_list = f.readlines()
                except Exception:
                    lines_list = []

                import re as _re
                for alias in namespace_aliases:
                    pat = _re.compile(rf'\b{_re.escape(alias)}\.{_re.escape(export_name)}\b')
                    for i, line in enumerate(lines_list):
                        if pat.search(line):
                            call_sites.append({
                                'file': rel_path,
                                'abs_file': consumer_file,
                                'line': i + 1,
                                'col': 0,
                                'code': line.rstrip(),
                                'context': 'CALL',
                                'parent_function': '',
                                'local_name': f'{alias}.{export_name}',
                            })

        except Exception as e:
            print(f"  ⚠ Impact scan failed for {Path(consumer_file).name}: {e}",
                  file=sys.stderr)

    # Sort by file then line
    call_sites.sort(key=lambda s: (s['file'], s['line']))

    # Deduplicate consumer file list for summary
    rel_consumers = sorted(set(
        str(Path(f).relative_to(scan_root)) for f in consumer_files
    ))

    return {
        'export': export_sym,
        'total_consumers': len(consumer_files),
        'call_sites': call_sites,
        'consumer_files': rel_consumers,
    }


def format_impact(result: Dict, max_sites: int = 50) -> str:
    """Format impact analysis results for display."""
    export = result.get('export')

    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    if not export:
        return "\n  ⚠ Export not found.\n"

    # Build signature string
    sig = export.name
    if export.params:
        sig += f"({', '.join(export.params)})"
    if export.return_type:
        sig += f" → {export.return_type}"

    lines = [
        f"\n{'═' * 60}",
        f"  IMPACT ANALYSIS: {export.name}",
        f"{'═' * 60}",
        f"  Source:    {Path(export.file).name}:{export.line}",
        f"  Kind:      {export.kind}",
        f"  Signature: {sig}",
        f"  Consumers: {result['total_consumers']} files, {len(result['call_sites'])} references",
        "",
    ]

    # Group call sites by file
    current_file = None
    displayed = 0
    for site in result['call_sites']:
        if displayed >= max_sites:
            remaining = len(result['call_sites']) - displayed
            lines.append(f"\n  ... and {remaining} more references")
            break

        if site['file'] != current_file:
            current_file = site['file']
            lines.append(f"  {current_file}:")

        ctx_tag = site['context']
        parent = f" in {site['parent_function']}()" if site['parent_function'] else ""
        code = site['code']
        if len(code) > 100:
            code = code[:97] + "..."

        lines.append(f"    :{site['line']:<5} [{ctx_tag}]{parent}")
        lines.append(f"           {code}")
        displayed += 1

    lines.append(f"{'═' * 60}")
    return '\n'.join(lines) + '\n'
