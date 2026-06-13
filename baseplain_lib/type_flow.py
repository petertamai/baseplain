"""
Type flow visualization for TypeScript/TSX codebases.

Tracks where a type is defined, imported, used in annotations, cast,
serialized, and deserialized. Detects type safety gaps.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import re
import sys

from .symbol_table import SymbolTable, reparse_file, _get_text


def trace_type_flow(
    type_name: str,
    symbol_table: SymbolTable,
    scan_root: Path,
) -> Dict:
    """Track a type through the codebase.

    Args:
        type_name: name of the type to trace
        symbol_table: populated SymbolTable
        scan_root: for relative paths

    Returns:
        {
            'type_name': str,
            'definition': {'file': str, 'line': int, 'kind': str} or None,
            'usages': [{'file': str, 'line': int, 'context': str, 'code': str}],
            'safety_gaps': [{'file': str, 'line': int, 'issue': str, 'code': str}],
        }
    """
    # Find the type definition
    definition = None
    exports = symbol_table.find_exports_by_name(type_name)
    for exp in exports:
        if exp.kind in ('type', 'interface', 'class', 'enum'):
            definition = {
                'file': str(Path(exp.file).relative_to(scan_root)),
                'abs_file': exp.file,
                'line': exp.line,
                'kind': exp.kind,
            }
            break

    # Find all files that import this type
    importer_files = set()
    for file_path, imports in symbol_table.imports.items():
        for imp in imports:
            if imp.original_name == type_name or imp.local_name == type_name:
                importer_files.add(file_path)

    # Also include the definition file
    if definition:
        importer_files.add(definition['abs_file'])

    # Scan each file for type usage patterns
    usages = []
    safety_gaps = []

    for file_path in importer_files:
        try:
            _scan_type_usage(file_path, type_name, scan_root, usages, safety_gaps)
        except Exception as e:
            print(f"  ⚠ Type flow scan failed for {Path(file_path).name}: {e}",
                  file=sys.stderr)

    usages.sort(key=lambda u: (u['file'], u['line']))
    safety_gaps.sort(key=lambda g: (g['file'], g['line']))

    return {
        'type_name': type_name,
        'definition': definition,
        'usages': usages,
        'safety_gaps': safety_gaps,
        'total_files': len(importer_files),
    }


def _scan_type_usage(file_path: str, type_name: str, scan_root: Path,
                      usages: list, safety_gaps: list):
    """Scan a file for type usage, casts, and safety gaps."""
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()

    rel_path = str(Path(file_path).relative_to(scan_root))
    lines = content.split('\n')

    for i, line in enumerate(lines):
        line_num = i + 1
        stripped = line.strip()

        # Skip import/export lines
        if stripped.startswith('import ') or stripped.startswith('export '):
            continue

        if type_name not in line:
            continue

        # Type annotation: variable: TypeName
        if re.search(rf':\s*{re.escape(type_name)}[\[\]<>,\s;)]', line):
            usages.append({
                'file': rel_path,
                'line': line_num,
                'context': 'type_annotation',
                'code': stripped[:120],
            })

        # Type assertion: as TypeName
        if re.search(rf'\bas\s+{re.escape(type_name)}\b', line):
            usages.append({
                'file': rel_path,
                'line': line_num,
                'context': 'type_assertion',
                'code': stripped[:120],
            })
            # Check for unsafe casts: as unknown as TypeName
            if 'as unknown as' in line or 'as any as' in line:
                safety_gaps.append({
                    'file': rel_path,
                    'line': line_num,
                    'issue': 'Unsafe double cast bypasses type checking',
                    'code': stripped[:120],
                })

        # Generic type usage: SomeGeneric<TypeName>
        if re.search(rf'<{re.escape(type_name)}[>,\s]', line):
            usages.append({
                'file': rel_path,
                'line': line_num,
                'context': 'generic_param',
                'code': stripped[:120],
            })

        # Array type: TypeName[]
        if re.search(rf'{re.escape(type_name)}\s*\[\]', line):
            usages.append({
                'file': rel_path,
                'line': line_num,
                'context': 'array_type',
                'code': stripped[:120],
            })

        # JSON.stringify with the type (potential serialization point)
        if 'JSON.stringify' in line:
            usages.append({
                'file': rel_path,
                'line': line_num,
                'context': 'serialization',
                'code': stripped[:120],
            })
            safety_gaps.append({
                'file': rel_path,
                'line': line_num,
                'issue': 'Type serialized to JSON string — type safety lost',
                'code': stripped[:120],
            })

        # JSON.parse near the type (potential deserialization)
        if 'JSON.parse' in line:
            usages.append({
                'file': rel_path,
                'line': line_num,
                'context': 'deserialization',
                'code': stripped[:120],
            })
            # Check if there's a cast back
            if f'as {type_name}' not in line and f'as unknown' not in line:
                safety_gaps.append({
                    'file': rel_path,
                    'line': line_num,
                    'issue': 'JSON.parse without type assertion — returns unknown',
                    'code': stripped[:120],
                })


def format_type_flow(result: Dict) -> str:
    """Format type flow results."""
    lines = [
        f"\n{'═' * 60}",
        f"  TYPE FLOW: {result['type_name']}",
        f"{'═' * 60}",
    ]

    defn = result['definition']
    if defn:
        lines.append(f"  Definition: {defn['file']}:{defn['line']} ({defn['kind']})")
    else:
        lines.append(f"  Definition: not found as export")

    lines.append(f"  Used in {result['total_files']} files, {len(result['usages'])} references")
    lines.append("")

    # Usages grouped by context type
    by_context = {}
    for u in result['usages']:
        by_context.setdefault(u['context'], []).append(u)

    context_labels = {
        'type_annotation': 'Type Annotations',
        'type_assertion': 'Type Assertions (casts)',
        'generic_param': 'Generic Parameters',
        'array_type': 'Array Types',
        'serialization': 'Serialization Points',
        'deserialization': 'Deserialization Points',
    }

    for ctx, label in context_labels.items():
        items = by_context.get(ctx, [])
        if items:
            lines.append(f"  {label} ({len(items)}):")
            for u in items[:10]:
                code = u['code']
                if len(code) > 90:
                    code = code[:87] + '...'
                lines.append(f"    {u['file']}:{u['line']}")
                lines.append(f"      {code}")
            if len(items) > 10:
                lines.append(f"    ... and {len(items) - 10} more")
            lines.append("")

    # Safety gaps
    gaps = result['safety_gaps']
    if gaps:
        lines.append(f"  TYPE SAFETY GAPS ({len(gaps)}):")
        for g in gaps:
            lines.append(f"    ⚠ {g['file']}:{g['line']}")
            lines.append(f"      {g['issue']}")
            code = g['code']
            if len(code) > 90:
                code = code[:87] + '...'
            lines.append(f"      {code}")
        lines.append("")

    lines.append(f"{'═' * 60}")
    return '\n'.join(lines) + '\n'
