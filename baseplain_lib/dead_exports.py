"""
Dead export finder for TypeScript/TSX codebases.

Cross-references every export with every import across the codebase to find
exports that nothing imports. Excludes entry points (pages, routes, layouts)
whose exports are consumed by the framework, not by user code.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import re

from .symbol_table import SymbolTable, ExportedSymbol
from .sink_registry import get_registry


# ─── Severity classification ─────────────────────────────────────────────────

# HIGH: names that strongly suggest an active code path that MUST be called.
# A function named handlePaylinkPaymentComplete with 0 callers is a bug, not dead code.
_HIGH_PREFIXES = ('handle', 'process', 'on', 'execute', 'run', 'dispatch', 'trigger')
_HIGH_SUFFIXES = ('complete', 'callback', 'webhook', 'handler', 'worker', 'listener',
                  'processor', 'consumer', 'subscriber', 'receiver')

# Pattern for functions that are clearly middleware (fn with (req, res) style names)
_MIDDLEWARE_RE = re.compile(r'middleware|Middleware', re.IGNORECASE)


def _classify_dead_severity(name: str, kind: str, file_path: str) -> str:
    """Classify the severity of a dead export.

    HIGH  — names suggesting active call paths (handleX, processX, onX,
             *Complete, *Callback, *Webhook, *Handler, *Worker).
             Dead = likely a missing call rather than unused utility.

    MEDIUM — exported functions that aren't clearly utilities (could be a
              forgotten integration point).

    LOW   — type/interface exports, utility constants, re-exports.
    """
    n = name.lower()

    # Types and interfaces are never HIGH — they're structural, not callable
    if kind in ('type', 'interface', 'enum', 're-export'):
        return 'LOW'

    # Middleware files: exported functions in middleware files get MEDIUM
    if _MIDDLEWARE_RE.search(file_path):
        return 'MEDIUM'

    # HIGH: name starts with a high-signal prefix
    for prefix in _HIGH_PREFIXES:
        if n.startswith(prefix) and len(n) > len(prefix):
            return 'HIGH'

    # HIGH: name ends with a high-signal suffix
    for suffix in _HIGH_SUFFIXES:
        if n.endswith(suffix) and len(n) > len(suffix):
            return 'HIGH'

    # MEDIUM: any exported function (not type/const)
    if kind in ('function',):
        return 'MEDIUM'

    return 'LOW'


def find_dead_exports(
    symbol_table: SymbolTable,
    scan_root: Path,
    extra_entry_patterns: Optional[Set[str]] = None,
    ignore_patterns: Optional[List[str]] = None,
) -> Dict:
    """Find exports that are never imported anywhere.

    Args:
        ignore_patterns: list of path substrings to exclude from reporting
                         (e.g., ['_prototypes', '__tests__'])

    Returns:
        {
            'dead': [{'file': str, 'name': str, 'kind': str, 'line': int}],
            'total_exports': int,
            'total_dead': int,
        }
    """
    # Load entry patterns from stack registry (falls back to Next.js defaults)
    reg = get_registry(scan_root)
    entry_patterns = set(reg.entry_files)
    if extra_entry_patterns:
        entry_patterns.update(extra_entry_patterns)

    if ignore_patterns is None:
        ignore_patterns = []

    dead = []
    total_exports = 0

    for file_path, exports in symbol_table.exports.items():
        filename = Path(file_path).name
        is_entry_file = filename in entry_patterns

        # Skip files matching ignore patterns
        if ignore_patterns:
            rel_path = str(Path(file_path).relative_to(scan_root))
            if any(pat in rel_path for pat in ignore_patterns):
                continue

        # Skip .d.ts ambient declaration files (Bug #12 fix)
        if file_path.endswith('.d.ts'):
            total_exports += len(exports)
            continue

        # Get all symbols imported FROM this file by others
        consumers = symbol_table.import_consumers.get(file_path, {})

        # If anyone does `import * as X` or a template literal import on this file,
        # ALL exports are considered consumed (can't statically determine which ones)
        if '*' in consumers:
            total_exports += len(exports)
            continue

        for sym in exports:
            total_exports += 1

            # Skip re-exports — they're just forwarding, not defining
            if sym.kind == 're-export':
                continue

            # Skip framework-consumed exports in entry point files
            if is_entry_file and (sym.is_default or reg.is_consumed_export(sym.name)):
                continue

            # Check if anyone imports this specific symbol
            importers = consumers.get(sym.name, [])

            # For default exports, also check 'default' key
            if sym.is_default and not importers:
                importers = consumers.get('default', [])

            # CommonJS dot-access: const ctrl = require('./file'); ctrl.method()
            # The import is registered as 'default' but the property access
            # on the default import consumes the named export.
            if not importers and not sym.is_default:
                default_importers = consumers.get('default', [])
                for importer_file in default_importers:
                    # Find ALL local variable names for default imports from this file.
                    # A single file may lazy-require the same module under multiple aliases
                    # (e.g. loyaltyService / loyaltyBdayService / loyaltyRedemptionService
                    # all require('./loyalty.service')).  The old code broke after the first
                    # alias check, missing the others — hence false-positive dead exports.
                    importer_content = None
                    for imp in symbol_table.imports.get(importer_file, []):
                        if imp.resolved_file == file_path and imp.original_name == 'default':
                            try:
                                if importer_content is None:
                                    with open(importer_file, 'r', encoding='utf-8', errors='ignore') as f:
                                        importer_content = f.read(100000)
                                if f'{imp.local_name}.{sym.name}' in importer_content:
                                    importers = [importer_file]
                                    break  # found a consumer — stop checking aliases
                            except Exception:
                                pass
                    if importers:
                        break

            # Self-call check: if the function is called within its own file
            # (e.g. processRefundAdjustments called by runDailyAggregation in
            # the same service), the export is superfluous but the function IS
            # used.  Suppress — the exported name is just over-exposed, not dead.
            if not importers and sym.kind in ('function', 'class'):
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as _f:
                        _self_src = _f.read(200000)
                    # Count occurrences: definition line + at least one call site
                    call_pat = re.compile(rf'\b{re.escape(sym.name)}\s*\(')
                    matches = call_pat.findall(_self_src)
                    # For `function f()` defs the pattern hits the definition too,
                    # so require >1.  For arrow/const defs (`const f = () => {}`)
                    # the definition never matches — require >=1 (any call site).
                    is_arrow_or_expr = bool(re.search(
                        rf'\b(?:const|let|var)\s+{re.escape(sym.name)}\s*=', _self_src
                    ))
                    threshold = 1 if is_arrow_or_expr else 2
                    if len(matches) >= threshold:
                        total_exports -= 1  # was pre-counted; remove from dead set
                        continue
                except Exception:
                    pass

            if not importers:
                rel_path = str(Path(file_path).relative_to(scan_root))
                severity = _classify_dead_severity(sym.name, sym.kind, file_path)
                dead.append({
                    'file': rel_path,
                    'abs_file': file_path,
                    'name': sym.name,
                    'kind': sym.kind,
                    'line': sym.line,
                    'is_type': sym.is_type_only,
                    'severity': severity,
                })

    # Remove structurally-referenced types: if TypeA is imported and has a field
    # of TypeB, TypeB is "used" even without a direct import (Bug #13 fix)
    if dead:
        dead_types = [d for d in dead if d['is_type']]
        if dead_types:
            # Group dead types by file
            dead_by_file = {}
            for d in dead_types:
                dead_by_file.setdefault(d['abs_file'], []).append(d['name'])

            structural_refs = set()
            for file_path_d, dead_names in dead_by_file.items():
                # Get live (non-dead) exports from this file
                all_dead_names = set(dead_names)
                live_names = set(
                    e.name for e in symbol_table.exports.get(file_path_d, [])
                    if e.name not in all_dead_names
                )
                if not live_names:
                    continue
                try:
                    with open(file_path_d, 'r', encoding='utf-8', errors='ignore') as f:
                        file_content = f.read()
                    for dead_name in dead_names:
                        # Check if any live type in the same file references this dead type
                        for live_name in live_names:
                            pattern = re.compile(
                                rf'(?:interface|type)\s+{re.escape(live_name)}\b[^}}]*\b{re.escape(dead_name)}\b',
                                re.DOTALL,
                            )
                            if pattern.search(file_content):
                                structural_refs.add((file_path_d, dead_name))
                                break
                except Exception:
                    continue

            if structural_refs:
                dead = [d for d in dead if (d['abs_file'], d['name']) not in structural_refs]

    # Sort: HIGH first, then MEDIUM, then LOW; within each tier by file+line
    _sev_order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    dead.sort(key=lambda d: (_sev_order.get(d.get('severity', 'LOW'), 2),
                              d['file'], d['line']))

    high = [d for d in dead if d.get('severity') == 'HIGH']
    medium = [d for d in dead if d.get('severity') == 'MEDIUM']
    low = [d for d in dead if d.get('severity') == 'LOW']

    return {
        'dead': dead,
        'total_exports': total_exports,
        'total_dead': len(dead),
        'high': high,
        'medium': medium,
        'low': low,
    }


def format_dead_exports(result: Dict) -> str:
    """Format dead export results for display, grouped by severity tier."""
    dead = result['dead']
    total = result['total_exports']
    count = result['total_dead']
    high = result.get('high', [])
    medium = result.get('medium', [])
    low = result.get('low', [])

    if not dead:
        return (
            f"\n{'═' * 60}\n"
            f"  DEAD EXPORTS: None found\n"
            f"  All {total} exports are imported somewhere.\n"
            f"{'═' * 60}\n"
        )

    lines = [
        f"\n{'═' * 60}",
        f"  DEAD EXPORTS: {count} unused out of {total} total",
        f"  Severity: {len(high)} HIGH  {len(medium)} MEDIUM  {len(low)} LOW",
        f"{'═' * 60}",
    ]

    def _render_group(items: list, label: str, marker: str):
        if not items:
            return
        lines.append(f"\n  {marker} {label} ({len(items)})")
        lines.append(f"  {'─' * 56}")
        current_file = None
        for item in items:
            if item['file'] != current_file:
                current_file = item['file']
                lines.append(f"  {current_file}:")
            kind_tag = item['kind']
            if item['is_type']:
                kind_tag = f"type/{kind_tag}"
            lines.append(f"    :{item['line']:<5} {item['name']} ({kind_tag})")

    _render_group(high, 'HIGH — likely missing call, not dead code', '!')
    _render_group(medium, 'MEDIUM — exported functions with no callers', '~')
    _render_group(low, 'LOW — types, constants, utilities', '·')

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'
