"""
Architecture boundary enforcement for baseplain.

Validates that imports respect declared domain boundaries.
Reads rules from .baseplain/boundaries.yaml, checks every import
in the codebase against those rules, reports violations.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import sys

try:
    import yaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False

import json

from .symbol_table import SymbolTable


def check_boundaries(
    symbol_table: SymbolTable,
    annotation_map: Dict[str, Dict[str, str]],
    scan_root: Path,
    rule_filter: Optional[str] = None,
) -> Dict:
    """Check all imports against architecture boundary rules.

    Args:
        symbol_table: populated SymbolTable with imports
        annotation_map: {abs_file_path: {TAG: value}}
        scan_root: scan root for relative paths
        rule_filter: if set, only check rules whose name contains this string

    Returns:
        {
            'rules': [{'name': str, 'violations': int}],
            'violations': [{'rule': str, 'file': str, 'line': int,
                           'import': str, 'from_domain': str, 'to_domain': str}],
            'total_rules': int,
            'total_violations': int,
            'passing': int,
        }
    """
    # Load config
    config = _load_config(scan_root)
    if config is None:
        return {'error': 'No boundary config found. Run --init-boundaries to generate one, '
                         'or create .baseplain/boundaries.yaml manually.'}

    rules = config.get('boundaries', [])
    if not rules:
        return {'error': 'No rules defined in boundaries config.'}

    if rule_filter:
        rules = [r for r in rules if rule_filter.lower() in r.get('name', '').lower()]
        if not rules:
            return {'error': f'No rules matching "{rule_filter}" found.'}

    # Build domain lookup: file_path → domain string
    domain_map = {}
    for fp, ann in annotation_map.items():
        domain = ann.get('DOMAIN', '')
        if domain:
            domain_map[fp] = domain.split(',')[0].strip().lower()

    # Build reverse: domain → set of file paths
    domain_files = {}
    for fp, dom in domain_map.items():
        domain_files.setdefault(dom, set()).add(fp)

    # Check each rule
    results = []
    all_violations = []

    for rule in rules:
        name = rule.get('name', '<unnamed>')
        from_spec = rule.get('from', {})
        cannot_spec = rule.get('cannot_import', {})

        # Find source files matching the "from" spec
        source_files = _match_files(from_spec, domain_map, domain_files, scan_root, symbol_table)

        # Find forbidden targets
        forbidden_domains = set(d.lower() for d in cannot_spec.get('domains', []))
        forbidden_paths = cannot_spec.get('paths', [])

        # Check each source file's imports
        rule_violations = []
        for src_file in source_files:
            imports = symbol_table.imports.get(src_file, [])
            src_rel = str(Path(src_file).relative_to(scan_root))

            for imp in imports:
                if not imp.resolved_file:
                    continue

                target_rel = str(Path(imp.resolved_file).relative_to(scan_root))
                target_domain = domain_map.get(imp.resolved_file, '')

                violated = False
                violation_detail = ''

                # Check domain violations
                if forbidden_domains and target_domain in forbidden_domains:
                    violated = True
                    src_domain = domain_map.get(src_file, '<no domain>')
                    violation_detail = f'@DOMAIN: {src_domain} → imports from @DOMAIN: {target_domain}'

                # Check path violations
                if not violated and forbidden_paths:
                    for fp in forbidden_paths:
                        if fp in target_rel:
                            violated = True
                            violation_detail = f'imports from forbidden path: {fp}'
                            break

                if violated:
                    rule_violations.append({
                        'rule': name,
                        'file': src_rel,
                        'line': imp.line,
                        'import': imp.source_specifier,
                        'detail': violation_detail,
                    })

        results.append({
            'name': name,
            'violations': len(rule_violations),
        })
        all_violations.extend(rule_violations)

    passing = sum(1 for r in results if r['violations'] == 0)

    return {
        'rules': results,
        'violations': all_violations,
        'total_rules': len(results),
        'total_violations': len(all_violations),
        'passing': passing,
    }


def init_boundaries(
    symbol_table: SymbolTable,
    annotation_map: Dict[str, Dict[str, str]],
    scan_root: Path,
) -> str:
    """Generate a starter boundaries config from current @DOMAIN usage.

    Analyzes which domains import from which, generates rules for
    cross-domain boundaries that don't currently have imports.
    """
    # Build domain → files mapping
    domain_files = {}
    domain_map = {}
    for fp, ann in annotation_map.items():
        domain = ann.get('DOMAIN', '')
        if domain:
            dom = domain.split(',')[0].strip().lower()
            domain_map[fp] = dom
            domain_files.setdefault(dom, set()).add(fp)

    # Build domain → imports-from-domains matrix
    imports_matrix = {}  # (from_domain, to_domain) → count
    for fp, dom in domain_map.items():
        for imp in symbol_table.imports.get(fp, []):
            if imp.resolved_file and imp.resolved_file in domain_map:
                target_dom = domain_map[imp.resolved_file]
                if target_dom != dom:
                    key = (dom, target_dom)
                    imports_matrix[key] = imports_matrix.get(key, 0) + 1

    # Get all domains
    all_domains = sorted(domain_files.keys())

    # Generate rules for boundaries that DON'T have current imports
    rules = []
    for from_dom in all_domains:
        forbidden = []
        for to_dom in all_domains:
            if from_dom == to_dom:
                continue
            if (from_dom, to_dom) not in imports_matrix:
                forbidden.append(to_dom)

        if forbidden:
            rules.append({
                'name': f'{from_dom} does not import from {", ".join(forbidden[:3])}{"..." if len(forbidden) > 3 else ""}',
                'from': {'domains': [from_dom]},
                'cannot_import': {'domains': forbidden},
                'comment': f'Current state: 0 imports (clean boundary)',
            })

    # Build YAML output
    lines = [
        '# Architecture boundary rules',
        '# Auto-generated from current codebase state',
        '# Review and remove rules that don\'t apply',
        f'# Generated from {len(all_domains)} domains, {len(imports_matrix)} cross-domain import pairs',
        '',
        'boundaries:',
    ]

    for rule in rules:
        lines.append(f'  - name: "{rule["name"]}"')
        lines.append(f'    from:')
        lines.append(f'      domains: {json.dumps(rule["from"]["domains"])}')
        lines.append(f'    cannot_import:')
        lines.append(f'      domains: {json.dumps(rule["cannot_import"]["domains"])}')
        lines.append(f'    # {rule["comment"]}')
        lines.append('')

    # Also show current cross-domain imports for reference
    lines.append('# Current cross-domain imports (for reference):')
    for (from_dom, to_dom), count in sorted(imports_matrix.items()):
        lines.append(f'# {from_dom} → {to_dom}: {count} imports')

    return '\n'.join(lines)


def _match_files(spec: Dict, domain_map: Dict, domain_files: Dict,
                  scan_root: Path, symbol_table: SymbolTable) -> Set[str]:
    """Find files matching a from/cannot_import spec."""
    matched = set()

    # Match by domain
    for dom in spec.get('domains', []):
        dom_lower = dom.lower()
        for fp in domain_files.get(dom_lower, set()):
            matched.add(fp)

    # Match by path
    for path_pattern in spec.get('paths', []):
        all_files = set(symbol_table.exports.keys()) | set(symbol_table.imports.keys())
        for fp in all_files:
            try:
                rel = str(Path(fp).relative_to(scan_root))
                if path_pattern in rel:
                    matched.add(fp)
            except ValueError:
                continue

    return matched


def _load_config(scan_root: Path) -> Optional[Dict]:
    """Load boundary config from .baseplain/boundaries.yaml or .json."""
    baseplain_dir = scan_root / '.baseplain'

    # Try YAML first
    yaml_path = baseplain_dir / 'boundaries.yaml'
    yml_path = baseplain_dir / 'boundaries.yml'
    json_path = baseplain_dir / 'boundaries.json'

    for path in (yaml_path, yml_path):
        if path.exists():
            try:
                with open(path, 'r') as f:
                    if _YAML_AVAILABLE:
                        return yaml.safe_load(f)
                    else:
                        # Fallback: simple YAML subset parser
                        return _parse_simple_yaml(f.read())
            except Exception as e:
                print(f"  ⚠ Error loading {path.name}: {e}", file=sys.stderr)
                return None

    if json_path.exists():
        try:
            with open(json_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"  ⚠ Error loading boundaries.json: {e}", file=sys.stderr)
            return None

    return None


def _parse_simple_yaml(text: str) -> Dict:
    """Parse a minimal YAML subset (enough for our boundaries config).

    Handles: top-level key, list of objects with string/array values.
    NOT a full YAML parser — just enough for the boundary config format.
    """
    import re
    result = {'boundaries': []}
    current_rule = None
    current_section = None

    for line in text.split('\n'):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue

        # Top-level list item: - name: "..."
        m = re.match(r'^-\s+name:\s*"([^"]*)"', stripped)
        if m:
            current_rule = {'name': m.group(1), 'from': {}, 'cannot_import': {}}
            result['boundaries'].append(current_rule)
            current_section = None
            continue

        if current_rule is None:
            continue

        # Section headers: from: / cannot_import:
        if stripped == 'from:':
            current_section = 'from'
            continue
        if stripped in ('cannot_import:', 'cannot-import:'):
            current_section = 'cannot_import'
            continue

        # Array values: domains: ["x", "y"] or paths: ["x"]
        m = re.match(r'(domains|paths):\s*(\[.*\])', stripped)
        if m and current_section:
            key = m.group(1)
            try:
                value = json.loads(m.group(2))
                current_rule[current_section][key] = value
            except json.JSONDecodeError:
                pass

    return result


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_boundaries(result: Dict) -> str:
    """Format boundary check results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    # Verdict first — output may be truncated from the bottom
    total = result['total_rules']
    passing = result['passing']
    violations_count = result['total_violations']

    if violations_count == 0:
        verdict = f"RESULT: ALL {total} rules pass. No violations."
    else:
        verdict = f"RESULT: {passing} of {total} rules pass. {violations_count} violations found."

    lines = [
        f"\n{'═' * 60}",
        f"  BOUNDARY CHECK",
        f"{'═' * 60}",
        f"  {verdict}",
        f"  Rules loaded: {total}",
        "",
    ]

    # Rule summary — failing rules first
    failing_rules = [r for r in result['rules'] if r['violations'] > 0]
    passing_rules = [r for r in result['rules'] if r['violations'] == 0]
    for rule in failing_rules:
        lines.append(f"  ✗ {rule['name']} ({rule['violations']} violations)")

    # Violations detail
    violations = result['violations']
    if violations:
        lines.append(f"\n  VIOLATIONS:")
        current_rule = None
        for v in violations:
            if v['rule'] != current_rule:
                current_rule = v['rule']
                lines.append(f"\n    Rule: \"{current_rule}\"")

            lines.append(f"    {v['file']}:")
            lines.append(f"      :{v['line']:<5} import '{v['import']}'")
            lines.append(f"             {v['detail']}")

    # Passing rules after the failures
    if passing_rules:
        if failing_rules:
            lines.append("")
        for rule in passing_rules:
            lines.append(f"  ✓ {rule['name']} (0 violations)")

    # Summary (repeated at the bottom for readers scanning the end)
    lines.append(f"\n  {'═' * 56}")
    lines.append(f"  {verdict}")
    lines.append(f"  {'═' * 56}")

    return '\n'.join(lines) + '\n'
