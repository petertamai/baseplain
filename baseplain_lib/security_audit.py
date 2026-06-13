"""
Security audit for TypeScript/TSX codebases.

Auto-discovers untrusted input entry points (API routes, AI responses,
webhooks, URL params), traces data flow to sinks, classifies findings
as CRITICAL/WARNING/PASSED, and reports boundary crossings.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set, Tuple
import re
import sys

from .symbol_table import SymbolTable, reparse_file, _get_text
from .call_graph import _find_function_node, _collect_member_parts
from .data_flow import (
    _walk_flow, _find_source, _collect_statements,
    _extract_fetch_info, FETCH_WRITE_METHODS,
)
from .sink_registry import get_registry
from .sink_detector import classify_call

_reg = None  # set at the start of each security_audit() call
_sec_config: Dict = {}  # loaded from .baseplain/security.yaml

CAST_PATTERN = re.compile(r'\bas\s+[A-Z]\w+')


# ─── security.yaml loader ─────────────────────────────────────────────────────

def _load_security_config(scan_root: Path) -> Dict:
    """Load .baseplain/security.yaml, returning empty dict if absent."""
    import copy
    candidates = [
        scan_root / '.baseplain' / 'security.yaml',
        scan_root / '.baseplain' / 'security.yml',
        scan_root.parent / '.baseplain' / 'security.yaml',
    ]
    for path in candidates:
        if path.exists():
            try:
                import yaml
                with open(path, 'r', encoding='utf-8') as f:
                    data = yaml.safe_load(f) or {}
                print(f"  🔐 Loaded security config: {path}", file=sys.stderr)
                return data
            except ImportError:
                # Minimal YAML parser for simple lists
                data: Dict = {}
                current_key = None
                try:
                    with open(path, 'r', encoding='utf-8') as f:
                        for raw_line in f:
                            line = raw_line.rstrip()
                            if not line or line.lstrip().startswith('#'):
                                continue
                            if not line.startswith(' ') and ':' in line:
                                key, _, val = line.partition(':')
                                key = key.strip()
                                val = val.strip().strip('"\'')
                                if val and val.lower() not in ('', 'true', 'false', 'null'):
                                    data[key] = val
                                elif val.lower() == 'true':
                                    data[key] = True
                                elif val.lower() == 'false':
                                    data[key] = False
                                else:
                                    data[key] = []
                                    current_key = key
                            elif line.startswith('  - ') and current_key:
                                val = line.strip().lstrip('- ').strip('"\'')
                                if isinstance(data.get(current_key), list):
                                    data[current_key].append(val)
                except Exception:
                    pass
                print(f"  🔐 Loaded security config: {path}", file=sys.stderr)
                return data
            except Exception:
                pass
    return {}  # as SomeType


# ─── Core audit ──────────────────────────────────────────────────────────────

def security_audit(
    symbol_table: SymbolTable,
    annotation_map: Dict[str, Dict[str, str]],
    scan_root: Path,
    scope: str = 'all',
    critical_only: bool = False,
) -> Dict:
    """Run security audit across the codebase.

    Args:
        symbol_table: populated SymbolTable
        annotation_map: {abs_file_path: {TAG: value}}
        scan_root: scan root for relative paths
        scope: 'all', 'api', or 'ai'
        critical_only: if True, only report CRITICAL issues

    Returns:
        {
            'entries_scanned': int,
            'critical': [...],
            'warnings': [...],
            'passed_count': int,
            'passed_summary': {...},
            'boundary_crossings': [...],
        }
    """
    # Load stack-aware registry and project security config
    global _reg, _sec_config
    _reg = get_registry(scan_root)
    _sec_config = _load_security_config(scan_root)

    # Step 1: Discover entry points
    print(f"  🔒 Discovering entry points...", file=sys.stderr)
    entries = _discover_entry_points(symbol_table, scan_root, scope)
    print(f"  🔒 Found {len(entries)} entry points, auditing...", file=sys.stderr)

    # Step 1.5: Build middleware map (Express-style only)
    middleware_map = _build_middleware_map(entries, symbol_table, scan_root)
    if middleware_map:
        print(f"  🔒 Mapped {len(middleware_map)} controller functions to route middleware", file=sys.stderr)

    # Step 2: Audit each entry point
    critical = []
    warnings = []
    passed_count = 0
    passed_by_type = {}

    for entry in entries:
        try:
            result = _audit_entry_point(entry, symbol_table, scan_root, middleware_map)

            if result['severity'] == 'critical':
                critical.append(result)
            elif result['severity'] == 'warning':
                warnings.append(result)
            else:
                passed_count += 1
                etype = entry['input_type']
                passed_by_type[etype] = passed_by_type.get(etype, 0) + 1
        except Exception as e:
            # Never crash the audit on a single file
            pass

    # Step 3: Boundary crossing analysis
    boundary_crossings = _check_boundary_crossings(
        critical + warnings, annotation_map, scan_root,
    )

    return {
        'entries_scanned': len(entries),
        'critical': critical,
        'warnings': [] if critical_only else warnings,
        'passed_count': passed_count,
        'passed_summary': passed_by_type,
        'boundary_crossings': boundary_crossings,
    }


# ─── Step 1: Entry point discovery ───────────────────────────────────────────

def _discover_entry_points(symbol_table: SymbolTable, scan_root: Path,
                            scope: str) -> List[Dict]:
    """Discover untrusted input entry points."""
    entries = []
    all_files = set(symbol_table.exports.keys()) | set(symbol_table.imports.keys())

    for file_path in all_files:
        rel = str(Path(file_path).relative_to(scan_root))

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(30000)  # first 30KB
        except Exception:
            continue

        is_route = _reg.is_route_file(rel) if _reg else ('route.ts' in rel or 'route.tsx' in rel)
        handler_names = _reg.handler_names if _reg else ['POST', 'PUT', 'DELETE', 'PATCH']
        input_pats = _reg.input_patterns if _reg else [
            {'text': 'request.json()', 'var': 'body', 'type': 'api_body'},
            {'text': 'req.json()', 'var': 'body', 'type': 'api_body'},
            {'text': 'request.formData()', 'var': 'formData', 'type': 'form_data'},
        ]

        # API route handlers with request body
        if is_route and (scope in ('all', 'api')):
            if handler_names:
                # Next.js / SvelteKit style: named export functions (POST, PUT, etc.)
                for handler in handler_names:
                    if f'function {handler}' in content or f'{handler} =' in content:
                        for i, line in enumerate(content.split('\n')):
                            matched = False
                            for pat in input_pats:
                                if pat['text'] in line:
                                    entries.append({
                                        'file': file_path,
                                        'rel_file': rel,
                                        'function': handler,
                                        'line': i + 1,
                                        'input_var': pat['var'],
                                        'input_type': pat['type'],
                                        'pattern': pat['text'],
                                    })
                                    matched = True
                                    break
                            if matched:
                                break
            else:
                # Express / Fastify / Hono style: req.body in controller/route files
                # Find each unique handler function that accesses untrusted input
                seen_functions = set()
                lines_list = content.split('\n')
                for i, line in enumerate(lines_list):
                    for pat in input_pats:
                        if pat['text'] in line:
                            func_name = _find_enclosing_function(content, i)
                            if func_name not in seen_functions:
                                seen_functions.add(func_name)
                                entries.append({
                                    'file': file_path,
                                    'rel_file': rel,
                                    'function': func_name,
                                    'line': i + 1,
                                    'input_var': pat['var'],
                                    'input_type': pat['type'],
                                    'pattern': pat['text'],
                                })
                            break

        # AI response handlers (functionCalls args)
        ai_markers = _reg.ai_response_markers if _reg else ['.args', 'functionCall', 'fc.']
        if scope in ('all', 'ai'):
            for i, line in enumerate(content.split('\n')):
                if any(m in line for m in ai_markers) and any(m in content for m in ai_markers):
                    stripped = line.strip()
                    if stripped.startswith('//') or stripped.startswith('*'):
                        continue
                    if 'args' in stripped and ('=' in stripped or 'payload' in stripped.lower()):
                        entries.append({
                            'file': file_path,
                            'rel_file': rel,
                            'function': _find_enclosing_function(content, i),
                            'line': i + 1,
                            'input_var': 'args',
                            'input_type': 'ai_response',
                            'pattern': 'functionCall.args',
                        })
                        break

    # Broad discovery: find handlers in ANY file that accesses untrusted input.
    # Runs when: (a) Express-style framework (no named export handlers), OR
    # (b) fewer than 5 entry points found so far (fallback for TS Express projects
    #     where routes and controllers are in separate files)
    few_entries = len(entries) < 5
    express_style = _reg and not _reg.handler_names
    if scope in ('all', 'api') and (express_style or few_entries):
        seen_files = set(e['file'] for e in entries)
        seen_functions_global = set((e['file'], e['function']) for e in entries)
        for file_path in all_files:
            if file_path in seen_files:
                continue
            rel = str(Path(file_path).relative_to(scan_root))

            # Skip test files and type definition files
            if '__test' in rel.lower() or '.test.' in rel or '.spec.' in rel or '.d.ts' in rel:
                continue

            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read(30000)
            except Exception:
                continue

            # Check: does this file access untrusted input?
            # Look for req.body, request.json(), req.files, etc.
            has_input = any(pat['text'] in content for pat in input_pats)
            if not has_input:
                continue

            # Also accept files with route definitions (app.post, router.get, etc.)
            # or handler signatures ((req, res), (req: Request))
            is_handler_file = (
                'req.body' in content or 'req.files' in content or 'req.file' in content or
                'request.json()' in content or 'request.formData()' in content or
                '(req, res' in content or '(req: Request' in content or
                'app.post(' in content or 'router.post(' in content
            )
            if not is_handler_file:
                continue

            # Scan for input patterns — each unique function is an entry point
            seen_functions = set()
            for i, line in enumerate(content.split('\n')):
                for pat in input_pats:
                    if pat['text'] in line:
                        func_name = _find_enclosing_function(content, i)
                        key = (file_path, func_name)
                        if func_name not in seen_functions and key not in seen_functions_global:
                            seen_functions.add(func_name)
                            seen_functions_global.add(key)
                            entries.append({
                                'file': file_path,
                                'rel_file': rel,
                                'function': func_name,
                                'line': i + 1,
                                'input_var': pat['var'],
                                'input_type': pat['type'],
                                'pattern': pat['text'],
                            })
                        break

    return entries


def _find_enclosing_function(content: str, line_idx: int) -> str:
    """Find the function name that encloses a given line.

    Handles ES modules, CommonJS, and Express controller patterns:
      function X()                     → X
      const X = async () =>            → X
      export async function X()        → X
      exports.X = async (req, res) =>  → X
      module.exports.X = function()    → X
      X: async (req, res) =>           → X  (object method in controller)
    """
    lines = content.split('\n')
    for i in range(line_idx, -1, -1):
        line = lines[i]
        # ES module: export function X / async function X / function X
        m = re.search(r'(?:export\s+)?(?:async\s+)?function\s+(\w+)', line)
        if m:
            return m.group(1)
        # const/let/var X = ...
        m = re.search(r'(?:const|let|var)\s+(\w+)\s*=', line)
        if m:
            return m.group(1)
        # CommonJS: exports.X = / module.exports.X =
        m = re.search(r'(?:module\.)?exports\.(\w+)\s*=', line)
        if m:
            return m.group(1)
        # Object method: X: async (req, res) => { / X: function(
        m = re.search(r'^\s+(\w+)\s*:\s*(?:async\s+)?(?:function|\()', line)
        if m:
            return m.group(1)
    return '<unknown>'


# ─── Step 1.5: Middleware-chain resolution ──────────────────────────────────

_MW_VALIDATION_RE = re.compile(
    r'\b\w*[Vv]alidat\w*\s*\('       # validateBody(, validateMenuItem(, etc.
    r'|\b\w*[Ss]anitiz\w*\s*\('      # sanitizeBody(, sanitizeInput(
    r'|\bcelebrate\s*\('              # celebrate({ body: schema })
    r'|\bcheckSchema\s*\('            # express-validator checkSchema
    r'|\bbody\s*\(\s*[\'"]'           # express-validator body('field')
    r'|\bcheck\s*\(\s*[\'"]'          # express-validator check('field')
    r'|\bpick\s*\(',                  # pick(req.body, FIELDS)
    re.IGNORECASE,
)


def _build_middleware_map(entries: List[Dict], symbol_table: SymbolTable,
                          scan_root: Path) -> Dict:
    """Build (controller_file, function) → [middleware] map by scanning route files.

    For each controller with entry points, finds its route file importers via
    the symbol table, then scans route lines for validation middleware before
    the controller handler reference.

    Only runs for Express-style frameworks (empty handler_names).
    """
    if _reg and _reg.handler_names:
        return {}  # Next.js/SvelteKit — no middleware chains

    mw_map = {}
    ctrl_files = set(e['file'] for e in entries)
    route_cache = {}  # importer_path → content

    for ctrl_file in ctrl_files:
        importers = symbol_table.get_importers_of(ctrl_file)

        for importer in importers:
            try:
                rel = str(Path(importer).relative_to(scan_root))
            except ValueError:
                continue
            if not (_reg and _reg.is_route_file(rel)):
                continue

            # Read route file (cached)
            if importer not in route_cache:
                try:
                    with open(importer, 'r', encoding='utf-8', errors='ignore') as f:
                        route_cache[importer] = f.read(30000)
                except Exception:
                    route_cache[importer] = ''
            content = route_cache[importer]
            if not content:
                continue

            # Build local_name → export_names mapping for this controller
            func_refs = {}  # text to search for → original export name
            for imp in symbol_table.imports.get(importer, []):
                if imp.resolved_file != ctrl_file:
                    continue
                if imp.original_name == 'default' or imp.original_name == '*':
                    # Default import: const ctrl = require('./controller')
                    # Need to check ctrl.exportName patterns
                    for exp in symbol_table.exports.get(ctrl_file, []):
                        if not exp.is_default:
                            func_refs[f'{imp.local_name}.{exp.name}'] = exp.name
                else:
                    # Destructured: const { create } = require('./controller')
                    func_refs[imp.local_name] = imp.original_name

            # Scan route lines for handler references + middleware
            lines = content.split('\n')
            for i, line in enumerate(lines):
                for ref_text, func_name in func_refs.items():
                    if ref_text not in line:
                        continue

                    # Found handler on this line — scan window for validation MW
                    # Include 3 lines before for multiline/chained route defs
                    window = '\n'.join(lines[max(0, i - 3):i + 1])
                    m = _MW_VALIDATION_RE.search(window)
                    if m:
                        key = (ctrl_file, func_name)
                        mw_map.setdefault(key, []).append({
                            'middleware': m.group(0).rstrip('(').strip(),
                            'route_file': rel,
                            'line': i + 1,
                        })

    return mw_map


def _find_function_end(lines: list, func_start: int) -> int:
    """Find where a function body ends using brace counting.

    More accurate than 'next export' heuristic — works for CommonJS,
    ES modules, and object method patterns.
    """
    brace_count = 0
    started = False

    for i in range(func_start, len(lines)):
        line = lines[i]
        # Skip single-line comments and strings (rough but effective)
        in_string = False
        for j, ch in enumerate(line):
            if ch in ('"', "'", '`') and (j == 0 or line[j-1] != '\\'):
                in_string = not in_string
            if in_string:
                continue
            if ch == '/' and j + 1 < len(line) and line[j+1] == '/':
                break  # rest of line is comment
            if ch == '{':
                brace_count += 1
                started = True
            elif ch == '}':
                brace_count -= 1
                if started and brace_count <= 0:
                    return i + 1

    return len(lines)


# ─── Step 2: Per-entry-point audit ───────────────────────────────────────────

def _audit_entry_point(entry: Dict, symbol_table: SymbolTable,
                        scan_root: Path, middleware_map: Dict = None) -> Dict:
    """Audit a single entry point for security issues."""
    file_path = entry['file']
    func_name = entry['function']
    input_var = entry['input_var']
    input_line = entry['line']

    # Check: is this route covered by global middleware auth?
    mw_coverage = _sec_config.get('middleware_auth_coverage', False)
    if mw_coverage and isinstance(mw_coverage, str):
        try:
            rel = str(Path(file_path).relative_to(scan_root))
            if rel.startswith(mw_coverage.lstrip('./')):
                return _make_result(entry, 'passed',
                                    f'Protected by middleware ({mw_coverage})',
                                    [], [], [])
        except Exception:
            pass

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            source_text = f.read()
    except Exception:
        return _make_result(entry, 'passed', '', [], [], [])

    lines = source_text.split('\n')

    # Find the function body range using brace counting (not just "next export")
    func_start = -1
    func_end = len(lines)

    # Find function start — match the exact function name
    for i, line in enumerate(lines):
        if (f'function {func_name}' in line or
            f'{func_name} =' in line or
            f'exports.{func_name}' in line or
            f'{func_name}:' in line):
            func_start = i
            break

    if func_start == -1:
        return _make_result(entry, 'passed', '', [], [], [])

    # Find function end using brace counting
    func_end = _find_function_end(lines, func_start)
    func_body = '\n'.join(lines[func_start:func_end])

    # Check: is the input_var actually assigned from a trusted source?
    # e.g. const body = session.user — if session.user is in trusted_sources, skip
    # Merge: security.yaml manual list + auto-derived from auth provider in stack.json ecosystem
    trusted_sources = list(_sec_config.get('trusted_sources', []))
    if _reg and _reg.auto_trusted_sources:
        for src in _reg.auto_trusted_sources:
            if src not in trusted_sources:
                trusted_sources.append(src)
    if trusted_sources and input_var:
        for src in trusted_sources:
            # Look for: const <input_var> = <trusted_source> or assignment from it
            if re.search(rf'(?:const|let|var)\s+{re.escape(input_var)}\s*=\s*{re.escape(src)}', func_body):
                return _make_result(entry, 'passed', f'Input comes from trusted source ({src})',
                                    [], [], [])

    # Find sinks in the function body
    sinks = _find_sinks(func_body, func_start, lines, file_path)

    # Find validations
    validations = _find_validations(func_body, func_start, lines, input_var)

    # Find casts on untrusted input
    casts = _find_casts(func_body, func_start, lines, input_var)

    # Find length checks
    has_length = _has_length_check(func_body, input_var)

    # Classify
    if not sinks:
        return _make_result(entry, 'passed', 'No sinks (read-only handler)',
                            sinks, validations, casts)

    first_sink_line = min(s['line'] for s in sinks)

    # Check: validation before first sink?
    validations_before_sink = [v for v in validations if v['line'] < first_sink_line]
    has_validation = bool(validations_before_sink)

    # Check: middleware-chain validation (Express route → controller)
    mw_key = (entry['file'], entry['function'])
    mw_hits = (middleware_map or {}).get(mw_key, [])
    has_middleware = bool(mw_hits)
    if has_middleware:
        # Merge middleware validations into the list for display
        for mw in mw_hits:
            validations.append({
                'line': 0,
                'pattern': f"middleware: {mw['middleware']}",
                'code': f"Route: {mw['route_file']}:{mw['line']}",
            })

    # Check: project-specific auth guard functions called in the handler body
    # (from security.yaml auth_guards + auto-derived from auth provider in stack.json ecosystem)
    auth_guard_names = list(_sec_config.get('auth_guards', []))
    if _reg and _reg.auto_auth_guards:
        for g in _reg.auto_auth_guards:
            if g not in auth_guard_names:
                auth_guard_names.append(g)
    if not has_middleware and auth_guard_names:
        for guard in auth_guard_names:
            if f'{guard}(' in func_body or f'await {guard}(' in func_body:
                has_middleware = True
                validations.append({
                    'line': 0,
                    'pattern': f'auth guard: {guard}',
                    'code': f'Handler calls {guard}()',
                })
                break

    # Check: all DB sinks go through Mongoose? (implicit schema validation)
    db_sinks = [s for s in sinks if s['category'] == 'DB WRITE']
    non_db_sinks = [s for s in sinks if s['category'] != 'DB WRITE']
    all_db_mongoose = (
        _reg and _reg.uses_orm('mongoose') and
        db_sinks and
        all(s.get('orm') == 'mongoose' for s in db_sinks)
    )

    # Check: cast without preceding validation?
    casts_before_sink = [c for c in casts if c['line'] < first_sink_line]
    cast_without_validation = bool(casts_before_sink) and not has_validation and not has_middleware

    # Classify severity
    if has_middleware:
        severity = 'passed'
        mw = mw_hits[0]
        issue = f"Validated by middleware: {mw['middleware']} in {mw['route_file']}:{mw['line']}"
    elif has_validation:
        if not has_length and sinks:
            severity = 'warning'
            issue = f"No length/size limit check on input (DoS vector)"
        elif casts_before_sink:
            severity = 'warning'
            issue = f"Cast on untrusted input (validation exists but cast bypasses type safety)"
        else:
            severity = 'passed'
            issue = f"Validated ({len(validations_before_sink)} checks before sink)"
    elif not has_validation and sinks:
        # No app-level validation — check for implicit Mongoose schema
        if all_db_mongoose and not non_db_sinks:
            severity = 'warning'
            sink = db_sinks[0]
            issue = f"Mongoose schema validation only (no app-level validation)"
            issue += f"\n         Sink: {sink['target']}:{sink['line']} — schema enforces required/enum/strict"
            issue += f"\n         Recommendation: Add Joi/Zod for business rule validation"
        else:
            severity = 'critical'
            sink = sinks[0]
            path = f"{input_var}:{input_line} → {sink['target']}:{sink['line']}"
            if casts_before_sink:
                cast = casts_before_sink[0]
                path = f"{input_var}:{input_line} → CAST:{cast['line']} → {sink['target']}:{sink['line']}"
            issue = 'Input reaches sink WITHOUT any schema validation'
            issue += f"\n         Path: {path}"
            issue += f"\n         Fix: Add zod schema validation after {entry['pattern']}"
    elif cast_without_validation:
        severity = 'critical'
        cast = casts_before_sink[0]
        issue = f"Cast without validation: {cast['code'][:80]}"
        issue += f"\n         Fix: Validate with zod before casting"
    else:
        severity = 'passed'
        issue = f"Validated ({len(validations_before_sink)} checks before sink)"

    return _make_result(entry, severity, issue, sinks, validations, casts)


def _make_result(entry, severity, issue, sinks, validations, casts):
    return {
        'severity': severity,
        'entry': entry,
        'issue': issue,
        'sinks': sinks,
        'validations': validations,
        'casts': casts,
    }


# sendWebhook, sendEmail, uploadFile, forwardRequest, emitEvent etc.
_EXTERNAL_SINK_RE = re.compile(r'(?:send|upload|forward|emit)\w+$')

# Display order within a line — mirrors the historical block order
_SINK_CATEGORY_RANK = {'DB WRITE': 0, 'API CALL': 1, 'STATE': 2, 'EXTERNAL': 3}


def _find_sinks(func_body: str, func_start: int, all_lines: list,
                file_path: str = None) -> List[Dict]:
    """Find data sinks in a function body.

    AST-walks the file (calls within the func_body line range) and classifies
    each call through sink_detector.classify_call — the same canonical
    classifier used by data_flow and mutations.
    """
    # Build safe_sinks: security.yaml manual list + auto-derived from ecosystem (observability, email, logging)
    safe_sink_prefixes = list(_sec_config.get('safe_sinks', []))
    if _reg and _reg.auto_safe_sinks:
        for s in _reg.auto_safe_sinks:
            if s not in safe_sink_prefixes:
                safe_sink_prefixes.append(s)

    if not file_path:
        return []
    try:
        root_node, source_bytes = reparse_file(file_path)
    except Exception:
        return []

    # 1-based line range of the function body (same brace-counted range as before)
    lo = func_start + 1
    hi = func_start + func_body.count('\n') + 1

    sinks = []
    seen = set()  # (line, category) — at most one sink per category per line

    def add(abs_line, target, category, code, orm=None):
        key = (abs_line, category)
        if key in seen:
            return
        seen.add(key)
        sink = {
            'line': abs_line,
            'target': target,
            'category': category,
            'code': code[:100],
        }
        if orm is not None:
            sink['orm'] = orm
        sinks.append(sink)

    def handle_fetch(node, abs_line, code):
        url, method = _extract_fetch_info(node, source_bytes)
        if method in FETCH_WRITE_METHODS:
            add(abs_line, f"fetch({url or '?'}, {method})", 'API CALL', code)

    def visit(node):
        if node.type == 'call_expression' and node.children:
            abs_line = node.start_point[0] + 1
            if lo <= abs_line <= hi:
                code = all_lines[abs_line - 1].strip() if abs_line <= len(all_lines) else ''
                # Skip lines that call known-safe sinks (logging, telemetry, error reporting)
                if safe_sink_prefixes and any(code.startswith(p) or f' {p}' in code or f'\t{p}' in code
                                               for p in safe_sink_prefixes):
                    pass
                else:
                    callee = node.children[0]
                    if callee.type == 'identifier':
                        name = _get_text(callee, source_bytes)
                        if name == 'fetch':
                            handle_fetch(node, abs_line, code)
                        elif _reg and name in _reg.state_methods:
                            add(abs_line, name, 'STATE', code)
                        elif _EXTERNAL_SINK_RE.match(name):
                            add(abs_line, name, 'EXTERNAL', code)
                    elif callee.type == 'member_expression':
                        parts = []
                        _collect_member_parts(callee, source_bytes, parts)
                        if parts and parts[-1] == 'fetch':
                            handle_fetch(node, abs_line, code)
                        elif parts and _reg:
                            sink_info = classify_call(parts, _reg)
                            if (sink_info['kind'] == 'db_write'
                                    and sink_info['confidence'] == 'high'):
                                model = sink_info['model']
                                if sink_info['marker']:
                                    if not model or model == '<unknown>':
                                        model = '?'
                                    target = f"{sink_info['marker']}.{model}.{parts[-1]}"
                                else:
                                    # Mongoose-style Model.create()
                                    target = f"{model}.{parts[-1]}"
                                add(abs_line, target, 'DB WRITE', code,
                                    orm=sink_info['orm'])
                            elif (sink_info['kind'] == 'state'
                                    and sink_info['confidence'] == 'high'):
                                add(abs_line, parts[-1], 'STATE', code)
                            elif _EXTERNAL_SINK_RE.match(parts[-1]):
                                add(abs_line, parts[-1], 'EXTERNAL', code)
        for child in node.children:
            visit(child)

    visit(root_node)

    sinks.sort(key=lambda s: (s['line'], _SINK_CATEGORY_RANK.get(s['category'], 9)))
    return sinks


def _find_validations(func_body: str, func_start: int, all_lines: list,
                       input_var: str) -> List[Dict]:
    """Find validation calls in a function body.

    Recognizes:
      - Schema validation: .parse(), .safeParse(), z.object(), Joi.object(), etc.
      - Destructuring whitelist: const { f1, f2 } = req.body (implicit ALLOWED_FIELDS)
      - pick() whitelist: pick(req.body, ALLOWED_FIELDS)
      - Validation error checks: if (!result.success)
    """
    validations = []
    for i, line in enumerate(func_body.split('\n')):
        abs_line = func_start + i + 1
        stripped = line.strip()

        # Schema validation patterns (from registry + security.yaml custom_validators)
        val_patterns = _reg.validation_patterns if _reg else [
            'safeParse(', '.parse(', 'safeParse (', '.parse (',
            'z.object(', 'z.string(', 'z.number(', 'z.array(',
            'Schema.parse', 'schema.safeParse', 'schema.parse',
        ]
        # Merge in project-specific custom validators from security.yaml
        custom_validators = _sec_config.get('custom_validators', [])
        if custom_validators:
            val_patterns = list(val_patterns) + [v for v in custom_validators if v not in val_patterns]
        for pattern in val_patterns:
            if pattern in stripped:
                validations.append({
                    'line': abs_line,
                    'pattern': pattern.rstrip('('),
                    'code': stripped[:100],
                })
                break

        # Destructuring whitelist: const { field1, field2 } = req.body
        # This is functionally equivalent to ALLOWED_FIELDS — only named fields
        # are extracted, the raw body object is not passed through.
        if input_var in stripped and '{' in stripped and '}' in stripped:
            m = re.search(rf'(?:const|let|var)\s+\{{[^}}]+\}}\s*=\s*(?:{re.escape(input_var)}|req\.body|req\.params)', stripped)
            if m:
                validations.append({
                    'line': abs_line,
                    'pattern': 'destructuring whitelist',
                    'code': stripped[:100],
                })

        # pick() / _.pick() / omit() whitelist: pick(req.body, ALLOWED_FIELDS)
        if 'pick(' in stripped or 'omit(' in stripped or 'ALLOWED' in stripped:
            if input_var in stripped or 'req.body' in stripped or 'body' in stripped:
                validations.append({
                    'line': abs_line,
                    'pattern': 'pick/omit whitelist',
                    'code': stripped[:100],
                })

    # Body-level ALLOWED_FIELDS pattern: const ALLOWED_FIELDS = [...] defined
    # anywhere in the function + body uses req.body/input_var.
    # Line-by-line check misses this because the declaration and usage are on
    # different lines.
    already_has_whitelist = any(
        v['pattern'] in ('pick/omit whitelist', 'destructuring whitelist')
        for v in validations
    )
    if not already_has_whitelist:
        has_allowed_decl = bool(re.search(
            r'\bALLOWED[_A-Z]*\s*=\s*[\[{]', func_body
        ))
        has_body_usage = (input_var in func_body or
                          'req.body' in func_body or
                          'req.params' in func_body)
        if has_allowed_decl and has_body_usage:
            # Find line of the ALLOWED declaration for reporting
            for i, line in enumerate(func_body.split('\n')):
                if re.search(r'\bALLOWED[_A-Z]*\s*=\s*[\[{]', line):
                    validations.append({
                        'line': func_start + i + 1,
                        'pattern': 'ALLOWED_FIELDS whitelist',
                        'code': line.strip()[:100],
                    })
                    break

        # Validation error checks: if (!parseResult.success)
        if 'parseResult.success' in stripped or 'result.success' in stripped:
            if 'if' in stripped and '!' in stripped:
                validations.append({
                    'line': abs_line,
                    'pattern': 'validation error check',
                    'code': stripped[:100],
                })

    return validations


def _find_casts(func_body: str, func_start: int, all_lines: list,
                 input_var: str) -> List[Dict]:
    """Find type casts on or near the input variable."""
    casts = []
    for i, line in enumerate(func_body.split('\n')):
        abs_line = func_start + i + 1
        stripped = line.strip()

        if CAST_PATTERN.search(stripped):
            # Check if this cast is on the input variable or its derivatives
            if input_var in stripped or 'body' in stripped or 'data' in stripped or 'args' in stripped:
                casts.append({
                    'line': abs_line,
                    'code': stripped[:100],
                })

    return casts


def _has_length_check(func_body: str, input_var: str) -> bool:
    """Check if there's a length/size limit on the input."""
    lower = func_body.lower()
    return ('.length' in lower or 'maxlength' in lower or
            'max_length' in lower or '.max(' in lower or
            'content-length' in lower or 'max(' in lower)


# ─── Step 3: Boundary crossings ─────────────────────────────────────────────

def _check_boundary_crossings(issues: List[Dict],
                                annotation_map: Dict[str, Dict[str, str]],
                                scan_root: Path) -> List[Dict]:
    """Check if untrusted data crosses @DOMAIN boundaries."""
    crossings = []

    for result in issues:
        entry = result['entry']
        source_file = entry['file']
        source_domain = annotation_map.get(source_file, {}).get('DOMAIN', '').split(',')[0].strip().lower()

        for sink in result.get('sinks', []):
            # For fetch sinks, try to resolve the API route
            target = sink.get('target', '')
            if 'fetch(' in target:
                url_m = re.search(r'fetch\(([^,]+)', target)
                if url_m:
                    url = url_m.group(1).strip()
                    if url.startswith('/api/'):
                        route_file = _resolve_api_route(url, scan_root)
                        if route_file:
                            target_domain = annotation_map.get(route_file, {}).get('DOMAIN', '').split(',')[0].strip().lower()
                            if source_domain and target_domain and source_domain != target_domain:
                                has_val = bool(result.get('validations'))
                                crossings.append({
                                    'from_domain': source_domain,
                                    'to_domain': target_domain,
                                    'file': entry['rel_file'],
                                    'line': sink['line'],
                                    'validated': has_val,
                                })

    return crossings


def _resolve_api_route(url: str, scan_root: Path) -> Optional[str]:
    """Resolve an API URL to its route file."""
    path = url.rstrip('/')
    for ext in ('route.ts', 'route.tsx'):
        candidate = scan_root / f"app{path}/{ext}"
        if candidate.exists():
            return str(candidate)
    return None


# ─── Security discovery ───────────────────────────────────────────────────────

# Logging/telemetry libraries whose instances are safe sinks
_SAFE_SINK_LIBS = [
    'winston', 'pino', 'bunyan', 'morgan', 'log4js', 'npmlog',
    '@sentry/node', '@sentry/nextjs', '@sentry/browser', '@sentry/react',
    'posthog', 'posthog-js', 'posthog-node',
    'amplitude', '@amplitude/analytics-node',
    'mixpanel', '@segment/analytics-node', 'segment',
    'datadog', 'dd-trace',
    'newrelic',
]

# Patterns for session/auth-derived trusted sources (any framework)
_TRUSTED_SOURCE_PATTERNS = [
    # Better Auth / next-auth
    r'session\.user\.id', r'session\.user\.email', r'session\.user\.role',
    r'session\.user\.name',
    # next-auth v4/v5
    r'session\.user\b',
    # Passport / Express req.user
    r'req\.user\.id', r'req\.user\b',
    # JWT decoded
    r'decoded\.sub', r'decoded\.userId', r'decoded\.id',
    r'payload\.sub', r'payload\.userId', r'payload\.id',
    # Context-based (tRPC, Hono, Fastify)
    r'ctx\.userId', r'ctx\.user\.id', r'ctx\.session\.userId',
    r'c\.get\(["\']userId["\']\)', r'c\.var\.userId',
    # Custom common patterns
    r'user\.id\b', r'user\.role\b',
    r'member\.id\b', r'member\.managerId\b',
]

# Auth guard function name patterns (generic)
_AUTH_GUARD_NAME_RE = re.compile(
    r'^(verify|require|check|ensure|guard|authenticate|assert|enforce)'
    r'[A-Z_]',
    re.IGNORECASE,
)

# Validator function name patterns
_VALIDATOR_NAME_RE = re.compile(
    r'(validate|sanitize|parse|check|verify|clean|normalize|transform)'
    r'\w*',
    re.IGNORECASE,
)

# Schema call patterns inside function bodies
_SCHEMA_CALL_RE = re.compile(
    r'(\w+)\.(parse|safeParse|validate|validateSync|parseAsync|cast|check)\('
)

# Express/Fastify/Hono middleware auth registration patterns
_MW_AUTH_USE_RE = re.compile(
    r'app\.(use|get|post|put|delete|all)\s*\(\s*["\']([^"\']+)["\']'
    r'(?:\s*,\s*\w+)*\s*,\s*(\w*[Aa]uth\w*|\w*[Vv]erify\w*|\w*[Gg]uard\w*)\s*[,)]'
)


def discover_security_patterns(scan_root: Path, config_path: Optional[Path] = None) -> Dict:
    """
    Fast Python scan for security.yaml entries. Works for any JS/TS project.

    Discovers:
    - middleware_auth_coverage: Next.js matcher or Express app.use() auth prefixes
    - custom_validators: local validate/sanitize/parse functions using schema calls
    - auth_guards: local per-file auth wrapper functions
    - safe_sinks: logging/telemetry library prefixes inferred from imports
    - trusted_sources: session/JWT-derived variable patterns found in codebase
    """
    existing: Dict = {}
    if config_path and config_path.exists():
        existing = _load_security_config(config_path.parent.parent)

    ts_exts = ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs')
    api_dir_re = re.compile(r'/(api|routes?|controllers?|handlers?|endpoints?)/', re.IGNORECASE)

    # ── 1. Middleware auth coverage ───────────────────────────────────────────
    middleware_prefixes: List[str] = list(existing.get('middleware_auth_coverage', []) or [])
    _mw_already = set(middleware_prefixes) if isinstance(middleware_prefixes, list) else set()

    for mw_name in ('middleware.ts', 'middleware.js', 'middleware.tsx'):
        mw_path = scan_root / mw_name
        if not mw_path.exists():
            # also check one level up
            mw_path = scan_root.parent / mw_name
        if mw_path.exists():
            try:
                content = mw_path.read_text(encoding='utf-8', errors='ignore')
                # Next.js matcher array
                m = re.search(r'matcher\s*:\s*\[([^\]]+)\]', content, re.DOTALL)
                if m:
                    raw = m.group(1)
                    for item in re.findall(r'["\']([^"\']+)["\']', raw):
                        # Only include concrete prefixes, not negative lookaheads
                        if not item.startswith('(') and '(?!' not in item:
                            prefix = item.split('(')[0].rstrip('/')
                            if prefix and prefix not in _mw_already:
                                middleware_prefixes.append(prefix)
                                _mw_already.add(prefix)
                # Express-style: app.use('/prefix', authMiddleware)
                for m2 in _MW_AUTH_USE_RE.finditer(content):
                    prefix = m2.group(2)
                    if prefix not in _mw_already:
                        middleware_prefixes.append(prefix)
                        _mw_already.add(prefix)
            except Exception:
                pass

    # ── 2. Safe sinks from imports ────────────────────────────────────────────
    safe_sinks: List[str] = list(existing.get('safe_sinks', []))
    _sinks_already = set(safe_sinks)
    import_lib_re = re.compile(
        r'''(?:import\s+(?:\*\s+as\s+)?(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*require)\s*'''
        r'''(?:from\s*)?["\']([^"\']+)["\']''',
        re.IGNORECASE,
    )
    seen_imports: Set[str] = set()
    scan_files = list(scan_root.rglob('**/*'))[:500]  # sample — imports repeat
    for fpath in scan_files:
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        for m in import_lib_re.finditer(content):
            alias = (m.group(1) or m.group(2) or '').strip()
            lib = m.group(3).strip()
            key = (alias, lib)
            if key in seen_imports or not alias:
                continue
            seen_imports.add(key)
            # Match against known safe sink libraries
            lib_lower = lib.lower()
            for safe_lib in _SAFE_SINK_LIBS:
                if safe_lib.lower() in lib_lower or lib_lower in safe_lib.lower():
                    prefix = f"{alias}."
                    if prefix not in _sinks_already:
                        safe_sinks.append(prefix)
                        _sinks_already.add(prefix)
                    break
            # Also detect: const log = createLogger(...) → "log."
            # handled by scanning for createLogger/getLogger assignments below

    # Detect logger variable names from factory calls
    logger_factory_re = re.compile(
        r'(?:const|let|var)\s+(\w+)\s*=\s*(?:createLogger|getLogger|winston\.createLogger'
        r'|pino\(|bunyan\.createLogger|log4js\.getLogger|new\s+(?:Logger|Winston))\s*[(\[]',
    )
    for fpath in list(scan_root.rglob('**/*'))[:300]:
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        for m in logger_factory_re.finditer(content):
            name = m.group(1)
            prefix = f"{name}."
            if prefix not in _sinks_already and name not in ('app', 'server', 'router', 'db'):
                safe_sinks.append(prefix)
                _sinks_already.add(prefix)

    # ── 3. Trusted sources from codebase patterns ─────────────────────────────
    trusted_sources: List[str] = list(existing.get('trusted_sources', []))
    _trusted_already = set(trusted_sources)
    trusted_pattern_re = [re.compile(p) for p in _TRUSTED_SOURCE_PATTERNS]
    found_trusted: Dict[str, int] = {}

    for fpath in scan_root.rglob('**/*'):
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        if not api_dir_re.search(str(fpath)):
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        for pat_re, pat_str in zip(trusted_pattern_re, _TRUSTED_SOURCE_PATTERNS):
            if pat_re.search(content):
                canonical = pat_str.replace(r'\b', '').replace(r'\.', '.').replace(r'\(', '(').replace(r'["\']', '"').replace(r'["\']\)', '")')
                found_trusted[canonical] = found_trusted.get(canonical, 0) + 1

    # Add patterns seen in ≥2 files (project actually uses them)
    for pat, count in sorted(found_trusted.items(), key=lambda x: -x[1]):
        if count >= 2 and pat not in _trusted_already:
            trusted_sources.append(pat)
            _trusted_already.add(pat)

    # ── 4. Auth guard functions from API route files ──────────────────────────
    auth_guards: List[str] = list(existing.get('auth_guards', []))
    _guards_already = set(auth_guards)

    # Known auth function names to detect "calls a real auth function"
    base_auth_calls = {
        'getSession', 'getServerSession', 'auth', 'verifyToken', 'verifyJWT',
        'jwt.verify', 'jwtVerify', 'getUser', 'getCurrentUser', 'requireAuth',
        'checkAuth', 'passport.authenticate', 'verifyAccessToken',
    }
    # Load from existing tenant.yaml if present
    tenant_yaml = scan_root / '.baseplain' / 'tenant.yaml'
    if tenant_yaml.exists():
        try:
            tenant_content = tenant_yaml.read_text(encoding='utf-8', errors='ignore')
            for m in re.finditer(r'- name:\s*(\S+)', tenant_content):
                base_auth_calls.add(m.group(1).split('.')[-1])
        except Exception:
            pass

    fn_def_re = re.compile(
        r'^(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(',
        re.MULTILINE,
    )
    throw_redirect_re = re.compile(
        r'throw\s+|redirect\s*\(|NextResponse\.redirect|res\.status\(4[0-9][0-9]\)|'
        r'return\s+(?:null|undefined|false)\s*;|return\s+\{[^}]*error[^}]*\}'
    )

    for fpath in scan_root.rglob('**/*'):
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        if not api_dir_re.search(str(fpath)):
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        lines = content.splitlines()
        for m in fn_def_re.finditer(content):
            fn_name = m.group(1)
            if fn_name in _guards_already:
                continue
            # Must match guard naming pattern
            if not _AUTH_GUARD_NAME_RE.match(fn_name):
                continue
            # Extract function body (next ~30 lines)
            fn_start = content[:m.start()].count('\n')
            body_lines = lines[fn_start: fn_start + 30]
            body = '\n'.join(body_lines)
            # Must call a real auth function AND have a failure path
            calls_auth = any(ac in body for ac in base_auth_calls)
            has_failure = bool(throw_redirect_re.search(body))
            if calls_auth and has_failure:
                auth_guards.append(fn_name)
                _guards_already.add(fn_name)

    # ── 5. Custom validators from API route files ─────────────────────────────
    custom_validators: List[str] = list(existing.get('custom_validators', []))
    _validators_already = set(custom_validators)

    # Collect schema variable names from import/const declarations
    schema_var_re = re.compile(
        r'(?:const|let|var)\s+(\w*[Ss]chema\w*|\w*[Vv]alidator\w*|\w*[Ss]hape\w*)\s*='
    )
    import_schema_re = re.compile(
        r'import\s+\{([^}]+)\}\s+from'
    )

    for fpath in scan_root.rglob('**/*'):
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        if not api_dir_re.search(str(fpath)):
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue

        # Collect schema variable names visible in this file
        schema_vars: Set[str] = set()
        for m in schema_var_re.finditer(content):
            schema_vars.add(m.group(1))
        for m in import_schema_re.finditer(content):
            for name in re.split(r'[\s,]+', m.group(1)):
                name = name.strip()
                if re.search(r'[Ss]chema|[Vv]alidator|[Ss]hape', name):
                    schema_vars.add(name)

        # Find .parse/.safeParse/.validate calls — extract the schema name
        for m in _SCHEMA_CALL_RE.finditer(content):
            schema_name = m.group(1)
            method = m.group(2)
            call_str = f"{schema_name}.{method}("
            if call_str not in _validators_already:
                # Only include if schema name looks like a schema (not a generic object)
                if (schema_name in schema_vars or
                        re.search(r'[Ss]chema|[Vv]alidator|[Ss]hape|[Zz]od|[Jj]oi|[Yy]up', schema_name)):
                    custom_validators.append(call_str)
                    _validators_already.add(call_str)

        # Also find inline validate/sanitize function calls
        for m in re.finditer(r'\b(\w*(?:validate|sanitize|clean)\w*)\s*\(', content):
            fn_call = m.group(1)
            if _VALIDATOR_NAME_RE.match(fn_call) and fn_call not in _validators_already:
                if len(fn_call) > 4:  # skip too-short names
                    custom_validators.append(f"{fn_call}(")
                    _validators_already.add(f"{fn_call}(")

    return {
        'middleware_auth_coverage': middleware_prefixes,
        'custom_validators': sorted(set(custom_validators)),
        'auth_guards': sorted(set(auth_guards)),
        'safe_sinks': sorted(set(safe_sinks)),
        'trusted_sources': sorted(set(trusted_sources)),
        'existing_config': config_path.exists() if config_path else False,
    }


def format_security_discovery(result: Dict) -> str:
    """Format --security-discover output as copy-paste YAML for security.yaml."""
    lines = [
        f"\n{'═' * 60}",
        f"  SECURITY DISCOVER",
        f"{'═' * 60}",
    ]

    mw = result.get('middleware_auth_coverage', [])
    validators = result.get('custom_validators', [])
    guards = result.get('auth_guards', [])
    sinks = result.get('safe_sinks', [])
    trusted = result.get('trusted_sources', [])

    total = len(mw) + len(validators) + len(guards) + len(sinks) + len(trusted)

    if total == 0:
        lines.append("\n  No new patterns discovered.")
        lines.append("  Your .baseplain/security.yaml appears complete.")
        lines.append(f"  {'═' * 56}\n")
        return '\n'.join(lines) + '\n'

    lines.append(f"\n  Found {total} patterns to review for security.yaml\n")

    if mw:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  MIDDLEWARE AUTH COVERAGE ({len(mw)} prefixes)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Routes covered by middleware auth. Set to list of prefixes")
        lines.append("  or 'true' if middleware covers all API routes.\n")
        lines.append("  middleware_auth_coverage:")
        for prefix in mw:
            lines.append(f'    - "{prefix}"')
        lines.append("")

    if guards:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  AUTH GUARD FUNCTIONS ({len(guards)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Local per-file functions that verify auth and throw/redirect on failure.\n")
        lines.append("  auth_guards:")
        for g in guards:
            lines.append(f"    - {g}")
        lines.append("")

    if validators:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  CUSTOM VALIDATORS ({len(validators)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Project-specific validation calls not in built-in presets.\n")
        lines.append("  custom_validators:")
        for v in validators[:40]:  # cap at 40 to avoid noise
            lines.append(f'    - "{v}"')
        if len(validators) > 40:
            lines.append(f"    # ... and {len(validators) - 40} more")
        lines.append("")

    if sinks:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  SAFE SINKS ({len(sinks)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Logging/telemetry libraries — calls on these are not security sinks.\n")
        lines.append("  safe_sinks:")
        for s in sinks:
            lines.append(f'    - "{s}"')
        lines.append("")

    if trusted:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  TRUSTED SOURCES ({len(trusted)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Auth-derived values — not user-controlled, safe to use without validation.\n")
        lines.append("  trusted_sources:")
        for t in trusted:
            lines.append(f'    - "{t}"')
        lines.append("")

    lines.append(f"  {'─' * 56}")
    lines.append("  Copy the sections above into .baseplain/security.yaml")
    lines.append("  Re-run --security-audit to verify false positive reduction.")
    lines.append(f"  {'═' * 56}\n")

    return '\n'.join(lines) + '\n'


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_security_audit(result: Dict) -> str:
    """Format security audit results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    critical = result['critical']
    warnings = result['warnings']
    passed = result['passed_count']
    total = result['entries_scanned']

    # Verdict first — output may be truncated from the bottom
    if not critical and not warnings:
        verdict = f"RESULT: ALL {total} entry points passed security checks"
    elif not critical:
        verdict = f"RESULT: {len(warnings)} warnings, 0 critical. {passed} passed."
    else:
        verdict = f"RESULT: {len(critical)} CRITICAL, {len(warnings)} warnings. {passed} passed."

    lines = [
        f"\n{'═' * 60}",
        f"  SECURITY AUDIT",
        f"{'═' * 60}",
        f"  {verdict}",
        f"  Entry points scanned: {total}",
        f"  Passed: {passed}",
        f"  Warnings: {len(warnings)}",
        f"  Critical: {len(critical)}",
    ]

    # Critical
    if critical:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  CRITICAL ({len(critical)})")
        lines.append(f"  {'─' * 56}")

        for i, c in enumerate(critical):
            entry = c['entry']
            lines.append(f"")
            lines.append(f"  [C{i+1}] {entry['rel_file']}:{entry['line']} {entry['function']}")
            lines.append(f"       Input: {entry['input_var']} ({entry['pattern']})")
            if c['sinks']:
                sink = c['sinks'][0]
                lines.append(f"       Sink: {sink['target']} at :{sink['line']} [{sink['category']}]")
            lines.append(f"       Issue: {c['issue']}")

    # Warnings
    if warnings:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  WARNINGS ({len(warnings)})")
        lines.append(f"  {'─' * 56}")

        for i, w in enumerate(warnings):
            entry = w['entry']
            lines.append(f"")
            lines.append(f"  [W{i+1}] {entry['rel_file']}:{entry['line']} {entry['function']}")
            lines.append(f"       Input: {entry['input_var']} ({entry['pattern']})")
            if w['sinks']:
                sink = w['sinks'][0]
                lines.append(f"       Sink: {sink['target']} at :{sink['line']} [{sink['category']}]")
            val_count = len(w.get('validations', []))
            if val_count:
                lines.append(f"       Status: VALIDATED ({val_count} checks)")
            lines.append(f"       Warning: {w['issue']}")

    # Passed summary
    if passed > 0:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  PASSED ({passed} entry points)")
        lines.append(f"  {'─' * 56}")
        for etype, count in sorted(result['passed_summary'].items()):
            label = {
                'api_body': 'API routes with schema validation',
                'form_data': 'Form handlers with validation',
                'ai_response': 'AI response handlers with checks',
                'url_param': 'URL param handlers',
                'query_param': 'Query param handlers',
                'external_api': 'External API handlers',
            }.get(etype, etype)
            lines.append(f"    {count} {label}")

    # Boundary crossings
    crossings = result.get('boundary_crossings', [])
    if crossings:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  BOUNDARY CROSSINGS ({len(crossings)})")
        lines.append(f"  {'─' * 56}")
        for bc in crossings:
            status = '✓' if bc['validated'] else '⚠'
            lines.append(f"    {status} {bc['from_domain']} → {bc['to_domain']}: "
                          f"{bc['file']}:{bc['line']}"
                          f"{' (validated)' if bc['validated'] else ' (NO validation at boundary)'}")

    # Summary (repeated at the bottom for readers scanning the end)
    lines.append(f"\n  {'═' * 56}")
    lines.append(f"  {verdict}")
    lines.append(f"  {'═' * 56}")

    return '\n'.join(lines) + '\n'
