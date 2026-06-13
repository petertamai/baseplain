"""
--verify-parallel: Structural proof that named functions are called concurrently
(inside Promise.all / Promise.allSettled) rather than sequentially (standalone await).

Usage:
  baseplain ./src --verify-parallel '["getCardStats","getFormStats"]' \
    --from-function "getDashboardNewData" \
    --file "lib/dashboard/queries.ts"

Output: ✓ each function found inside Promise.all, ✗ each found as standalone await,
? each not found at all. Reports which concurrency wave each belongs to.
"""

from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .symbol_table import SymbolTable, reparse_file, _get_text


# ─── Public API ──────────────────────────────────────────────────────────────

def verify_parallel_calls(
    function_names: List[str],
    entry_function: str,
    source_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
) -> Dict:
    """
    Verify that each function in function_names is called inside Promise.all (parallel)
    rather than as a standalone await (sequential) within entry_function.

    Returns a result dict consumed by format_verify_parallel().
    """
    rel_path = str(Path(source_file).relative_to(scan_root))
    target_names = set(function_names)

    try:
        root_node, source = reparse_file(source_file)
    except Exception as e:
        return _error_result(function_names, entry_function, rel_path, str(e))

    # Reuse call_graph's function-node finder
    from .call_graph import _find_function_node
    func_node = _find_function_node(root_node, source, entry_function)
    if func_node is None:
        return _error_result(
            function_names, entry_function, rel_path,
            f"Function '{entry_function}' not found in {Path(source_file).name}",
        )

    parallel_map, sequential_map, waves, map_callbacks = _scan_concurrency_patterns(
        func_node, source, target_names
    )

    # Build per-function results
    results = []
    for name in function_names:
        if name in parallel_map:
            wave_idx, line = parallel_map[name]
            results.append({
                'name': name, 'status': 'parallel',
                'wave': wave_idx, 'line': line,
                'via_map': name in map_callbacks,
            })
        elif name in sequential_map:
            results.append({
                'name': name, 'status': 'sequential',
                'wave': None, 'line': sequential_map[name],
            })
        else:
            results.append({
                'name': name, 'status': 'not_found',
                'wave': None, 'line': None,
            })

    all_parallel = all(r['status'] == 'parallel' for r in results)

    # Wave summary (only waves that contain at least one target function)
    wave_summary = []
    for i, wave_set in enumerate(waves):
        members = [r['name'] for r in results if r.get('wave') == i]
        if members:
            wave_summary.append({'wave': i, 'functions': members})

    return {
        'entry': entry_function,
        'file': rel_path,
        'results': results,
        'all_parallel': all_parallel,
        'waves': wave_summary,
        'error': None,
    }


# ─── AST scanner ─────────────────────────────────────────────────────────────

def _callee_name(call_node, source: bytes) -> Optional[str]:
    from .call_graph import _collect_member_parts
    if not call_node.children:
        return None
    callee = call_node.children[0]
    if callee.type == 'identifier':
        return _get_text(callee, source)
    elif callee.type == 'member_expression':
        parts: List[str] = []
        _collect_member_parts(callee, source, parts)
        return parts[-1] if parts else None
    return None


def _is_promise_concurrent(call_node, source: bytes) -> bool:
    """True for Promise.all or Promise.allSettled."""
    from .call_graph import _collect_member_parts
    if not call_node.children:
        return False
    callee = call_node.children[0]
    if callee.type == 'member_expression':
        parts: List[str] = []
        _collect_member_parts(callee, source, parts)
        return (len(parts) == 2
                and parts[0] == 'Promise'
                and parts[1] in ('all', 'allSettled'))
    return False


def _is_map_like_call(call_node, source: bytes) -> bool:
    """True for arr.map(), arr.flatMap(), arr.filter() — parallel-producing iterators."""
    from .call_graph import _collect_member_parts
    if not call_node.children:
        return False
    callee = call_node.children[0]
    if callee.type == 'member_expression':
        parts: List[str] = []
        _collect_member_parts(callee, source, parts)
        return len(parts) >= 2 and parts[-1] in ('map', 'flatMap', 'filter')
    return False


def _scan_concurrency_patterns(
    func_node,
    source: bytes,
    target_names: Set[str],
) -> Tuple[Dict, Dict, List, Set]:
    """
    Walk func_node and classify each target call as parallel or sequential.

    Returns:
      parallel_map  — {name: (wave_idx, line)}
      sequential_map — {name: line}
      waves         — [set_of_names_per_wave]
      map_callbacks — names found via arr.map(fn) pattern
    """
    parallel_map: Dict[str, Tuple[int, int]] = {}
    sequential_map: Dict[str, int] = {}
    waves: List[Set[str]] = []
    map_callbacks: Set[str] = set()

    # node ids that live inside a Promise.all array — skip in sequential pass
    inside_parallel_ids: Set[int] = set()

    def scan_array(array_node, wave_idx: int, wave_set: Set[str]) -> None:
        """Extract direct target calls from a Promise.all([...]) array."""
        for child in array_node.children:
            if child.type == 'call_expression':
                inside_parallel_ids.add(id(child))
                if _is_promise_concurrent(child, source):
                    # Nested Promise.all → new sub-wave
                    process_promise_all(child)
                elif _is_map_like_call(child, source):
                    # Spread map inside array: [...arr.map(fn)] or arr.map(fn) element
                    scan_map_call(child, wave_idx, wave_set)
                else:
                    name = _callee_name(child, source)
                    if name and name in target_names and name not in parallel_map:
                        parallel_map[name] = (wave_idx, child.start_point[0] + 1)
                        wave_set.add(name)
            elif child.type == 'await_expression':
                # await inside array (unusual but valid)
                inside_parallel_ids.add(id(child))
                for ac in child.children:
                    if ac.type == 'call_expression':
                        inside_parallel_ids.add(id(ac))
                        name = _callee_name(ac, source)
                        if name and name in target_names and name not in parallel_map:
                            parallel_map[name] = (wave_idx, ac.start_point[0] + 1)
                            wave_set.add(name)
            elif child.type == 'spread_element':
                # [...arr.map(fn)] spread syntax
                for sc in child.children:
                    if sc.type == 'call_expression' and _is_map_like_call(sc, source):
                        inside_parallel_ids.add(id(sc))
                        scan_map_call(sc, wave_idx, wave_set)

    def scan_map_call(map_node, wave_idx: int, wave_set: Set[str]) -> None:
        """Extract target calls from arr.map(fn) or arr.map(x => fn(x)) patterns."""
        inside_parallel_ids.add(id(map_node))
        for child in map_node.children:
            if child.type == 'arguments':
                for arg in child.children:
                    if arg.type == 'identifier':
                        # arr.map(checkQuotaFromData) — direct function reference
                        name = _get_text(arg, source)
                        if name in target_names and name not in parallel_map:
                            parallel_map[name] = (wave_idx, map_node.start_point[0] + 1)
                            wave_set.add(name)
                            map_callbacks.add(name)
                    elif arg.type in ('arrow_function', 'function_expression', 'function'):
                        # arr.map(x => checkQuotaFromData(x, data))
                        scan_callback_body(arg, wave_idx, wave_set)

    def scan_callback_body(fn_node, wave_idx: int, wave_set: Set[str]) -> None:
        """Recursively find target calls inside a map callback body."""
        def walk(node) -> None:
            if node.type == 'call_expression':
                inside_parallel_ids.add(id(node))
                name = _callee_name(node, source)
                if name and name in target_names and name not in parallel_map:
                    parallel_map[name] = (wave_idx, node.start_point[0] + 1)
                    wave_set.add(name)
                    map_callbacks.add(name)
            for child in node.children:
                walk(child)
        walk(fn_node)

    def process_promise_all(call_node) -> None:
        """Register a new wave and scan its array items."""
        wave_idx = len(waves)
        wave_set: Set[str] = set()
        waves.append(wave_set)
        for child in call_node.children:
            if child.type == 'arguments':
                for arg in child.children:
                    if arg.type == 'array':
                        scan_array(arg, wave_idx, wave_set)
                    elif arg.type == 'call_expression' and _is_map_like_call(arg, source):
                        # Promise.all(arr.map(fn)) — map call is the direct argument
                        scan_map_call(arg, wave_idx, wave_set)

    def visit(node) -> None:
        # Promise.all / Promise.allSettled — collect parallel group, don't recurse
        if node.type == 'call_expression' and _is_promise_concurrent(node, source):
            process_promise_all(node)
            return

        # Standalone await — only if NOT already inside a Promise.all array
        if node.type == 'await_expression' and id(node) not in inside_parallel_ids:
            for child in node.children:
                if (child.type == 'call_expression'
                        and id(child) not in inside_parallel_ids):
                    name = _callee_name(child, source)
                    if name and name in target_names and name not in sequential_map:
                        sequential_map[name] = child.start_point[0] + 1

        for child in node.children:
            visit(child)

    visit(func_node)
    return parallel_map, sequential_map, waves, map_callbacks


# ─── Formatter ───────────────────────────────────────────────────────────────

def format_verify_parallel(result: Dict) -> str:
    lines = [
        f"\n{'═' * 60}",
        f"  VERIFY PARALLEL: {result['entry']}()",
        f"  File: {result['file']}",
        f"{'═' * 60}",
    ]

    if result.get('error'):
        lines.append(f"  ⚠ {result['error']}")
        lines.append(f"\n{'═' * 60}")
        return '\n'.join(lines) + '\n'

    results = result['results']
    waves = result.get('waves', [])
    sequential = [r for r in results if r['status'] == 'sequential']
    not_found  = [r for r in results if r['status'] == 'not_found']

    # ── Parallel waves ──────────────────────────────────────────────────────
    if waves:
        label = 'Concurrency wave' if len(waves) == 1 else 'Concurrency waves'
        lines.append(f"\n  {label}:")
        for w in waves:
            lines.append(f"\n  Wave {w['wave']}  Promise.all([")
            for name in w['functions']:
                r = next((x for x in results if x['name'] == name), None)
                loc = f"  line {r['line']}" if r and r['line'] else ''
                tag = '  [via .map()]' if r and r.get('via_map') else ''
                lines.append(f"    ✓  {name}(){loc}{tag}")
            lines.append(f"  ])")
    elif not sequential and not not_found:
        lines.append("\n  (no Promise.all groups found)")

    # ── Sequential (bad) ────────────────────────────────────────────────────
    if sequential:
        lines.append(f"\n  Sequential — standalone await  (NOT parallel):")
        for r in sequential:
            lines.append(f"    ✗  {r['name']}()  line {r['line']}")

    # ── Not found ───────────────────────────────────────────────────────────
    if not_found:
        lines.append(f"\n  Not found in function body:")
        for r in not_found:
            lines.append(f"    ?  {r['name']}()")

    # ── Summary ─────────────────────────────────────────────────────────────
    lines.append('')
    total     = len(results)
    n_par     = sum(1 for r in results if r['status'] == 'parallel')
    n_seq     = len(sequential)
    n_missing = len(not_found)

    if result['all_parallel'] and n_missing == 0:
        lines.append(f"  ✓ PASS — all {total} functions run in parallel")
    else:
        issues = []
        if n_seq:     issues.append(f"{n_seq} sequential")
        if n_missing: issues.append(f"{n_missing} not found")
        lines.append(f"  ✗ FAIL — {', '.join(issues)}  ({n_par}/{total} parallel)")

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _error_result(function_names, entry_function, rel_path, error_msg):
    return {
        'entry': entry_function,
        'file': rel_path,
        'results': [
            {'name': n, 'status': 'not_found', 'wave': None, 'line': None}
            for n in function_names
        ],
        'all_parallel': False,
        'waves': [],
        'error': error_msg,
    }
