"""Scoped dependency graph construction."""

import sys
from pathlib import Path

try:
    import networkx as nx
except ImportError:
    raise ImportError(
        "networkx is required for graph generation. "
        "Install with: pip install networkx"
    )

from baseplain_lib.graph_resolver import resolve_import


# Hard cap on total nodes to prevent runaway expansion on pathological queries
MAX_NODES = 200


def build_scoped_graph(matched_results, all_results, annotation_map,
                       scan_root, depth, direction):
    """
    Build a directed graph scoped to matched files plus their N-hop neighbourhood.

    The reverse-import index is built from ALL parsed files (all_results), not
    just the matched set. This ensures incoming edges from outside the filter
    are discoverable during expansion.

    Args:
        matched_results: list of parsed dicts for files that matched the filter.
                         These become the root set (distance=0, is_matched=True).
        all_results: list of parsed dicts for ALL files in the scan tree.
                     Used to build the complete reverse-import index and to
                     provide parsed data for nodes discovered during expansion.
        annotation_map: dict mapping file path string to annotation dict.
        scan_root: Path to the scan root.
        depth: int, max hops from matched files.
        direction: 'out', 'in', or 'both'.

    Returns:
        networkx.DiGraph with nodes decorated with metadata.
    """
    scan_root = Path(scan_root).resolve()
    project_root = scan_root.parent

    # Build a lookup of ALL parsed data by absolute file path.
    # This is the full codebase, not just the matched subset.
    parsed_by_path = {}
    for result in all_results:
        abs_path = Path(result['file']).resolve()
        parsed_by_path[str(abs_path)] = result

    # Build reverse-import index from the FULL dataset.
    # This is the critical fix: the reverse index must cover the entire codebase
    # so that incoming edges from non-matched files are discoverable.
    reverse_index = {}  # str(path) -> list of str(path) that import it
    for result in all_results:
        importer_abs = str(Path(result['file']).resolve())
        for imp in result.get('imports', []):
            specifier = imp.get('from')
            if not specifier:
                continue
            target = resolve_import(specifier, importer_abs, scan_root, project_root)
            if target is None:
                continue
            target_key = str(target)
            reverse_index.setdefault(target_key, []).append(importer_abs)

    # Initialize graph with metadata
    graph = nx.DiGraph()
    graph.graph['cap_reached'] = False
    # Store full reverse-index in-degree counts for hotspot reconciliation
    full_in_degree = {}
    for target_key, importers in reverse_index.items():
        full_in_degree[target_key] = len(importers)
    graph.graph['full_in_degree'] = full_in_degree

    # Add matched files as the root set
    matched_paths = [str(Path(r['file']).resolve()) for r in matched_results]
    for path_str in matched_paths:
        _add_node(graph, path_str, distance=0, is_matched=True,
                  scan_root=scan_root, parsed_by_path=parsed_by_path,
                  annotation_map=annotation_map)

    # Expand outward by BFS, level by level
    current_frontier = set(matched_paths)
    for current_depth in range(1, depth + 1):
        next_frontier = set()

        for node_path in current_frontier:
            if len(graph.nodes) >= MAX_NODES:
                break

            # Outgoing expansion: follow imports FROM this file
            if direction in ('out', 'both'):
                parsed = parsed_by_path.get(node_path)
                if parsed:
                    for imp in parsed.get('imports', []):
                        if len(graph.nodes) >= MAX_NODES:
                            break
                        specifier = imp.get('from')
                        if not specifier:
                            continue
                        target = resolve_import(specifier, node_path, scan_root, project_root)
                        if target is None:
                            continue
                        target_key = str(target)
                        if target_key not in graph.nodes:
                            _add_node(graph, target_key, distance=current_depth,
                                      is_matched=False, scan_root=scan_root,
                                      parsed_by_path=parsed_by_path,
                                      annotation_map=annotation_map)
                            next_frontier.add(target_key)
                        graph.add_edge(node_path, target_key)

            # Incoming expansion: follow files that import THIS file
            if direction in ('in', 'both'):
                for importer in reverse_index.get(node_path, []):
                    if len(graph.nodes) >= MAX_NODES:
                        break
                    if importer not in graph.nodes:
                        _add_node(graph, importer, distance=current_depth,
                                  is_matched=False, scan_root=scan_root,
                                  parsed_by_path=parsed_by_path,
                                  annotation_map=annotation_map)
                        next_frontier.add(importer)
                    graph.add_edge(importer, node_path)

            if len(graph.nodes) >= MAX_NODES:
                graph.graph['cap_reached'] = True
                print(f"Graph capped at {MAX_NODES} nodes - reduce --graph-depth "
                      f"for cleaner output", file=sys.stderr)
                return graph

        if not next_frontier:
            break
        current_frontier = next_frontier

    return graph


def _add_node(graph, abs_path_str, distance, is_matched, scan_root,
              parsed_by_path, annotation_map):
    """Add a node with full metadata to the graph."""
    abs_path = Path(abs_path_str)
    try:
        rel_path = str(abs_path.relative_to(scan_root))
    except ValueError:
        rel_path = str(abs_path)

    parsed = parsed_by_path.get(abs_path_str, {})
    exports = parsed.get('exports', [])
    functions = parsed.get('functions', [])
    exports_count = len(exports) + len(functions)

    annotations = annotation_map.get(abs_path_str, {}) or {}

    graph.add_node(
        abs_path_str,
        rel_path=rel_path,
        is_matched=is_matched,
        distance=distance,
        annotations=annotations,
        exports_count=exports_count,
    )
