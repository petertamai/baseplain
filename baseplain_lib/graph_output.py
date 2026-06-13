"""Graph output writers: text summary, JSON dump, PNG visualization."""

import json
import os
import sys
from datetime import datetime
from pathlib import Path

try:
    import networkx as nx
except ImportError:
    raise ImportError("networkx required: pip install networkx")

try:
    import matplotlib
    matplotlib.use("Agg")  # headless backend, must be set before pyplot import
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
except ImportError:
    raise ImportError("matplotlib required: pip install matplotlib")


# Domain colour palette - consistent across runs
DOMAIN_COLOURS = {
    'billing':  '#ef4444',  # red
    'auth':     '#3b82f6',  # blue
    'builder':  '#10b981',  # green
    'forms':    '#f59e0b',  # amber
    'cards':    '#8b5cf6',  # purple
    'admin':    '#64748b',  # slate
    'listings': '#ec4899',  # pink
    'media':    '#06b6d4',  # cyan
}
DOMAIN_DEFAULT = '#94a3b8'  # neutral gray for unrecognised domains
NO_ANNOTATION = '#e5e7eb'   # light gray for unannotated nodes


# ============================================================================
# Text summary
# ============================================================================

def generate_graph_text(graph, basename, depth, direction):
    """Generate human-readable graph summary as a string."""
    cap_reached = graph.graph.get('cap_reached', False)
    full_in_degree = graph.graph.get('full_in_degree', {})

    lines = []
    lines.append("=" * 79)
    lines.append(f"DEPENDENCY GRAPH - {basename}")
    lines.append("=" * 79)
    lines.append("")
    lines.append(f"Depth:        {depth}")
    lines.append(f"Direction:    {direction}")

    matched = [n for n, d in graph.nodes(data=True) if d.get('is_matched')]
    lines.append(f"Matched:      {len(matched)} files")
    lines.append(f"Total nodes:  {len(graph.nodes)}")
    lines.append(f"Total edges:  {len(graph.edges)}")

    if graph.nodes:
        max_dist = max(d.get('distance', 0) for _, d in graph.nodes(data=True))
        lines.append(f"Max distance: {max_dist} hops")

    lines.append("")

    # Cap warning (Fix 3)
    if cap_reached:
        lines.append("!!! NODE CAP REACHED (200) - GRAPH IS TRUNCATED !!!")
        lines.append("    Expansion was cut short. Some nodes at higher distances")
        lines.append("    are missing. Hotspot counts below reflect the full codebase,")
        lines.append("    not just the displayed graph. Narrow the filter or reduce")
        lines.append("    --graph-depth for a complete view.")
        lines.append("")

    # Matched roots with annotations
    lines.append("Matched roots:")
    for node in matched:
        data = graph.nodes[node]
        ann = data.get('annotations', {})
        domain = ann.get('DOMAIN', '')
        rel = data.get('rel_path', node)
        domain_tag = f" [DOMAIN: {domain}]" if domain else ""
        lines.append(f"  * {rel}{domain_tag}")
        if 'PATTERN' in ann:
            lines.append(f"      PATTERN: {ann['PATTERN']}")
        if 'CRITICAL' in ann:
            lines.append(f"      CRITICAL: {ann['CRITICAL']}")

    lines.append("")

    # Outgoing edges from matched files
    if direction in ('out', 'both'):
        lines.append("Direct outgoing (matched -> depends on):")
        for node in matched:
            data = graph.nodes[node]
            successors = [s for s in graph.successors(node)
                          if graph.nodes[s].get('distance', 99) == 1]
            if successors:
                rel = data.get('rel_path', node)
                lines.append(f"  {rel}")
                for s in successors:
                    s_rel = graph.nodes[s].get('rel_path', s)
                    lines.append(f"    -> {s_rel}")
        lines.append("")

    # Incoming edges to matched files
    if direction in ('in', 'both'):
        lines.append("Direct incoming (depends on <- matched):")
        for node in matched:
            data = graph.nodes[node]
            predecessors = [p for p in graph.predecessors(node)
                            if graph.nodes[p].get('distance', 99) == 1]
            if predecessors:
                rel = data.get('rel_path', node)
                lines.append(f"  {rel}")
                for p in predecessors:
                    p_rel = graph.nodes[p].get('rel_path', p)
                    lines.append(f"    <- {p_rel}")
        lines.append("")

    # Cycles
    try:
        cycles = list(nx.simple_cycles(graph))
    except Exception:
        cycles = []
    lines.append(f"Cycles detected: {len(cycles)}")
    if cycles and len(cycles) <= 5:
        for cycle in cycles:
            rel_cycle = [graph.nodes[n].get('rel_path', n) for n in cycle]
            lines.append(f"  ~ {' -> '.join(rel_cycle)} -> (back)")
    lines.append("")

    # Hotspots (Fix 4: reconcile counts when cap fired)
    if cap_reached:
        lines.append("Hotspots - full codebase reverse index (graph is truncated):")
    else:
        lines.append("Hotspots (most imported):")

    # Build hotspot list using full reverse-index counts when available
    hotspot_entries = []
    for node in graph.nodes:
        visible_in = graph.in_degree(node)
        total_in = full_in_degree.get(node, visible_in)
        best = max(visible_in, total_in)
        if best > 0:
            hotspot_entries.append((node, total_in, visible_in))
    hotspot_entries.sort(key=lambda x: -x[1])

    for node, total_in, visible_in in hotspot_entries[:5]:
        rel = graph.nodes[node].get('rel_path', node)
        if cap_reached and total_in != visible_in:
            lines.append(f"  * {rel} (in={total_in} total, {visible_in} visible)")
        else:
            lines.append(f"  * {rel} (in={total_in})")

    lines.append("")
    lines.append("=" * 79)

    return '\n'.join(lines) + '\n'


def write_graph_text(graph, output_path, basename, depth, direction):
    """Write human-readable summary to .baseplain/<basename>.txt"""
    text = generate_graph_text(graph, basename, depth, direction)
    _write_atomic(output_path, text)


def format_graph_stdout_summary(graph, basename, depth, direction, output_dir):
    """Short summary printed to stderr after the baseplain."""
    cap_reached = graph.graph.get('cap_reached', False)
    matched = sum(1 for _, d in graph.nodes(data=True) if d.get('is_matched'))
    lines = []
    lines.append("")
    lines.append("=" * 50)
    lines.append(f"DEPENDENCY GRAPH")
    lines.append("=" * 50)
    lines.append(f"Nodes:     {len(graph.nodes):>10,}")
    lines.append(f"Edges:     {len(graph.edges):>10,}")
    lines.append(f"Matched:   {matched:>10,}")
    lines.append(f"Depth:     {depth:>10}")
    lines.append(f"Direction: {direction:>10}")
    lines.append(f"Output:    {output_dir}/{basename}.{{txt,json,png}}")
    if cap_reached:
        lines.append(f"!!!  Node cap reached - reduce --graph-depth")
    lines.append("=" * 50)
    return '\n'.join(lines)


# ============================================================================
# JSON dump
# ============================================================================

def write_graph_json(graph, output_path, basename, depth, direction, scan_root):
    """Write full graph data to .baseplain/<basename>.json"""
    payload = {
        "metadata": {
            "basename": basename,
            "scan_root": str(scan_root),
            "depth": depth,
            "direction": direction,
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "total_nodes": len(graph.nodes),
            "total_edges": len(graph.edges),
        },
        "nodes": [],
        "edges": [],
    }

    for node, data in graph.nodes(data=True):
        payload["nodes"].append({
            "id": data.get('rel_path', node),
            "abs_path": node,
            "is_matched": bool(data.get('is_matched', False)),
            "distance": int(data.get('distance', 0)),
            "annotations": data.get('annotations', {}),
            "exports_count": int(data.get('exports_count', 0)),
        })

    for source, target in graph.edges():
        payload["edges"].append({
            "from": graph.nodes[source].get('rel_path', source),
            "to": graph.nodes[target].get('rel_path', target),
        })

    _write_atomic(output_path, json.dumps(payload, indent=2))


# ============================================================================
# PNG visualization
# ============================================================================

def _build_labels(draw_graph):
    """
    Build disambiguated labels for graph nodes (Fix 2).

    Uses basename only when unique across the drawn subgraph. When multiple
    nodes share the same basename (e.g. page.tsx, route.ts), prepends parent
    folder(s) to disambiguate.
    """
    # Count basenames across drawn nodes
    basename_count = {}
    for node, data in draw_graph.nodes(data=True):
        rel = data.get('rel_path', node)
        name = Path(rel).name
        basename_count.setdefault(name, []).append(node)

    labels = {}
    for node, data in draw_graph.nodes(data=True):
        rel = data.get('rel_path', node)
        parts = Path(rel).parts
        name = parts[-1] if parts else rel

        if len(basename_count.get(name, [])) > 1 and len(parts) >= 2:
            short = f"{parts[-2]}/{name}"
            # Check if two-part is still ambiguous
            two_part_count = sum(
                1 for n in basename_count[name]
                if Path(draw_graph.nodes[n].get('rel_path', n)).parts[-2:] == parts[-2:]
            )
            if two_part_count > 1 and len(parts) >= 3:
                short = f"{parts[-3]}/{parts[-2]}/{name}"
            labels[node] = short
        else:
            labels[node] = name

    return labels


def write_graph_image(graph, output_path, basename, depth, direction,
                      image_depth=1):
    """Render the graph as a PNG using networkx + matplotlib."""
    if not graph.nodes:
        print(f"Empty graph, skipping image", file=sys.stderr)
        return

    total_nodes = len(graph.nodes)

    # Fix 1: build a subgraph filtered to image_depth
    if image_depth < depth:
        visible_nodes = [
            n for n, d in graph.nodes(data=True)
            if d.get('distance', 0) <= image_depth
        ]
        if not visible_nodes:
            print(f"No nodes within image_depth={image_depth}, skipping image",
                  file=sys.stderr)
            return
        draw_graph = graph.subgraph(visible_nodes).copy()
    else:
        draw_graph = graph

    n_drawn = len(draw_graph.nodes)

    # Fix 5: layout tuned for small graphs (typical after image_depth filtering)
    try:
        if n_drawn <= 50:
            pos = nx.kamada_kawai_layout(draw_graph)
        else:
            pos = nx.spring_layout(draw_graph, seed=42, k=3.5, iterations=250)
    except Exception:
        pos = nx.spring_layout(draw_graph, seed=42, k=3.0, iterations=200)

    # Scale outward from center
    if pos and n_drawn > 1:
        import numpy as np
        coords = np.array(list(pos.values()))
        center = coords.mean(axis=0)
        scale = 3.0 if n_drawn <= 25 else (4.0 if n_drawn <= 60 else 5.0)
        for k in pos:
            x, y = pos[k]
            pos[k] = (center[0] + (x - center[0]) * scale,
                       center[1] + (y - center[1]) * scale)

    # Repulsion pass
    min_dist = 0.5 if n_drawn <= 40 else 0.3
    _spread_positions(pos, min_distance=min_dist, passes=150)

    # Fix 2: disambiguated labels computed on the drawn subgraph
    labels = _build_labels(draw_graph)

    # Visual properties
    node_sizes = []
    node_colours = []
    node_borders = []

    for node, data in draw_graph.nodes(data=True):
        is_matched = data.get('is_matched', False)
        distance = data.get('distance', 0)
        annotations = data.get('annotations', {})
        domain = annotations.get('DOMAIN', '').lower().strip()

        if is_matched:
            node_sizes.append(1200)
        elif distance == 1:
            node_sizes.append(600)
        else:
            node_sizes.append(350)

        if not annotations:
            colour = NO_ANNOTATION
        elif domain in DOMAIN_COLOURS:
            colour = DOMAIN_COLOURS[domain]
        else:
            colour = DOMAIN_DEFAULT
            for d in domain.split(','):
                d = d.strip()
                if d in DOMAIN_COLOURS:
                    colour = DOMAIN_COLOURS[d]
                    break
        node_colours.append(colour)

        node_borders.append(3.0 if is_matched else 1.0)

    # Figure size
    if n_drawn <= 15:
        figsize = (20, 14)
    elif n_drawn <= 40:
        figsize = (30, 20)
    elif n_drawn <= 80:
        figsize = (42, 24)
    else:
        figsize = (56, 28)

    fig, ax = plt.subplots(figsize=figsize, dpi=100)

    # Edges
    nx.draw_networkx_edges(
        draw_graph, pos, ax=ax,
        edge_color='#475569',
        alpha=0.7,
        arrows=True,
        arrowsize=20,
        arrowstyle='-|>',
        width=1.8,
        node_size=node_sizes,
        connectionstyle='arc3,rad=0.08',
    )

    # Nodes
    nx.draw_networkx_nodes(
        draw_graph, pos, ax=ax,
        node_size=node_sizes,
        node_color=node_colours,
        edgecolors='#1e293b',
        linewidths=node_borders,
    )

    # Labels
    label_pos = {k: (v[0], v[1] - 0.06) for k, v in pos.items()}
    font_size = 7 if n_drawn > 40 else (8 if n_drawn > 20 else 9)
    nx.draw_networkx_labels(
        draw_graph, label_pos, ax=ax,
        labels=labels,
        font_size=font_size,
        font_family='sans-serif',
        font_color='#0f172a',
        font_weight='bold',
    )

    # Title (Fix 1: show depth split when image is filtered)
    matched_count = sum(1 for _, d in draw_graph.nodes(data=True) if d.get('is_matched'))
    if image_depth < depth:
        title = (
            f"Dependency Graph: {basename}\n"
            f"{matched_count} matched - {n_drawn} visible of {total_nodes} total nodes - "
            f"graph depth={depth}, image depth={image_depth} - direction={direction}"
        )
    else:
        title = (
            f"Dependency Graph: {basename}\n"
            f"{matched_count} matched - {n_drawn} nodes - {len(draw_graph.edges)} edges - "
            f"depth={depth} - direction={direction}"
        )
    ax.set_title(title, fontsize=16, fontweight='bold', pad=24)
    ax.axis('off')

    # Legend
    legend_handles = []
    legend_handles.append(mpatches.Patch(color='#1e293b', label='Matched file (thick border)'))
    legend_handles.append(mpatches.Patch(color='none', label=''))
    legend_handles.append(mpatches.Patch(color='none', label='Domains:'))
    for domain_name, colour in DOMAIN_COLOURS.items():
        legend_handles.append(mpatches.Patch(color=colour, label=f'  {domain_name}'))
    legend_handles.append(mpatches.Patch(color=DOMAIN_DEFAULT, label='  other'))
    legend_handles.append(mpatches.Patch(color=NO_ANNOTATION, label='  no annotation'))

    ax.legend(
        handles=legend_handles,
        loc='upper right',
        fontsize=9,
        framealpha=0.95,
        edgecolor='#cbd5e1',
        fancybox=True,
    )

    try:
        plt.savefig(output_path, dpi=100, bbox_inches='tight', facecolor='white')
    finally:
        plt.close('all')


def _layered_layout(graph):
    """
    Produce a layered layout grouped by node distance (hop count from matched files).

    Layer 0 (matched) at top, layer 1 below, layer 2 below that, etc.
    Within each layer, nodes are spread horizontally with spring-based positioning.
    """
    import math

    # Group nodes by distance layer
    layers = {}
    for node, data in graph.nodes(data=True):
        dist = data.get('distance', 0)
        layers.setdefault(dist, []).append(node)

    # Sort layers top-to-bottom (distance 0 at top)
    sorted_layer_keys = sorted(layers.keys())

    pos = {}
    layer_gap = 2.0  # vertical gap between layers

    for layer_idx, dist in enumerate(sorted_layer_keys):
        nodes_in_layer = layers[dist]
        n = len(nodes_in_layer)
        y = -layer_idx * layer_gap  # top-to-bottom

        # Spread horizontally with generous spacing per node
        spacing = 1.8
        total_width = max(1.0, (n - 1) * spacing)
        sorted_nodes = sorted(nodes_in_layer, key=lambda nd: graph.degree(nd), reverse=True)
        for i, node in enumerate(sorted_nodes):
            if n == 1:
                x = 0.0
            else:
                x = -total_width / 2 + i * (total_width / (n - 1))
            pos[node] = (x, y)

    # Run a few spring iterations to refine horizontal positions
    # while keeping the vertical layers mostly fixed
    _refine_horizontal(pos, graph, iterations=80)

    # Final repulsion pass to eliminate any remaining overlaps
    _spread_positions(pos, min_distance=0.35, passes=100)

    return pos


def _refine_horizontal(pos, graph, iterations=80):
    """
    Refine horizontal positions using edge-based attraction
    while keeping vertical (layer) positions mostly fixed.
    """
    import math
    attraction = 0.02
    for _ in range(iterations):
        forces = {n: [0.0, 0.0] for n in pos}
        for u, v in graph.edges():
            if u in pos and v in pos:
                dx = pos[v][0] - pos[u][0]
                forces[u][0] += dx * attraction
                forces[v][0] -= dx * attraction
        for n in pos:
            x, y = pos[n]
            pos[n] = (x + forces[n][0], y + forces[n][1] * 0.1)  # mostly horizontal


def _spread_positions(pos, min_distance=0.12, passes=120):
    """
    Post-process layout positions to push overlapping nodes apart.

    Simple iterative repulsion: for any pair of nodes closer than
    min_distance, push them apart along their connecting vector.
    """
    import math
    nodes = list(pos.keys())
    for _ in range(passes):
        moved = False
        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                xi, yi = pos[nodes[i]]
                xj, yj = pos[nodes[j]]
                dx = xj - xi
                dy = yj - yi
                dist = math.sqrt(dx * dx + dy * dy)
                if dist < min_distance and dist > 0:
                    # Push apart
                    push = (min_distance - dist) / 2.0
                    nx_dir = dx / dist
                    ny_dir = dy / dist
                    pos[nodes[i]] = (xi - nx_dir * push, yi - ny_dir * push)
                    pos[nodes[j]] = (xj + nx_dir * push, yj + ny_dir * push)
                    moved = True
                elif dist == 0:
                    # Identical positions - nudge randomly
                    import random
                    pos[nodes[j]] = (xj + random.uniform(0.05, 0.1),
                                     yj + random.uniform(0.05, 0.1))
                    moved = True
        if not moved:
            break


# ============================================================================
# Atomic write helper
# ============================================================================

def _write_atomic(path, content):
    """Write content to path atomically via a temp file."""
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.tmp')
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(content)
        os.replace(tmp, path)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except Exception:
                pass
        raise
