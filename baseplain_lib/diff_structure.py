"""
Pattern inconsistency detection via structural AST comparison.

Compares 2-3 similar TypeScript/TSX files structurally using tree edit distance
(apted) to find shared patterns and divergences.
"""

from pathlib import Path
from typing import List, Dict, Tuple
import sys

from .symbol_table import reparse_file

try:
    from apted import APTED
    from apted.helpers import Tree as AptedTree
    _APTED_AVAILABLE = True
except ImportError:
    _APTED_AVAILABLE = False


# Structural node types to keep (strip leaves like identifiers and literals)
STRUCTURAL_TYPES = {
    'program', 'export_statement', 'import_statement',
    'function_declaration', 'arrow_function', 'method_definition',
    'class_declaration', 'class_body',
    'if_statement', 'else_clause', 'switch_statement', 'switch_case', 'switch_default',
    'for_statement', 'for_in_statement', 'while_statement', 'do_statement',
    'try_statement', 'catch_clause', 'finally_clause',
    'return_statement', 'throw_statement',
    'variable_declaration', 'lexical_declaration', 'variable_declarator',
    'assignment_expression',
    'call_expression', 'new_expression',
    'statement_block', 'expression_statement',
    'jsx_element', 'jsx_self_closing_element', 'jsx_opening_element',
    'jsx_expression', 'jsx_attribute',
    'type_alias_declaration', 'interface_declaration', 'enum_declaration',
    'object', 'object_pattern', 'array', 'array_pattern',
    'pair', 'spread_element',
    'await_expression', 'yield_expression',
    'ternary_expression', 'binary_expression', 'unary_expression',
    'formal_parameters', 'required_parameter', 'optional_parameter',
}


def compare_structure(
    files: List[str],
    scan_root: Path,
) -> Dict:
    """Compare 2-3 files structurally.

    Args:
        files: list of 2-3 absolute file paths
        scan_root: for relative path display

    Returns:
        {
            'files': [rel_paths],
            'pairwise': [{'file_a': str, 'file_b': str, 'distance': int,
                         'similarity': float, 'max_size': int}],
            'shared_patterns': [str],
            'divergences': [str],
        }
    """
    if not _APTED_AVAILABLE:
        return {'error': 'apted library not installed. Run: pip install apted'}

    if len(files) < 2 or len(files) > 3:
        return {'error': 'Provide 2 or 3 files for structural comparison'}

    # Parse and convert to structural trees
    trees = []
    rel_paths = []
    structural_summaries = []

    for fp in files:
        try:
            root_node, source = reparse_file(fp)
            apted_tree = _to_structural_tree(root_node)
            summary = _extract_structural_summary(root_node, source)
            trees.append(apted_tree)
            rel_paths.append(str(Path(fp).relative_to(scan_root)))
            structural_summaries.append(summary)
        except Exception as e:
            return {'error': f"Failed to parse {Path(fp).name}: {e}"}

    # Pairwise comparison
    pairwise = []
    for i in range(len(files)):
        for j in range(i + 1, len(files)):
            apted_calc = APTED(trees[i], trees[j])
            distance = apted_calc.compute_edit_distance()
            max_size = max(_tree_size(trees[i]), _tree_size(trees[j]))
            similarity = 1.0 - (distance / max_size) if max_size > 0 else 1.0

            pairwise.append({
                'file_a': rel_paths[i],
                'file_b': rel_paths[j],
                'distance': distance,
                'similarity': round(similarity * 100, 1),
                'max_size': max_size,
            })

    # Find shared patterns and divergences
    shared, divergences = _analyze_patterns(structural_summaries, rel_paths)

    return {
        'files': rel_paths,
        'pairwise': pairwise,
        'shared_patterns': shared,
        'divergences': divergences,
    }


def _to_structural_tree(node) -> 'AptedTree':
    """Convert a tree-sitter node to an apted Tree, keeping only structural types."""
    children = []
    for child in node.children:
        if child.is_named and child.type in STRUCTURAL_TYPES:
            children.append(_to_structural_tree(child))

    return AptedTree(node.type, *children)


def _tree_size(tree) -> int:
    """Count total nodes in an apted tree."""
    count = 1
    for child in tree.children:
        count += _tree_size(child)
    return count


def _extract_structural_summary(root_node, source: bytes) -> Dict:
    """Extract a summary of structural patterns in a file."""
    from .symbol_table import _get_text, _find_child_text

    summary = {
        'imports': [],
        'exports': [],
        'functions': [],
        'hooks': [],         # React hooks (useState, useEffect, etc.)
        'state_mgmt': [],    # useReducer, Context usage
        'error_handling': [],  # try/catch patterns
        'async_patterns': [],  # async/await usage
        'jsx_components': [],  # JSX component names used
    }

    def visit(node):
        if node.type == 'import_statement':
            summary['imports'].append(_get_text(node, source)[:100])

        elif node.type in ('function_declaration', 'arrow_function'):
            name = _find_child_text(node, 'identifier', source) or '<anonymous>'
            is_async = any(c.type == 'async' for c in node.children)
            summary['functions'].append(f"{'async ' if is_async else ''}{name}")

        elif node.type == 'call_expression' and node.children:
            callee = node.children[0]
            if callee.type == 'identifier':
                name = _get_text(callee, source)
                if name.startswith('use'):
                    summary['hooks'].append(name)

        elif node.type == 'try_statement':
            summary['error_handling'].append(f"try/catch at line {node.start_point[0] + 1}")

        elif node.type == 'await_expression':
            summary['async_patterns'].append(f"await at line {node.start_point[0] + 1}")

        elif node.type == 'export_statement':
            # Just count, detail is already in exports
            name = _find_child_text(node, 'identifier', source)
            if name:
                summary['exports'].append(name)

        for child in node.children:
            visit(child)

    visit(root_node)
    return summary


def _analyze_patterns(summaries: List[Dict], names: List[str]) -> Tuple[List[str], List[str]]:
    """Compare structural summaries to find shared patterns and divergences."""
    shared = []
    divergences = []
    n = len(summaries)

    # Compare hooks
    hooks_sets = [set(s['hooks']) for s in summaries]
    common_hooks = hooks_sets[0]
    for hs in hooks_sets[1:]:
        common_hooks = common_hooks & hs
    if common_hooks:
        shared.append(f"Shared hooks: {', '.join(sorted(common_hooks))}")

    for i, hs in enumerate(hooks_sets):
        unique = hs - common_hooks
        if unique:
            divergences.append(f"{names[i]}: unique hooks: {', '.join(sorted(unique))}")

    # Compare function counts
    func_counts = [len(s['functions']) for s in summaries]
    if max(func_counts) - min(func_counts) > 5:
        for i, count in enumerate(func_counts):
            divergences.append(f"{names[i]}: {count} functions")

    # Compare error handling
    error_counts = [len(s['error_handling']) for s in summaries]
    if len(set(error_counts)) > 1:
        for i, count in enumerate(error_counts):
            divergences.append(f"{names[i]}: {count} try/catch blocks")

    # Compare async patterns
    async_counts = [len(s['async_patterns']) for s in summaries]
    all_have_async = all(c > 0 for c in async_counts)
    none_have_async = all(c == 0 for c in async_counts)
    if all_have_async:
        shared.append("All use async/await")
    elif not none_have_async:
        for i, count in enumerate(async_counts):
            if count == 0:
                divergences.append(f"{names[i]}: no async/await (others have it)")

    # Compare import count
    import_counts = [len(s['imports']) for s in summaries]
    shared.append(f"Import counts: {', '.join(f'{names[i]}={c}' for i, c in enumerate(import_counts))}")

    return shared, divergences


def format_diff_structure(result: Dict) -> str:
    """Format structural comparison results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    lines = [
        f"\n{'═' * 60}",
        f"  STRUCTURAL COMPARISON",
        f"{'═' * 60}",
        f"  Files: {', '.join(result['files'])}",
        "",
        "  Pairwise similarity:",
    ]

    for p in result['pairwise']:
        lines.append(f"    {p['file_a']}")
        lines.append(f"      ↔ {p['file_b']}")
        lines.append(f"      {p['similarity']}% similar (edit distance: {p['distance']}, nodes: {p['max_size']})")
        lines.append("")

    if result['shared_patterns']:
        lines.append("  Shared patterns:")
        for p in result['shared_patterns']:
            lines.append(f"    ✓ {p}")
        lines.append("")

    if result['divergences']:
        lines.append("  Divergences:")
        for d in result['divergences']:
            lines.append(f"    ✗ {d}")
        lines.append("")

    lines.append(f"{'═' * 60}")
    return '\n'.join(lines) + '\n'
