"""
Smart domain grouping for baseplain output.

Groups compressed output lines by @DOMAIN annotation or by directory structure.
"""

from pathlib import Path
from typing import List, Dict, Tuple, Optional
from collections import defaultdict


def group_results(
    results: List[Dict],
    annotation_map: Dict[str, Dict[str, str]],
    compressed_lines: List[str],
    mode: str = 'domain',
    scan_root: Optional[Path] = None,
) -> List[Tuple[str, List[str]]]:
    """Group compressed output lines by domain or directory.

    Args:
        results: list of parse result dicts (with 'file' key)
        annotation_map: {abs_file_path: {TAG: value}}
        compressed_lines: list of compressed output strings (parallel to results)
        mode: 'domain' (by @DOMAIN annotation) or 'directory' (by top-level dir)
        scan_root: for relative path computation

    Returns:
        [(group_name, [compressed_lines])] sorted by group name, with
        'UNCATEGORIZED' last.
    """
    groups = defaultdict(list)

    for i, file_data in enumerate(results):
        if i >= len(compressed_lines):
            break

        file_path = file_data['file']
        line = compressed_lines[i]

        if mode == 'domain':
            ann = annotation_map.get(file_path, {})
            domain = ann.get('DOMAIN', '')
            if domain:
                # May have multiple comma-separated domains
                primary = domain.split(',')[0].strip().lower()
                group = primary.upper()
            else:
                group = 'UNCATEGORIZED'
        else:
            # Directory mode: use first path segment after scan_root
            try:
                rel = Path(file_path).relative_to(scan_root) if scan_root else Path(file_path)
                parts = rel.parts
                group = parts[0].upper() if parts else 'ROOT'
            except ValueError:
                group = 'OTHER'

        groups[group].append(line)

    # Sort groups: alphabetical, but UNCATEGORIZED last
    sorted_groups = sorted(
        groups.items(),
        key=lambda g: (g[0] == 'UNCATEGORIZED', g[0])
    )

    return sorted_groups


def format_grouped_output(groups: List[Tuple[str, List[str]]]) -> str:
    """Format grouped results with section headers."""
    lines = []
    for group_name, group_lines in groups:
        count = len(group_lines)
        lines.append(f"\n{'═' * 3} {group_name} ({count} files) {'═' * 3}")
        lines.extend(group_lines)

    return '\n'.join(lines)
