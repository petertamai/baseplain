"""
Annotation query engine for baseplain.

Filters and queries the annotation map by tag name, value content,
and cross-references (e.g., find all files whose @DEPENDS mentions a given file).
"""

from pathlib import Path
from typing import List, Dict, Optional
import re


def query_annotations(
    annotation_map: Dict[str, Dict[str, str]],
    scan_root: Path,
    tag: Optional[str] = None,
    value_pattern: Optional[str] = None,
    references: Optional[str] = None,
    use_regex: bool = False,
) -> List[Dict]:
    """Query annotations by tag name, value content, or cross-reference.

    Args:
        annotation_map: {abs_file_path: {TAG: value}} from extract_annotations
        scan_root: for relative path display
        tag: filter by tag name (e.g., 'CRITICAL', 'DEPENDS')
        value_pattern: substring or regex to match in annotation values
        references: find annotations that reference this filename
        use_regex: treat value_pattern as regex

    Returns:
        [{'file': rel_path, 'abs_file': str, 'tag': str, 'value': str}]
    """
    results = []

    for file_path, annotations in annotation_map.items():
        rel_path = str(Path(file_path).relative_to(scan_root))

        for ann_tag, ann_value in annotations.items():
            # Filter by tag name
            if tag and ann_tag != tag.upper().lstrip('@'):
                continue

            # Filter by value pattern
            if value_pattern:
                if use_regex:
                    try:
                        if not re.search(value_pattern, ann_value, re.IGNORECASE):
                            continue
                    except re.error:
                        continue
                else:
                    if value_pattern.lower() not in ann_value.lower():
                        continue

            # Filter by cross-reference
            if references:
                ref_lower = references.lower()
                if ref_lower not in ann_value.lower():
                    continue

            results.append({
                'file': rel_path,
                'abs_file': file_path,
                'tag': ann_tag,
                'value': ann_value,
            })

    results.sort(key=lambda r: (r['file'], r['tag']))
    return results


def format_annotation_query(results: List[Dict], tag: Optional[str] = None,
                             value_pattern: Optional[str] = None,
                             references: Optional[str] = None) -> str:
    """Format annotation query results."""
    query_desc = []
    if tag:
        query_desc.append(f"@{tag.upper()}")
    if value_pattern:
        query_desc.append(f'containing "{value_pattern}"')
    if references:
        query_desc.append(f'referencing "{references}"')

    header = ' '.join(query_desc) if query_desc else 'all annotations'

    lines = [
        f"\n{'═' * 60}",
        f"  ANNOTATION QUERY: {header}",
        f"{'═' * 60}",
        f"  Found {len(results)} matches",
        "",
    ]

    current_file = None
    for r in results:
        if r['file'] != current_file:
            current_file = r['file']
            lines.append(f"  {current_file}:")

        value = r['value']
        if len(value) > 100:
            value = value[:97] + '...'
        lines.append(f"    @{r['tag']}: {value}")

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'
