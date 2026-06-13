"""Output path resolution for baseplain graph outputs."""

import hashlib
import json
import os
import re
from pathlib import Path


def find_output_dir():
    """
    Return the .baseplain/ folder at the caller's current working directory.

    The caller's CWD is the correct root because that is where the user
    invoked the tool from. This matches the standard convention for dev
    tools (npm, git, pnpm, etc.).

    Creates the folder if it doesn't exist and writes a .gitignore on
    first creation so the folder is auto-ignored.
    """
    cwd = Path(os.getcwd()).resolve()
    output_dir = cwd / ".baseplain"
    output_dir.mkdir(exist_ok=True)

    gitignore = output_dir / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text("*\n!.gitignore\n")

    return output_dir


def generate_output_basename(scan_dir, filter_config, depth, direction):
    """
    Generate a deterministic, unique basename for the three output files.

    Format: graph_<scope>_<filter>_d<depth><direction>

    Same query -> same basename (overwrites on re-run).
    Different query -> different basename (coexists in the folder).

    Examples:
        graph_src_full_d2both
        graph_src_fn-theme-registry+field-registry_d2both
        graph_src_cn-prisma+database_d3out
        graph_src_fn-theme_cn-prisma_d2both

    If the basename exceeds 100 characters, the filter segment is
    truncated to 60 chars and suffixed with an 8-char hash for uniqueness.
    """
    scope = _scope_segment(scan_dir)
    filter_seg = _filter_segment(filter_config)
    dir_short = {'both': 'both', 'out': 'out', 'in': 'in'}[direction]
    depth_seg = f"d{depth}{dir_short}"

    basename = f"graph_{scope}_{filter_seg}_{depth_seg}"

    # Length cap
    if len(basename) > 100:
        # Hash the full filter JSON for uniqueness
        filter_json = json.dumps(filter_config, sort_keys=True)
        hash_suffix = hashlib.md5(filter_json.encode()).hexdigest()[:8]
        truncated_filter = filter_seg[:60].rstrip('+-_')
        basename = f"graph_{scope}_{truncated_filter}-{hash_suffix}_{depth_seg}"

    # Final sanitisation: only allow safe filesystem characters
    basename = re.sub(r'[^a-zA-Z0-9_+\-]', '-', basename)
    basename = re.sub(r'-+', '-', basename)  # collapse repeated dashes
    return basename


def _scope_segment(scan_dir):
    """Extract a short scope name from the scan directory."""
    path = Path(scan_dir).resolve()
    name = path.name
    if not name or name == '.' or name == '/':
        return 'all'
    return _sanitise(name)


def _filter_segment(filter_config):
    """Build the filter portion of the basename."""
    fn_patterns = filter_config.get('filename', []) or []
    cn_patterns = filter_config.get('content', []) or []
    regex_mode = filter_config.get('regex', False)

    if not fn_patterns and not cn_patterns:
        return 'full'

    parts = []
    if fn_patterns:
        fn_slug = '+'.join(_sanitise(p) for p in fn_patterns)
        parts.append(f"fn-{fn_slug}")
    if cn_patterns:
        cn_slug = '+'.join(_sanitise(p) for p in cn_patterns)
        parts.append(f"cn-{cn_slug}")

    segment = '_'.join(parts)
    if regex_mode:
        segment = f"re-{segment}"
    return segment


def _sanitise(s):
    """Strip characters that aren't safe for filesystem or URL use."""
    s = re.sub(r'[^a-zA-Z0-9]', '-', s)
    s = re.sub(r'-+', '-', s)
    return s.strip('-') or 'x'
