"""Import path resolution for TypeScript/Next.js projects."""

import json
import re
from pathlib import Path


# Module-level cache for parsed tsconfig files, keyed by project root
_TSCONFIG_CACHE = {}


def resolve_import(specifier, importing_file, scan_root, project_root=None):
    """
    Resolve an import specifier to an absolute file path under scan_root.

    Args:
        specifier: the raw import string (e.g. "./foo", "@/lib/bar", "react")
        importing_file: absolute path to the file doing the import
        scan_root: absolute path to the scan root (e.g. /abs/.../src)
        project_root: absolute path to the project root for tsconfig lookup.
                      Defaults to the nearest directory at or above scan_root
                      that contains a tsconfig.json (mirrors tsc resolution).

    Returns:
        Absolute Path if the specifier resolves to an internal file.
        None if external, unresolvable, or outside the scan root.
    """
    if project_root is None:
        project_root = _find_project_root(scan_root)

    # External packages: bare identifiers that don't start with . or /
    if not specifier.startswith('.') and not specifier.startswith('/') and not specifier.startswith('@/'):
        # Could still be a tsconfig alias - check that first
        tsconfig_paths = _load_tsconfig_paths(project_root)
        resolved_alias = _try_tsconfig_paths(specifier, tsconfig_paths, project_root)
        if resolved_alias is None:
            return None
        candidate_base = resolved_alias
    elif specifier.startswith('@/'):
        # Next.js convention: @/ maps to src/ by default
        tsconfig_paths = _load_tsconfig_paths(project_root)
        resolved_alias = _try_tsconfig_paths(specifier, tsconfig_paths, project_root)
        if resolved_alias is not None:
            candidate_base = resolved_alias
        else:
            # Fallback: @/ -> src/
            candidate_base = project_root / "src" / specifier[2:]
    else:
        # Relative import
        importer_dir = Path(importing_file).parent
        candidate_base = (importer_dir / specifier).resolve()

    # Try common extensions and index files
    resolved = _try_extensions(candidate_base)
    if resolved is None:
        return None

    # Must be inside the scan root
    try:
        resolved.relative_to(Path(scan_root).resolve())
    except ValueError:
        return None

    return resolved


def _find_project_root(scan_root):
    """Nearest directory at or above scan_root containing a tsconfig.json.

    TypeScript resolves config upward from the source files, so a tsconfig
    sitting AT the scan root (project scanned with ".") must win over the
    historical default of scan_root.parent. Falls back to scan_root.parent
    when no tsconfig exists anywhere above (preserves @/ -> src/ fallback).
    """
    scan_root = Path(scan_root).resolve()
    for candidate in (scan_root, *scan_root.parents):
        if (candidate / 'tsconfig.json').is_file():
            return candidate
    return scan_root.parent


def _try_extensions(base):
    """Try attaching common TS extensions and index variants."""
    base = Path(base)

    # Direct file match
    if base.is_file():
        return base.resolve()

    # Try extensions
    for ext in ('.ts', '.tsx', '.js', '.jsx'):
        candidate = Path(str(base) + ext)
        if candidate.is_file():
            return candidate.resolve()

    # Try index files inside a directory
    if base.is_dir():
        for index_name in ('index.ts', 'index.tsx', 'index.js', 'index.jsx'):
            candidate = base / index_name
            if candidate.is_file():
                return candidate.resolve()

    return None


def _load_tsconfig_paths(project_root):
    """
    Load and cache tsconfig.json compilerOptions.paths for a project.

    Returns a dict like {"@/*": "./src/*"} or empty dict on any failure.
    """
    project_root = Path(project_root).resolve()
    cache_key = str(project_root)
    if cache_key in _TSCONFIG_CACHE:
        return _TSCONFIG_CACHE[cache_key]

    tsconfig_path = project_root / "tsconfig.json"
    if not tsconfig_path.exists():
        _TSCONFIG_CACHE[cache_key] = {}
        return {}

    try:
        with open(tsconfig_path, 'r') as f:
            text = f.read()
        # Strip JSON comments (tsconfig allows them, standard JSON doesn't)
        text = _strip_json_comments(text)
        config = json.loads(text)
        paths = config.get("compilerOptions", {}).get("paths", {})
        _TSCONFIG_CACHE[cache_key] = paths
        return paths
    except Exception:
        _TSCONFIG_CACHE[cache_key] = {}
        return {}


def _strip_json_comments(text):
    """Strip // and /* */ comments from JSON text (tsconfig flavour)."""
    # Block comments
    text = re.sub(r'/\*[\s\S]*?\*/', '', text)
    # Line comments
    text = re.sub(r'//[^\n]*', '', text)
    return text


def _try_tsconfig_paths(specifier, paths_map, project_root):
    """
    Try to resolve a specifier against tsconfig paths.

    Returns an absolute Path (candidate base, not yet extension-resolved)
    or None if no mapping matches.
    """
    project_root = Path(project_root)

    for pattern, targets in paths_map.items():
        if not targets:
            continue
        target = targets[0]  # Take first target; full resolution is overkill for POC

        if pattern.endswith('/*'):
            prefix = pattern[:-2]
            if specifier.startswith(prefix):
                rest = specifier[len(prefix):].lstrip('/')
                target_base = target.rstrip('/*').rstrip('/')
                return (project_root / target_base / rest).resolve()
        elif pattern == specifier:
            return (project_root / target.rstrip('/*')).resolve()

    return None
