"""
Diff-aware mode for baseplain.

Uses GitPython to find files changed since a given git revision,
then optionally expands to include their dependents (files that import them).
"""

from pathlib import Path
from typing import List, Optional, Set
import sys


def get_changed_files(
    scan_root: Path,
    since: str = 'HEAD~5',
    extensions: List[str] = None,
) -> List[Path]:
    """Get files changed since a git revision.

    Args:
        scan_root: directory being scanned (must be within a git repo)
        since: git revision specifier (e.g., HEAD~5, main, abc1234)
        extensions: only include files with these extensions

    Returns:
        List of absolute file paths that changed.
    """
    if extensions is None:
        extensions = ['.ts', '.tsx', '.jsx']

    try:
        import git
    except ImportError:
        print("  ⚠ GitPython not installed. Run: pip install gitpython", file=sys.stderr)
        return []

    # Find the git repo root
    try:
        repo = git.Repo(str(scan_root), search_parent_directories=True)
    except git.InvalidGitRepositoryError:
        print(f"  ⚠ Not a git repository: {scan_root}", file=sys.stderr)
        return []

    repo_root = Path(repo.working_dir)

    # Get changed files
    try:
        diff_output = repo.git.diff(since, 'HEAD', '--name-only', '--diff-filter=ACMR')
    except git.GitCommandError as e:
        print(f"  ⚠ Git error: {e}", file=sys.stderr)
        return []

    if not diff_output.strip():
        return []

    changed = []
    skipped = 0
    for rel_path in diff_output.strip().split('\n'):
        abs_path = (repo_root / rel_path).resolve()

        # Must be within scan_root
        try:
            abs_path.relative_to(scan_root.resolve())
        except ValueError:
            continue

        # Must match extensions (but report skipped count)
        if extensions and abs_path.suffix not in extensions:
            skipped += 1
            continue

        if abs_path.exists():
            changed.append(abs_path)

    if skipped:
        print(f"  📋 {skipped} non-code files also changed (excluded by extension filter)",
              file=sys.stderr)

    return changed


def expand_with_dependents(
    changed_files: List[Path],
    symbol_table,
    depth: int = 1,
) -> Set[str]:
    """Expand a set of changed files to include their dependents.

    Args:
        changed_files: list of changed file paths
        symbol_table: populated SymbolTable with reverse_imports
        depth: how many levels of dependents to include

    Returns:
        Set of absolute file path strings (changed + dependents).
    """
    all_files = set(str(f) for f in changed_files)
    frontier = set(all_files)

    for _ in range(depth):
        next_frontier = set()
        for f in frontier:
            importers = symbol_table.get_importers_of(f)
            for imp in importers:
                if imp not in all_files:
                    next_frontier.add(imp)
                    all_files.add(imp)
        frontier = next_frontier
        if not frontier:
            break

    return all_files


def format_diff_summary(changed_count: int, dependent_count: int, since: str) -> str:
    """Format a summary line for diff-aware mode."""
    total = changed_count + dependent_count
    parts = [f"{changed_count} changed"]
    if dependent_count > 0:
        parts.append(f"{dependent_count} dependents")
    return f"diff-aware: {since}, {' + '.join(parts)} = {total} files"
