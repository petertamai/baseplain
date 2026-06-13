"""Contract tests for internal APIs shared across analysis modules.

These exist because _extract_calls_in_function() changed shape (3-tuples to
5-tuples when JSX support landed) and silently broke mutations, verify_flow
and trace. Any future shape change must fail HERE first, loudly.
"""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import importlib.util

spec = importlib.util.spec_from_file_location(
    "baseplain_main", REPO_ROOT / "baseplain"
)


def _parse_fixture_file(rel_path: str):
    from tree_sitter import Parser, Language
    import tree_sitter_typescript as tst

    src = (Path(__file__).parent / "fixtures" / "miniapp" / rel_path).read_bytes()
    lang = Language(tst.language_tsx() if rel_path.endswith("x") else tst.language_typescript())
    parser = Parser(lang)
    return parser.parse(src).root_node, src


def test_extract_calls_returns_5_tuples():
    """The shared call-extraction API returns exactly 5 elements per call:
    (name, line, is_member, is_jsx, jsx_props)."""
    from baseplain_lib.call_graph import _extract_calls_in_function

    root, src = _parse_fixture_file("lib/helpers.ts")
    calls = _extract_calls_in_function(root, src, "registerUser")

    assert calls, "expected registerUser to contain calls"
    for entry in calls:
        assert len(entry) == 5, (
            f"_extract_calls_in_function tuple shape changed: got {len(entry)} "
            f"elements {entry!r}. Update ALL consumers (mutations.py, "
            f"verify_flow.py, trace.py, call_graph.py) and this test."
        )
        name, line, is_member, is_jsx, props = entry
        assert isinstance(name, str)
        assert isinstance(line, int)


def test_extract_calls_jsx_components_flagged():
    """JSX component renders are returned with is_jsx=True."""
    from baseplain_lib.call_graph import _extract_calls_in_function

    root, src = _parse_fixture_file("components/Card.tsx")
    calls = _extract_calls_in_function(root, src, "Card")

    jsx = [c for c in calls if c[3]]
    assert any(c[0] == "Button" for c in jsx), (
        f"expected <Button /> as a JSX call edge, got {calls!r}"
    )


def test_all_consumers_import_cleanly():
    """Every analysis module imports without error (catches syntax/API drift)."""
    import baseplain_lib.mutations
    import baseplain_lib.verify_flow
    import baseplain_lib.verify_parallel
    import baseplain_lib.trace
    import baseplain_lib.data_flow
    import baseplain_lib.security_audit
    import baseplain_lib.tenant_isolation
    import baseplain_lib.call_graph
    import baseplain_lib.symbol_table
    import baseplain_lib.dead_exports
    import baseplain_lib.impact_analysis  # noqa: F401
