"""Regression tests for --call-graph against the miniapp fixture.

Covers: outbound call trees (route handler -> lib chain), local + imported
function resolution, JSX child rendering with props, and inbound JSX trees.
"""
import pytest


def test_post_route_call_graph_entry(baseplain):
    """POST handler in app/api/users/route.ts is found as the tree root."""
    code, out, err = baseplain(
        "--light", "--call-graph", "POST",
        "--file", "app/api/users/route.ts", "--call-depth", "3",
    )
    assert code == 0
    assert "CALL GRAPH: POST (app/api/users/route.ts)" in out
    assert "POST()" in out
    assert "app/api/users/route.ts:5" in out


def test_post_route_follows_alias_imports_to_depth(baseplain):
    """Depth-3 tree follows @/ alias imports: registerUser, then nested saveUser."""
    code, out, err = baseplain(
        "--light", "--call-graph", "POST",
        "--file", "app/api/users/route.ts", "--call-depth", "3",
    )
    assert code == 0
    assert "registerUser()" in out
    assert "lib/helpers.ts:8" in out
    # depth 2: saveUser imported by registerUser via @/lib/users
    assert "saveUser()" in out
    assert "lib/users.ts:3" in out


def test_register_user_shows_local_function_call(baseplain):
    """registerUser resolves the non-exported local function buildCacheKey."""
    code, out, err = baseplain(
        "--light", "--call-graph", "registerUser", "--file", "lib/helpers.ts",
    )
    assert code == 0
    assert "CALL GRAPH: registerUser (lib/helpers.ts)" in out
    assert "registerUser()" in out
    assert "lib/helpers.ts:8" in out
    assert "buildCacheKey()" in out


def test_register_user_shows_imported_save_user(baseplain):
    """registerUser tree includes the imported saveUser with its source location."""
    code, out, err = baseplain(
        "--light", "--call-graph", "registerUser", "--file", "lib/helpers.ts",
    )
    assert code == 0
    assert "saveUser()" in out
    assert "lib/users.ts:3" in out


def test_card_jsx_tree_shows_button_child_with_prop(baseplain):
    """Card's outbound tree shows Button as a [jsx] child carrying the label prop."""
    code, out, err = baseplain(
        "--light", "--call-graph", "Card", "--file", "components/Card.tsx",
    )
    assert code == 0
    assert "CALL GRAPH: Card (components/Card.tsx)" in out
    assert "Card()" in out
    assert "components/Card.tsx:4" in out
    assert "Button()" in out
    assert "components/Button.tsx:1" in out
    assert "[jsx]" in out
    assert 'label={"Save"}' in out


def test_button_inbound_tree_shows_card_render_site(baseplain):
    """--graph-direction in produces an inbound JSX tree: Card renders Button."""
    code, out, err = baseplain(
        "--light", "--call-graph", "Button",
        "--file", "components/Button.tsx", "--graph-direction", "in",
    )
    assert code == 0
    assert "INBOUND JSX TREE: Button" in out
    assert "Render sites found: 1" in out
    assert "Card()" in out
    assert "components/Card.tsx:9" in out
    assert 'label={"Save"}' in out
