"""Tests for the named prompt templates library."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import prompts


@pytest.fixture(autouse=True)
def isolated_prompts_dir(tmp_path: Path,
                          monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(prompts, "PROMPTS_DIR", tmp_path / "prompts")
    return tmp_path / "prompts"


def test_list_empty(isolated_prompts_dir: Path) -> None:
    assert prompts.list_all() == []


def test_save_and_get_roundtrip() -> None:
    p = prompts.save("recon-triage", "Review the recon folder for {{handle}}.",
                      category="recon", tags=["triage", "surface"])
    assert p.name == "recon-triage"
    assert p.category == "recon"
    assert p.tags == ["triage", "surface"]

    fetched = prompts.get("recon-triage")
    assert fetched is not None
    assert fetched.body.strip() == "Review the recon folder for {{handle}}."
    assert fetched.category == "recon"
    assert fetched.tags == ["triage", "surface"]


def test_save_rejects_invalid_name() -> None:
    with pytest.raises(ValueError):
        prompts.save("Invalid Name With Spaces", "body")
    with pytest.raises(ValueError):
        prompts.save("../../etc/passwd", "body")
    with pytest.raises(ValueError):
        prompts.save("", "body")


def test_save_overwrites() -> None:
    prompts.save("x", "first body")
    prompts.save("x", "second body")
    p = prompts.get("x")
    assert p is not None
    assert "second body" in p.body


def test_get_missing_returns_none() -> None:
    assert prompts.get("never-saved") is None


def test_delete() -> None:
    prompts.save("tmp", "body")
    assert prompts.delete("tmp") is True
    assert prompts.get("tmp") is None
    assert prompts.delete("tmp") is False  # idempotent


def test_render_substitutes_variables() -> None:
    p = prompts.save("x", "Hello {{name}}, your target is {{handle}}.")
    assert prompts.render(p, {"name": "kdai", "handle": "mapbox"}) \
        == "Hello kdai, your target is mapbox."


def test_render_leaves_unknown_placeholders() -> None:
    """A missing variable should NOT silently resolve to empty — the
    caller flags it as unresolved so the user sees which var to pass."""
    p = prompts.save("x", "Hello {{name}}.")
    out = prompts.render(p, {})
    assert "{{name}}" in out


def test_install_starter_populates_known_prompts(
    isolated_prompts_dir: Path,
) -> None:
    created = prompts.install_starter()
    # Every name in STARTER should be created.
    assert set(created) == {name for name, *_ in prompts.STARTER}
    # And each file is parseable.
    for p in prompts.list_all():
        assert p.category  # starter pack always sets a category


def test_install_starter_idempotent(isolated_prompts_dir: Path) -> None:
    first = prompts.install_starter()
    second = prompts.install_starter()
    assert set(first) == {name for name, *_ in prompts.STARTER}
    assert second == []  # already present, skipped


def test_install_starter_force_overwrites(isolated_prompts_dir: Path) -> None:
    # Pre-seed a prompt with the same name as a starter.
    prompts.save("recon-triage", "CUSTOM — do not overwrite me",
                  category="custom")
    prompts.install_starter(force=False)
    assert "CUSTOM" in prompts.get("recon-triage").body

    prompts.install_starter(force=True)
    body = prompts.get("recon-triage").body
    assert "CUSTOM" not in body
    assert "{{handle}}" in body


def test_short_summary_skips_frontmatter_and_comments() -> None:
    p = prompts.save("x", "# a heading comment\n\nFirst real content line here.")
    assert p.short(limit=40) == "First real content line here."


def test_list_returns_sorted() -> None:
    for name in ("z-last", "a-first", "m-middle"):
        prompts.save(name, "body")
    rows = prompts.list_all()
    assert [r.name for r in rows] == ["a-first", "m-middle", "z-last"]


def test_frontmatter_roundtrip_preserves_tags() -> None:
    prompts.save("x", "body", category="cat-a", tags=["t1", "t2", "t3"])
    p = prompts.get("x")
    assert p.category == "cat-a"
    assert p.tags == ["t1", "t2", "t3"]
