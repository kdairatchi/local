from argus.skills import SkillLibrary, parse_frontmatter


def test_frontmatter_folded_block_scalar():
    text = (
        "---\n"
        "name: demo\n"
        "description: >-\n"
        "  First line of the description\n"
        "  second line that should fold.\n"
        "metadata:\n"
        '  version: "1.0.0"\n'
        "---\n"
        "Body here.\n"
    )
    meta, body = parse_frontmatter(text)
    assert meta["name"] == "demo"
    assert meta["description"] == "First line of the description second line that should fold."
    assert "version" not in meta
    assert body.startswith("Body here.")


def test_frontmatter_literal_block_scalar():
    text = (
        "---\n"
        "name: demo\n"
        "description: |\n"
        "  line one\n"
        "  line two\n"
        "---\n"
        "Body\n"
    )
    meta, _ = parse_frontmatter(text)
    assert meta["description"] == "line one\nline two"


def test_shared_skill_dirs_follow_symlinks_and_skip_hidden(tmp_path):
    real = tmp_path / "installed" / "browser"
    real.mkdir(parents=True)
    (real / "SKILL.md").write_text("---\nname: browser\ndescription: Drive a browser\n---\nRun `browser skill`.\n")
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "browser").symlink_to(real)
    (shared / ".trash" / "old").mkdir(parents=True)
    (shared / ".trash" / "old" / "SKILL.md").write_text("---\nname: old\n---\n")
    lib = SkillLibrary([tmp_path / "project", shared])
    assert lib.names() == ["browser"]
    assert lib.get("browser").path.parent == shared / "browser"
