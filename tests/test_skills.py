from argus.skills import SkillLibrary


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
