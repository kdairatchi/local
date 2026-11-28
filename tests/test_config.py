import pytest

from argus.config import Config, apply_env, load_config


def test_env_overrides_fields():
    cfg = Config()
    apply_env(cfg, {
        "ARGUS_URL": "http://box:9000",
        "ARGUS_PROFILE": "pentest",
        "ARGUS_EFFORT": "high",
        "ARGUS_SOFT_LIMIT": "12000",
        "ARGUS_HOME": "~/pentests/.argus",
    })
    assert cfg.server_url == "http://box:9000"
    assert cfg.profile == "pentest"
    assert cfg.reasoning_effort == "high"
    assert cfg.soft_limit == 12000 and isinstance(cfg.soft_limit, int)
    assert str(cfg.home_dir).endswith("pentests/.argus")


def test_env_ignores_blank_and_bad_int():
    cfg = Config()
    apply_env(cfg, {"ARGUS_URL": "", "ARGUS_PROFILE": None and ""})  # blank: no change
    assert cfg.server_url == Config().server_url
    with pytest.raises(ValueError, match="must be an integer"):
        apply_env(cfg, {"ARGUS_HARD_LIMIT": "lots"})


def test_load_config_validates_env(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_PROFILE", "bogus")
    with pytest.raises(ValueError, match="profile must be one of"):
        load_config(tmp_path / "none.toml")
    monkeypatch.setenv("ARGUS_PROFILE", "pentest")
    monkeypatch.setenv("ARGUS_URL", "http://h:1")
    cfg = load_config(tmp_path / "none.toml")
    assert cfg.profile == "pentest" and cfg.server_url == "http://h:1"
