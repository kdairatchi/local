import json

from argus.config import Config
from argus.engagement import Engagement
from argus.tools import engagement_tools as et
from argus.tools.registry import ToolContext, ToolError

from conftest import call, reply


def _eng(tmp_path):
    return Engagement(tmp_path / "e.json")


def test_track_upserts_and_persists(tmp_path):
    e = _eng(tmp_path)
    e.track("GET /api/users (low-priv)", "todo")
    e.track("GET /api/users (low-priv)", "vuln", "returns all users, no role check")
    assert len(e.coverage) == 1
    assert e.coverage[0]["status"] == "vuln" and "no role check" in e.coverage[0]["note"]
    # persisted and reloadable
    e2 = Engagement(tmp_path / "e.json")
    assert e2.coverage == e.coverage


def test_todo_and_report(tmp_path):
    e = _eng(tmp_path)
    e.track("recon", "tested")
    e.track("POST /api/admin", "todo")
    e.add_finding("IDOR on orders", "high", "GET /orders/4471 as user A -> user B data",
                  repro="swap id", recommendation="check ownership")
    e.add_finding("verbose errors", "low", "stack trace leaked")
    assert e.todo() == ["POST /api/admin"]
    report = e.render_report()
    # critical/high first
    assert report.index("IDOR on orders") < report.index("verbose errors")
    assert "HIGH" in report and "GET /orders/4471" in report and "[todo] POST /api/admin" in report


def test_tools_dispatch_and_validate(tmp_path):
    cfg = Config(home_dir=tmp_path)
    ctx = ToolContext(cfg, None, None, None, engagement=_eng(tmp_path))
    assert "tracked [todo]" in et.track(ctx, "enumerate endpoints")
    assert "1 item(s) still todo" in et.track(ctx, "enumerate endpoints", "todo")
    out = et.finding(ctx, "SQLi", "high", "error-based at id param")
    assert "recorded finding [high] SQLi" in out
    assert "enumerate endpoints" in et.coverage(ctx)
    import pytest
    with pytest.raises(ToolError, match="status must be"):
        et.track(ctx, "x", "bogus")
    with pytest.raises(ToolError, match="severity must be"):
        et.finding(ctx, "x", "huge", "e")


def test_tracker_tools_are_auto_allowed():
    cfg = Config()
    for name in ("track", "finding", "coverage"):
        assert name in cfg.auto_allow
