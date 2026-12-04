import os

from rich.console import Console

from argus.client import Progress
from argus.sessions import SessionStore, kv_filename, prune_kv
from argus.tools.registry import ToolResult
from argus.ui import THEME, TerminalUI

from conftest import call, reply


class KVClient:
    """Mixin-style additions to FakeClient for slot save/restore."""
    def __init__(self, inner):
        self.inner = inner
        self.saved, self.restored = [], []

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def slot_save(self, filename):
        self.saved.append(filename)
        return 1234

    def slot_restore(self, filename):
        self.restored.append(filename)
        return 1234


def test_session_saved_and_resumed(make_agent, workdir):
    (workdir / "a.txt").write_text("hi\n")
    agent, client = make_agent([
        reply(tool_calls=[call("read_file", {"path": "a.txt"})]),
        reply("It says hi."),
    ])
    agent.run_turn("What is in a.txt? please check")
    sid, prompt = agent.session_id, agent.conv.system_prompt
    saved = agent.store.load(sid)
    assert saved["title"] == "What is in a.txt? please check"
    assert saved["messages"] == agent.conv.messages
    assert saved["cwd"] == os.getcwd()

    # A later run in the same folder: new agent, resume, keep going.
    agent2, client2 = make_agent([reply("Still hi.")])
    agent2.memory.save("new-fact", "changed since", "x")  # would change a fresh system prompt
    agent2.new_session()
    assert agent2.conv.system_prompt != prompt
    agent2.resume(sid)
    assert agent2.conv.system_prompt == prompt  # frozen prompt restored: same cache prefix
    agent2.run_turn("and now?")
    sent = client2.sent[0]
    assert sent[: len(client.sent[-1])] == client.sent[-1]  # old request is an exact prefix
    assert agent2.store.load(sid)["messages"][-1]["content"] == "Still hi."


def test_new_session_is_not_saved_until_used(make_agent):
    agent, _ = make_agent([])
    agent.save()
    assert agent.store.list() == []


def test_kv_save_and_restore(make_agent):
    agent, client = make_agent([reply("one")])
    agent.client = KVClient(client)
    agent.run_turn("hello")
    assert agent.save_kv() == 1234
    assert agent.client.saved == [kv_filename(agent.session_id)]
    assert agent.save_kv() == 0  # nothing new since last save
    sid = agent.session_id
    assert agent.store.load(sid)["kv"] == kv_filename(sid)  # recorded without another save()

    agent2, client2 = make_agent([])
    agent2.client = KVClient(client2)
    assert agent2.resume(sid) == 0  # KV file not on disk: never send a failing restore
    assert agent2.client.restored == []
    agent2.cfg.kv_path.mkdir(parents=True)
    (agent2.cfg.kv_path / kv_filename(sid)).write_bytes(b"x")
    assert agent2.resume(sid) == 1234
    assert agent2.client.restored == [kv_filename(sid)]


def test_kv_unsupported_server_disables_quietly(make_agent):
    agent, client = make_agent([reply("one"), reply("two")])
    client.slot_save = lambda filename: -1
    agent.run_turn("a")
    assert agent.save_kv() == 0 and agent.kv_enabled is False
    agent.run_turn("b")
    client.slot_save = lambda filename: 1 / 0  # must not be called again
    assert agent.save_kv() == 0


def test_store_list_resolve_and_prune(tmp_path):
    store = SessionStore(tmp_path / "s")
    for i, cwd in enumerate(["/a", "/b", "/a"]):
        store.save({"id": f"2026-{i}", "title": f"t{i}", "cwd": cwd, "messages": [1, 2]})
    assert [s.id for s in store.list("/a")] == ["2026-2", "2026-0"]
    assert store.resolve("1", "/a") == "2026-2"
    assert store.resolve("2026-1") == "2026-1"
    assert store.resolve("2026") is None  # ambiguous prefix
    kv = tmp_path / "kv"
    kv.mkdir()
    for i in range(4):
        f = kv / f"argus-{i}.bin"
        f.write_text("x")
        os.utime(f, (i, i))
    prune_kv(kv, keep=2)
    assert sorted(f.name for f in kv.iterdir()) == ["argus-2.bin", "argus-3.bin"]


def test_ui_renders_a_full_turn(workdir):
    console = Console(record=True, force_terminal=True, width=100, theme=THEME)
    ui = TerminalUI(console)
    ui.turn_begin()
    ui.model_start(1000)
    ui.progress(Progress(total=1000, cached=200, processed=600, time_ms=4000))
    ui._render()
    ui.reasoning("Let me look.")
    ui._render()
    ui.tool_call_start("edit_file")
    ui._render()
    r = reply(tool_calls=[call("edit_file", {})])
    r.reasoning = "Let me look."
    ui.model_done(r, 1100, 32000)
    (workdir / "f.py").write_text("a = 1\nb = 2\n")
    ui.tool_start("edit_file", {"path": "f.py", "old_string": "a = 1", "new_string": "a = 3"})
    ui.tool_done("edit_file", ToolResult("Edited f.py (1 replacement(s))", True))
    ui.model_start(1200)
    ui.content("## Done\n\nChanged **a**.")
    ui._render()
    ui.model_done(reply("## Done\n\nChanged **a**."), 1300, 32000)
    with ui.tool_running("bash"):
        pass
    ui.turn_end(1300, 32000, saving=True)
    out = console.export_text()
    assert "thought for" in out and "Edit" in out
    assert "-a = 1" in out and "+a = 3" in out
    assert "Done" in out and "done in" in out and "saving cache" in out


def test_interrupt_does_not_block_on_kv_save(make_agent, monkeypatch):
    """After an interrupt the prompt must return at once, never waiting on a
    multi-GB KV write. The REPL skips save_kv_async on interrupt; verify the
    background save itself is non-blocking and off the main thread."""
    import threading
    import time as _time

    agent, client = make_agent([reply("one")])

    main_thread = threading.get_ident()
    where = {}

    def slow_save(filename):
        where["thread"] = threading.get_ident()
        _time.sleep(0.3)
        return 42

    client.slot_save = slow_save
    agent.run_turn("hi")

    t0 = _time.monotonic()
    started = agent.save_kv_async()
    assert started and _time.monotonic() - t0 < 0.1   # returned immediately
    agent.flush_kv(5)
    assert where["thread"] != main_thread             # ran off the main thread
    assert agent._kv_saved_len == len(agent.conv.messages)


def test_bash_is_killed_on_interrupt(make_agent):
    import os
    import signal
    import time as _time
    from argus.tools import shell
    from argus.tools.registry import ToolContext

    agent, _ = make_agent([])
    ctx = ToolContext(agent.cfg, agent.outputs, agent.skills, agent.memory)

    # A command that spawns a child and sleeps; interrupt mid-run.
    real_communicate = shell.subprocess.Popen.communicate

    def interrupt_once(self, *a, **k):
        if not getattr(self, "_hit", False):
            self._hit = True
            raise KeyboardInterrupt
        return real_communicate(self, *a, **k)

    shell.subprocess.Popen.communicate = interrupt_once
    try:
        start = _time.monotonic()
        try:
            shell.bash(ctx, "sleep 30")
        except KeyboardInterrupt:
            pass
        assert _time.monotonic() - start < 5   # we killed it, didn't wait 30s
    finally:
        shell.subprocess.Popen.communicate = real_communicate


def test_bash_timeout_is_reported(make_agent):
    from argus.tools import shell
    from argus.tools.registry import ToolContext
    agent, _ = make_agent([], bash_timeout=1)
    ctx = ToolContext(agent.cfg, agent.outputs, agent.skills, agent.memory)
    out = shell.bash(ctx, "sleep 10")
    assert "timeout" in out and "[exit code -1]" in out


def test_profile_sets_system_prompt_and_persists(make_agent, workdir):
    from argus.profiles import PROFILES
    assert set(PROFILES) == {"coding", "pentest", "recon", "research",
                              "audit"}

    agent, client = make_agent([reply("ok")], profile="pentest")
    assert "AUTHORIZED security engagement" in agent.conv.system_prompt
    assert agent.profile.name == "pentest"
    agent.run_turn("enumerate the target")
    assert agent.store.load(agent.session_id)["profile"] == "pentest"

    # Operator scope/notes get appended under their own heading.
    agent2, _ = make_agent([], profile="pentest",
                           system_prompt_append="Scope: 10.0.0.0/24 only. Avoid DoS.")
    assert "# Operator instructions" in agent2.conv.system_prompt
    assert "10.0.0.0/24" in agent2.conv.system_prompt


def test_profile_round_trips_through_resume(make_agent):
    agent, _ = make_agent([reply("ok")], profile="pentest")
    agent.run_turn("recon")
    sid, prompt = agent.session_id, agent.conv.system_prompt
    agent2, _ = make_agent([], profile="coding")  # different default
    agent2.resume(sid)
    assert agent2.profile.name == "pentest"
    assert agent2.conv.system_prompt == prompt  # frozen prompt preserved


def _fresh_ui():
    from rich.console import Console
    from argus.ui import THEME, TerminalUI
    c = Console(record=True, force_terminal=True, width=90, theme=THEME)
    ui = TerminalUI(c)
    return ui, c


def test_thinking_collapses_by_default():
    ui, c = _fresh_ui()
    ui._reasoning = ["First I check the parser.\n", "Payload looks encoded.\n"]
    ui._think_t0 = ui._t0
    ui._flush_reasoning()
    out = c.export_text()
    # Collapsed: one-liner + hint shown, full body hidden, but kept for Ctrl+O.
    assert "thought for" in out and "ctrl+o to expand" in out
    assert "check the parser" not in out
    assert ui.show_reasoning is False
    assert ui._last_reasoning.endswith("Payload looks encoded.")


def test_ctrl_o_expands_last_thought_and_flips_mode():
    ui, _ = _fresh_ui()
    ui._reasoning = ["First I check the parser.\n", "Payload looks encoded.\n"]
    ui._think_t0 = ui._t0
    ui._flush_reasoning()

    from rich.console import Console
    from argus.ui import THEME
    ui.console = c2 = Console(record=True, force_terminal=True, width=90, theme=THEME)
    assert ui.toggle_reasoning() is True
    expanded = c2.export_text()
    assert "thinking expanded" in expanded and "check the parser" in expanded

    # Mode on: the next thought prints in full, with no collapse line.
    ui.console = c3 = Console(record=True, force_terminal=True, width=90, theme=THEME)
    ui._reasoning = ["Second thought here.\n"]
    ui._think_t0 = ui._t0
    ui._flush_reasoning()
    full = c3.export_text()
    assert "Second thought here" in full and "ctrl+o to expand" not in full

    assert ui.toggle_reasoning() is False  # toggles back off


def test_pentest_effort_baseline_and_override(make_agent):
    agent, _ = make_agent([], profile="pentest")
    assert agent.effort == "medium"          # profile baseline (balanced)
    agent2, _ = make_agent([], profile="coding")
    assert agent2.effort == "low"            # config default


def test_engagement_tools_populate_store(make_agent):
    agent, _ = make_agent([
        reply(tool_calls=[call("track", {"item": "GET /api/users (low-priv)",
                                         "status": "vuln"}, "c1")]),
        reply(tool_calls=[call("finding", {"title": "BOLA", "severity": "high",
                                            "evidence": "200 with other user's data"}, "c2")]),
        reply("done"),   # no todo left -> gate does not fire
    ], profile="pentest")
    agent.run_turn("test it")
    assert agent.engagement.coverage[0]["item"] == "GET /api/users (low-priv)"
    assert agent.engagement.findings[0]["title"] == "BOLA"
    # persisted to disk under the session id
    assert (agent.cfg.engagement_dir / f"{agent.session_id}.json").exists()


def test_coverage_gate_pushes_past_early_stop(make_agent):
    # Model tracks a todo item, then tries to conclude; the gate makes it continue
    # once, after which it resolves the item and finishes.
    agent, client = make_agent([
        reply(tool_calls=[call("track", {"item": "POST /api/admin (low-priv)"}, "c1")]),
        reply("I think I'm done."),                       # concludes with a todo open -> gate fires
        reply(tool_calls=[call("track", {"item": "POST /api/admin (low-priv)",
                                         "status": "gated", "note": "403"}, "c2")]),
        reply("Now actually done."),
    ], profile="pentest")
    out = agent.run_turn("test it")
    assert out == "Now actually done."
    # the nudge was injected as an internal user message
    assert any("still 'todo'" in m.get("content", "") for m in agent.conv.messages if m.get("_internal"))
    assert agent.engagement.todo() == []


def test_coverage_gate_does_not_fire_for_coding(make_agent):
    agent, _ = make_agent([reply("answer")], profile="coding")
    # Even with a stray todo, coding profile never gates.
    agent.engagement.track("something", "todo")
    assert agent.run_turn("hi") == "answer"


def test_compaction_reinjects_engagement_tracker(make_agent):
    agent, client = make_agent([
        reply("first", ctx=5000),
        reply("- summary", ctx=5200),
        reply("continued", ctx=800),
    ], profile="pentest", soft_limit=4000, hard_limit=10000)
    # Resolved items (no todo) so the self-review gate doesn't fire during this test.
    agent.engagement.track("GET /api/secrets (low-priv)", "gated", "403 as expected")
    agent.engagement.add_finding("open redirect", "medium", "?next=//evil")
    agent.run_turn("one")
    agent.run_turn("two")            # over soft limit -> compaction
    after = client.sent[2]
    blob = after[1]["content"]
    assert "GET /api/secrets" in blob and "open redirect" in blob  # survived the summary
