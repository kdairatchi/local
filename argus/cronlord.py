"""CronLord client — register the autopilot as a scheduled job.

Reuses the same URL + admin-token discovery the workspace's
cronlord_client.py uses so an operator does not configure auth twice.
Resolution order for each:
  URL:   CRONLORD_URL env → ~/.claude-mem/annealer/cronlord.json → http://127.0.0.1:7666
  Token: CRONLORD_ADMIN_TOKEN env → the same bridge JSON → ~/CronLord/.env
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

import httpx

DEFAULT_URL = "http://127.0.0.1:7666"
BRIDGE = Path("~/.claude-mem/annealer/cronlord.json").expanduser()
ENV_FILE = Path("~/CronLord/.env").expanduser()


@dataclass
class Endpoint:
    url: str
    token: str | None


def resolve_endpoint() -> Endpoint:
    url = os.environ.get("CRONLORD_URL") or ""
    token: str | None = os.environ.get("CRONLORD_ADMIN_TOKEN")
    if BRIDGE.exists():
        try:
            cfg = json.loads(BRIDGE.read_text())
            if not url:
                url = cfg.get("url") or ""
            if token is None:
                token = cfg.get("token")
        except (OSError, json.JSONDecodeError):
            pass
    if token is None and ENV_FILE.exists():
        try:
            for line in ENV_FILE.read_text(errors="replace").splitlines():
                if line.startswith("CRONLORD_ADMIN_TOKEN="):
                    token = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
        except OSError:
            pass
    return Endpoint(url=url or DEFAULT_URL, token=token)


class CronLordError(RuntimeError):
    pass


def _client(timeout: float = 15.0) -> httpx.Client:
    return httpx.Client(timeout=httpx.Timeout(timeout, connect=5.0))


def health() -> tuple[bool, str]:
    ep = resolve_endpoint()
    try:
        with _client(5) as c:
            r = c.get(f"{ep.url.rstrip('/')}/api/jobs")
    except httpx.HTTPError as e:
        return (False, f"unreachable: {e}")
    if r.status_code == 401:
        return (False, "401 — missing/invalid CRONLORD_ADMIN_TOKEN")
    return (r.status_code == 200, f"{r.status_code} {r.reason_phrase}")


def register_pilot(job_id: str, name: str, schedule: str, command: str,
                   tags: list[str] | None = None,
                   timeout_s: int | None = None) -> dict:
    """Upsert a CronLord job that runs the given command on the given schedule.
    Returns the job dict CronLord stores. Raises CronLordError on failure.

    job_id: slug matching /[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}/
    schedule: cron expression (5 fields) or @hourly/@daily/… macro
    command: the full shell command CronLord's runner will execute
    """
    ep = resolve_endpoint()
    if not ep.token:
        raise CronLordError("CRONLORD_ADMIN_TOKEN is not set and no bridge file "
                            "has one. Export it or run `cronlord status` first.")
    body = {
        "id": job_id,
        "name": name,
        "schedule": schedule,
        "command": command,
        "kind": "shell",
        "tags": tags or ["argus", "autopilot"],
    }
    if timeout_s:
        body["timeout_seconds"] = int(timeout_s)
    headers = {"X-CronLord-Admin-Token": ep.token,
               "Content-Type": "application/json"}
    try:
        with _client() as c:
            r = c.post(f"{ep.url.rstrip('/')}/api/jobs", json=body, headers=headers)
    except httpx.HTTPError as e:
        raise CronLordError(f"transport: {e}")
    if r.status_code not in (200, 201):
        raise CronLordError(f"HTTP {r.status_code}: {r.text[:500]}")
    try:
        return r.json()
    except json.JSONDecodeError:
        raise CronLordError(f"invalid response body: {r.text[:200]}")


def list_jobs(tag_filter: str | None = "argus") -> list[dict]:
    """GET /api/jobs. With tag_filter, keep only jobs whose `tags` include it."""
    ep = resolve_endpoint()
    headers = {"X-CronLord-Admin-Token": ep.token} if ep.token else {}
    try:
        with _client(10) as c:
            r = c.get(f"{ep.url.rstrip('/')}/api/jobs", headers=headers)
    except httpx.HTTPError as e:
        raise CronLordError(f"transport: {e}")
    if r.status_code != 200:
        raise CronLordError(f"HTTP {r.status_code}: {r.text[:300]}")
    try:
        data = r.json()
    except json.JSONDecodeError:
        raise CronLordError(f"invalid response: {r.text[:200]}")
    jobs = data if isinstance(data, list) else data.get("jobs", [])
    if tag_filter:
        jobs = [j for j in jobs if tag_filter in (j.get("tags") or [])]
    return jobs


def run_job(job_id: str) -> dict:
    """POST /api/jobs/:id/run — fire a registered job now. Returns the run
    descriptor CronLord responds with."""
    ep = resolve_endpoint()
    if not ep.token:
        raise CronLordError("CRONLORD_ADMIN_TOKEN is not set")
    headers = {"X-CronLord-Admin-Token": ep.token}
    try:
        with _client() as c:
            r = c.post(f"{ep.url.rstrip('/')}/api/jobs/{job_id}/run",
                       headers=headers)
    except httpx.HTTPError as e:
        raise CronLordError(f"transport: {e}")
    if r.status_code == 404:
        raise CronLordError(f"no job with id {job_id!r}")
    if r.status_code not in (200, 201, 202):
        raise CronLordError(f"HTTP {r.status_code}: {r.text[:300]}")
    try:
        return r.json()
    except json.JSONDecodeError:
        return {"id": job_id, "status": "queued"}


def delete_job(job_id: str) -> bool:
    """DELETE /api/jobs/:id. Returns True if the daemon reported deleted=true."""
    ep = resolve_endpoint()
    if not ep.token:
        raise CronLordError("CRONLORD_ADMIN_TOKEN is not set")
    headers = {"X-CronLord-Admin-Token": ep.token}
    try:
        with _client(10) as c:
            r = c.delete(f"{ep.url.rstrip('/')}/api/jobs/{job_id}", headers=headers)
    except httpx.HTTPError as e:
        raise CronLordError(f"transport: {e}")
    if r.status_code == 404:
        return False
    if r.status_code != 200:
        raise CronLordError(f"HTTP {r.status_code}: {r.text[:300]}")
    try:
        return bool(r.json().get("deleted", False))
    except json.JSONDecodeError:
        return True  # 200 but no body: assume success


def argus_binary() -> str:
    """Best-effort absolute path to the argus entry the cron job should run.
    If uv-managed, prefer `uv run --directory <repo> argus`."""
    import shutil
    on_path = shutil.which("argus")
    if on_path:
        return on_path
    # uv-managed layout: ~/local/pyproject.toml exposes `argus = "argus.__main__:main"`.
    repo = Path("~/local").expanduser()
    if (repo / "pyproject.toml").exists() and shutil.which("uv"):
        return f"uv run --directory {repo} argus"
    # Last resort — `python -m argus` against the source checkout.
    return f"{shutil.which('python3') or 'python3'} -m argus"
