"""The page is public and must not call something fine when it does not know.
One test per finding. No network: every HTTP call hits an httpx.MockTransport."""

import asyncio
import json

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

import db
import metrics
import scheduler
from collectors import agentpool_rail, perimeter, redteam_ledger, version
from config import settings
from routes.domain import router as domain_router
from routes.pentagon_api import router as pentagon_router


def _run(mod):
    asyncio.run(scheduler.run_one(mod.COLLECTOR, mod))


def _fake_http(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(
        **{**kw, "transport": httpx.MockTransport(handler)}))


def _web():
    app = FastAPI()
    app.include_router(pentagon_router)
    app.include_router(domain_router)
    return TestClient(app)


def test_rail_that_cannot_be_reached_shows_down(fresh_db, monkeypatch):
    mode = {"rail": "up"}

    def handler(request):
        if mode["rail"] == "gone":
            raise httpx.ConnectError("refused")
        if mode["rail"] == "garbage":
            return httpx.Response(200, text="not json")
        return httpx.Response(200, json={"blocked": 3})
    _fake_http(monkeypatch, handler)

    assert metrics.build()["tiles"]["rail_status"]["state"] == "no_data"  # never checked
    _run(agentpool_rail)
    assert metrics.build()["tiles"]["rail_status"]["value"] == "UP"

    mode["rail"] = "gone"
    _run(agentpool_rail)
    m = metrics.build()
    assert m["tiles"]["rail_status"]["value"] == "DOWN"
    assert m["tiles"]["rail_status"]["alert"] is True
    assert m["tiles"]["rail_blocks"]["state"] == "stale"
    assert m["posture"]["level"] == "red"

    mode["rail"] = "garbage"          # answered, but we cannot read it
    _run(agentpool_rail)
    m = metrics.build()
    assert m["tiles"]["rail_status"]["value"] == "unknown"
    assert m["posture"]["level"] == "amber"
    assert "out of date or not checked: rail_status" in m["posture"]["reason"]


def test_failed_pypi_check_is_unknown_not_agreement(fresh_db, monkeypatch):
    for name, value in (("_pkg_version", "1.2.3"), ("_catalog_version", "1.2.3"),
                        ("_remote_latest_tag", "v1.2.3"), ("_latest_tag", "v1.2.3")):
        monkeypatch.setattr(version, name, lambda value=value: value)

    def down(request):
        raise httpx.ConnectError("pypi unreachable")
    _fake_http(monkeypatch, down)
    result = asyncio.run(version.collect())
    assert result.payload["coherent"] is None
    assert result.payload["pypi"] == "could not check"
    assert result.events == []        # not "not published to PyPI" either

    _run(version)
    m = metrics.build()
    assert m["tiles"]["version"]["state"] == "unknown"
    assert m["tiles"]["version"]["value"] == "unknown"
    assert "All agree" not in m["tiles"]["version"]["detail"]
    assert "out of date or not checked: version" in m["posture"]["reason"]


def test_public_json_carries_counts_not_addresses_or_raw_errors(fresh_db, monkeypatch):
    summary = {
        "hosts": {"hidden-host.test": {"probes": 4, "unreachable": 0}},
        "unknown_open": [{"host": "hidden-host.test", "path": "/hidden-path", "status": 200}],
        "unknown_suspect": [], "allowed_open": [],
        "ticketing": {"tickets": [], "error": "RuntimeError: SECRET-TICKET-TRACE"},
    }
    db.store_snapshot("perimeter", summary)
    db.record_run("perimeter", ok=True, latency_ms=1, error=None)
    for e in perimeter._events(summary):
        db.add_event(e.kind, e.severity, e.source, e.line, e.dedupe_key)
    db.record_run("catalog", ok=False, latency_ms=1,
                  error="OSError: SECRET-FILE-PATH",
                  failure_reason="unknown: OSError: SECRET-FILE-PATH")

    web = _web()
    full = web.get("/api/pentagon/metrics")
    city = web.get("/domain/summary")
    for body in (full.text, city.text):
        for secret in ("hidden-host", "hidden-path", "SECRET"):
            assert secret not in body
    data = full.json()
    assert data["tiles"]["perimeter"]["value"] == "1 unknown open"
    assert data["feed"][0]["line"] == "1 unknown route(s) answered with no credentials"
    catalog = next(s for s in data["sources"] if s["collector"] == "catalog")
    assert catalog["error"] == "check failed (details in the server log)"
    assert catalog["failure_reason"] == "unknown"
    # The detail stays on the machine.
    assert "hidden-host" in db.recent_events()[0]["line"]

    def boom():
        raise RuntimeError("SECRET-SUMMARY-TRACE")
    monkeypatch.setattr(metrics, "build", boom)
    degraded = web.get("/domain/summary")
    assert degraded.json()["state"] == "degraded"
    assert "SECRET" not in degraded.text


def test_perimeter_that_could_not_look_never_says_zero_open(fresh_db, monkeypatch, tmp_path):
    cfg = tmp_path / "config.yml"
    cfg.write_text("ingress:\n"
                   "  - hostname: a.test\n    service: http://localhost:8001\n"
                   "  - hostname: b.test\n    service: http://localhost:8002\n",
                   encoding="utf-8")
    monkeypatch.setattr(settings, "cloudflared_config_path", str(cfg))
    monkeypatch.setattr(settings, "zugabot_repo_path", "")
    monkeypatch.setattr(settings, "hivemind_api_key", "")
    monkeypatch.setattr(settings, "hivemind_admin_token", "")
    down = set()

    def handler(request):
        key = request.url.port if request.url.host == "127.0.0.1" else request.url.host
        if key in down:
            raise httpx.ConnectError("unreachable")
        return httpx.Response(404 if request.url.host == "127.0.0.1" else 403)
    monkeypatch.setattr(perimeter, "_transport", httpx.MockTransport(handler))

    def tile():
        _run(perimeter)
        return metrics.build()["tiles"]["perimeter"]

    assert tile()["value"] == "0 unknown open"          # looked everywhere

    down.add("b.test")                                  # one door not checked
    t = tile()
    assert (t["value"], t["state"]) == ("unknown: 3 of 6 checked", "unknown")

    down.clear()
    down.add(8002)                                      # one route list not read
    t = tile()
    assert (t["value"], t["state"]) == ("unknown: route list incomplete", "unknown")

    down.update({"a.test", "b.test"})                   # the whole sweep failed
    t = tile()
    assert (t["value"], t["state"]) == ("unknown", "unknown")
    assert "perimeter" in metrics.build()["posture"]["reason"]


def test_damaged_ledger_is_reported_and_kept(fresh_db, monkeypatch, tmp_path):
    ledger = tmp_path / "rt.json"
    damaged = b'[{"target": "zugashield", "attempts": 10'   # cut off mid-write
    ledger.write_bytes(damaged)
    monkeypatch.setattr(redteam_ledger, "ledger_path", lambda: ledger)
    monkeypatch.setattr(settings, "pentagon_write_key", "")
    web = _web()

    post = web.post("/api/pentagon/redteam-run",
                    json={"target": "zugashield", "attempts": 1, "bypasses": 0})
    assert post.status_code == 503
    assert ledger.read_bytes() == damaged
    assert str(tmp_path) not in post.text
    assert web.get("/api/pentagon/redteam-coverage").status_code == 503

    _run(redteam_ledger)
    tile = metrics.build()["tiles"]["red_team"]
    assert (tile["value"], tile["state"]) == ("unknown", "unknown")
    assert ledger.read_bytes() == damaged

    ledger.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    assert web.post("/api/pentagon/redteam-run",
                    json={"target": "x", "attempts": 1, "bypasses": 0}).status_code == 503
    assert json.loads(ledger.read_text(encoding="utf-8")) == {"not": "a list"}


def test_missing_catalog_file_is_not_agreement(fresh_db, monkeypatch):
    for name, value in (("_pkg_version", "1.2.3"), ("_catalog_version", None),
                        ("_remote_latest_tag", "v1.2.3"), ("_latest_tag", "v1.2.3")):
        monkeypatch.setattr(version, name, lambda value=value: value)

    async def pypi():
        return "1.2.3"
    monkeypatch.setattr(version, "_pypi_version", pypi)
    assert asyncio.run(version.collect()).payload["coherent"] is None


def test_check_that_never_worked_is_unknown_not_green(fresh_db):
    db.record_run("github_issues", ok=False, latency_ms=1, error="HTTP 403")
    m = metrics.build()
    assert m["tiles"]["open_vulns"]["state"] == "unknown"
    assert m["posture"]["level"] == "amber"
    assert "open_vulns" in m["posture"]["reason"]


def test_old_reading_is_not_green(fresh_db):
    db.store_snapshot("github_issues", {"open_total": 0, "by_severity": {}})
    db.record_run("github_issues", ok=True, latency_ms=1, error=None)
    walls = {w["name"]: w["score"] for w in metrics.build()["walls"]}
    assert walls["Vuln Response"] == 100
    assert metrics.build()["posture"]["level"] == "green"

    conn = db.get_conn()
    conn.execute("UPDATE collector_runs SET ran_at = '2026-01-01T00:00:00Z'")
    conn.commit()
    m = metrics.build()
    assert m["posture"]["level"] == "amber"
    assert "out of date or not checked: open_vulns" in m["posture"]["reason"]
    assert {w["name"]: w["score"] for w in m["walls"]}["Vuln Response"] is None


def test_rate_limited_sweep_is_not_a_clean_one():
    probe = {"host": "h", "path": "/api/x", "status": 429, "sha": "", "type": "", "bytes": 0}
    hosts = perimeter.summarize([probe], [])["hosts"]
    assert hosts["h"]["unreachable"] == 1
