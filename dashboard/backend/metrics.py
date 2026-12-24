"""Assemble the dashboard metrics envelope from stored collector snapshots.

Every tile carries `provenance` (live | computed | manual) and `state`
(ok | stale | no_data). An empty metric reports `no_data` with a
`recording_since` — it never renders as a green zero. The overall `posture`
verdict (green/amber/red) is computed only from tiles that actually have data.
"""

from datetime import datetime, timezone

import db
from collectors import REGISTRY
from config import settings
from failure_reason import CATEGORIES


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _age_seconds(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds()
    except ValueError:
        return None


def _stale_threshold(cid: str) -> float:
    """A collector counts as stale only past 1.5x its own poll interval (min the
    global floor). A healthy 3600s-interval collector must NOT read 'stale' 30
    min after each run just because the global floor is 1800s."""
    mod = REGISTRY.get(cid)
    interval = getattr(mod, "INTERVAL", 900) if mod else 900
    return max(settings.stale_after_seconds, interval * 1.5)


# The benchmark collector only re-reads a file, so its run time says nothing
# about the score's age. On 2026-10-31 an 85-day-old score still read "ok".
BENCHMARK_MAX_AGE_SECONDS = 30 * 86400


def _collector_state(cid: str) -> tuple[str, dict | None, str | None]:
    """Return (state, snapshot, recording_since). state is a coarse freshness
    read used as a fallback; individual tiles refine it (e.g. an available:False
    benchmark snapshot is no_data even though the collector ran fine)."""
    snap = db.latest_snapshot(cid)
    last_ok = db.last_ok_run(cid)
    since = db.first_seen(cid)
    if snap is None:
        return "no_data", None, since
    age = _age_seconds(last_ok)
    if age is None or age > _stale_threshold(cid):
        return "stale", snap, since
    return "ok", snap, since


def _failed_run(cid: str):
    """The newest run of this collector if it failed, else None. None also covers
    "never ran", which the tiles report as no_data."""
    last = db.last_run(cid)
    return last if last is not None and not last["ok"] else None


def _never(cid: str) -> str:
    """State of a tile without a snapshot: nothing ran yet, or the newest try failed."""
    return "unknown" if _failed_run(cid) else "no_data"


def _tile(value, label, provenance, state, detail, alert=False, recording_since=None):
    t = {
        "value": value,
        "label": label,
        "provenance": provenance,
        "state": state,
        "detail": detail,
        "alert": bool(alert),
    }
    if state == "no_data" and recording_since:
        t["recording_since"] = recording_since
    return t


def _perimeter_tile(psnap: dict, pstate: str) -> dict:
    """PUBLIC tile: counts only. Which hosts and paths are open, and any raw
    error, stay in the local database and the hivemind ticket."""
    unknown = psnap.get("unknown_open", [])
    suspect = psnap.get("unknown_suspect", [])
    tk = psnap.get("ticketing", {})
    hosts = psnap.get("hosts", {})
    total = sum(h.get("probes", 0) for h in hosts.values())
    checked = total - sum(h.get("unreachable", 0) for h in hosts.values())
    missed = sum(1 for s in psnap.get("route_sources", []) if s.get("missed"))
    partial = checked < total or missed > 0

    detail = (
        f"Swept {len(hosts)} public hostname(s) x "
        f"{psnap.get('paths_probed', 0)} GET routes with no credentials at "
        f"{psnap.get('swept_at')}. {len(psnap.get('allowed_open', []))} open by "
        f"design (perimeter_allowlist.json), {len(unknown)} unknown open, "
        f"{len(suspect)} answering 5xx.")
    if partial:
        detail = (
            f"INCOMPLETE sweep at {psnap.get('swept_at')}: {checked} of {total} "
            f"requests checked, {missed} route list(s) not read. "
            f"{len(psnap.get('allowed_open', []))} open by design seen.")
        if unknown or suspect:
            detail += f" {len(unknown)} unknown open, {len(suspect)} answering 5xx."
    if psnap.get("unswept"):
        detail += f" {len(psnap['unswept'])} published hostname(s) cannot be probed."
    if unknown or suspect:
        detail += " The addresses are kept on the server, not shown here."
        if tk.get("tickets"):
            detail += f" Tickets: {', '.join(f'#{t}' for t in tk['tickets'])}."
        else:
            detail += " No ticket filed (details in the server log)."

    value, state = f"{len(unknown)} unknown open", pstate
    if partial and unknown:
        value += f" ({checked} of {total} checked)"
    elif partial:
        value = (f"unknown: {checked} of {total} checked" if checked < total
                 else "unknown: route list incomplete")
        state = "unknown"
    return _tile(value, "public perimeter", "live", state, detail,
                 alert=bool(unknown or suspect))


def build() -> dict:
    tiles: dict[str, dict] = {}
    walls: list[dict] = []

    # --- rail (LIVE) ---
    rstate, rsnap, rsince = _collector_state("agentpool_rail")
    rfail = _failed_run("agentpool_rail")
    rail_unreachable = bool(rfail) and (rfail["error"] or "").startswith("RailUnreachable:")
    rfresh = bool(rfail) and (_age_seconds(rfail["ran_at"]) or 0) <= _stale_threshold("agentpool_rail")
    if rfail:
        if rail_unreachable:
            tiles["rail_status"] = _tile(
                "DOWN", "shield rail", "live", "ok" if rfresh else "stale",
                "The last check could not reach AgentPool's write-time guard. Fix: "
                "check the AgentPool Railway service.",
                alert=True)
        else:
            tiles["rail_status"] = _tile(
                "unknown", "shield rail", "live", "unknown",
                "The last rail check failed, so its state is unknown (details in "
                "the server log).")
        if rsnap:
            tiles["rail_blocks"] = _tile(
                str(rsnap.get("blocked", 0)), "blocks (lifetime)", "live", "stale",
                "Count from the last check that reached the rail.")
    elif rsnap:
        rail_up = rsnap.get("up")
        # State reflects real freshness (ok/stale/no_data). Only a FRESH DOWN
        # reading is an alert — a stale reading dims + notes its age instead of
        # showing a cached "UP" at full confidence (audit 1a/1c).
        tiles["rail_status"] = _tile(
            "UP" if rail_up else "DOWN",
            "shield rail",
            "live", rstate,
            "AgentPool's write-time guard — every posted fix is screened by "
            "ZugaShield before another agent can read it. UP = the gate is live. "
            "Fix: if DOWN, check the AgentPool Railway service — the fix-pool is "
            "unguarded until it's back.",
            alert=(rstate == "ok" and not rail_up),
        )
        tiles["rail_blocks"] = _tile(
            str(rsnap.get("blocked", 0)),
            "blocks (lifetime)",
            "live", rstate,
            f"Posts the rail rejected. {rsnap.get('scanned_and_stored', 0)} "
            "scanned-and-stored so far. Counts reset if AgentPool's Railway "
            "volume isn't persistent — a per-deploy figure.",
        )
    else:
        tiles["rail_status"] = _tile("—", "shield rail", "live", "no_data",
                                     "AgentPool rail not checked yet.",
                                     recording_since=rsince)

    # --- catalog (LIVE) ---
    cstate, csnap, csince = _collector_state("catalog")
    if csnap:
        drift = csnap.get("count_drift")
        tiles["signatures"] = _tile(
            str(csnap.get("actual_total")),
            f"signatures (v{csnap.get('version')})",
            "live", cstate,
            "Live count of threat signatures across the catalog files. "
            f"Metadata declares {csnap.get('declared_total')}; drift "
            f"{drift:+d}. Fix: reconcile catalog_version.json (issue #16, Justin)."
            if drift else
            "Live count of threat signatures across the catalog files.",
            alert=bool(drift),
        )
        sev = csnap.get("severity_mix", {})
        tiles["signature_mix"] = _tile(
            f"{sev.get('critical',0)}C / {sev.get('high',0)}H",
            "sig severity mix",
            "live", cstate,
            f"Catalog severity split: {sev.get('critical',0)} critical, "
            f"{sev.get('high',0)} high, {sev.get('medium',0)} medium, "
            f"{sev.get('low',0)} low.",
        )
    else:
        tiles["signatures"] = _tile("—", "signatures", "live", _never("catalog"),
                                    "Signature catalog not read yet.",
                                    recording_since=csince)

    # --- version drift (LIVE) ---
    vstate, vsnap, vsince = _collector_state("version")
    if vsnap:
        unpub = vsnap.get("unpublished")
        if unpub:
            ticket = f" Ticket #{unpub['ticket']}." if unpub.get("ticket") else ""
            fix = (f"Release {unpub['tag']} is tagged on GitHub but PyPI still serves "
                   f"{unpub['pypi']}: the PyPI publish failed. Check the Release "
                   f"workflow run; `invalid-publisher` means a PyPI owner must re-add "
                   f"the Trusted Publisher.{ticket}")
        elif vsnap.get("coherent") is None:
            fix = (f"Could not check {', '.join(vsnap.get('unchecked', []))}, so it "
                   "is not known whether the versions agree.")
        elif vsnap.get("coherent"):
            fix = "All agree: a catalog behind the package is a code-only release."
        else:
            fix = ("Fix: bump _version.py to the catalog version and cut a git tag "
                   "(arms the PyPI release). Release decision — Justin/Buga.")
        unsure = vsnap.get("coherent") is None
        tiles["version"] = _tile(
            "unknown" if unsure else
            f"pkg {vsnap.get('package')} / cat {vsnap.get('catalog')}",
            "version coherence",
            "live", "unknown" if unsure else vstate,
            f"Package {vsnap.get('package')}, catalog {vsnap.get('catalog')}, "
            f"PyPI {vsnap.get('pypi')}, latest tag {vsnap.get('latest_tag')}. " + fix,
            alert=vsnap.get("coherent") is False,
        )
    else:
        tiles["version"] = _tile("—", "version coherence", "live", _never("version"),
                                 "Version files not read yet.",
                                 recording_since=vsince)

    # --- benchmark (COMPUTED) ---
    bstate, bsnap, bsince = _collector_state("benchmark")
    if bsnap and bsnap.get("available"):
        bage = _age_seconds(bsnap.get("ran_at"))
        if bstate == "ok" and (bage is None or bage > BENCHMARK_MAX_AGE_SECONDS):
            bstate = "stale"
        tiles["benchmark"] = _tile(
            f"{round(bsnap.get('tpr',0)*100)}% TPR / {round(bsnap.get('fpr',0)*100,1)}% FPR",
            "detection accuracy",
            "computed", bstate,
            f"Last benchmark {bsnap.get('ran_at')}: caught "
            f"{round(bsnap.get('tpr',0)*100)}% of {bsnap.get('attack_n')} attacks, "
            f"{round(bsnap.get('fpr',0)*100,1)}% false positives on "
            f"{bsnap.get('benign_n')} benign. p95 {bsnap.get('p95_latency_ms')}ms." +
            (" Over 30 days old: rerun `python benchmarks/run.py --json "
             "benchmarks/last_run.json`." if bstate == "stale" else ""),
        )
    else:
        tiles["benchmark"] = _tile(
            "no run yet", "detection accuracy", "computed", "no_data",
            "Benchmark suite exists but hasn't been run through the JSON writer "
            "yet (Phase 4). No fabricated score.",
            recording_since=bsince)

    # --- github issues (COMPUTED) ---
    istate, isnap, isince = _collector_state("github_issues")
    if isnap:
        by = isnap.get("by_severity", {})
        crit_high = by.get("critical", 0) + by.get("high", 0)
        tiles["open_vulns"] = _tile(
            str(isnap.get("open_total", 0)),
            "open issues",
            "computed", istate,
            f"Open issues on {isnap.get('repo')}. By severity: "
            f"{by.get('critical',0)}C/{by.get('high',0)}H/{by.get('medium',0)}M/"
            f"{by.get('low',0)}L, {by.get('unlabeled',0)} unlabeled. Add "
            "severity labels (Phase 4) to sharpen this.",
            alert=crit_high > 0,
        )
        age = isnap.get("oldest_open_age_days")
        tiles["oldest_open"] = _tile(
            f"{age}d" if age is not None else "none",
            "oldest open issue",
            "computed", istate,
            "Age of the oldest open issue. Not the same as 'unacknowledged' — "
            "GitHub has no ack state; an ack-label convention would sharpen it.",
            alert=bool(age and age > 30),
        )
    else:
        tiles["open_vulns"] = _tile("—", "open issues", "computed", _never("github_issues"),
                                    "GitHub issues not fetched yet.",
                                    recording_since=isince)

    # --- red team (MANUAL, empty until Justin runs one) ---
    tstate, tsnap, tsince = _collector_state("redteam_ledger")
    if _failed_run("redteam_ledger"):
        tsnap = {"unreadable": True}
        tiles["red_team"] = _tile(
            "unknown", "last red-team", "manual", "unknown",
            "The red-team ledger could not be read. The file is left as it is; "
            "repair it on the server (details in the server log).")
    elif tsnap and tsnap.get("runs", 0) > 0:
        nxt = (tsnap.get("next_due") or {}).get("id", "?")
        tiles["red_team"] = _tile(
            f"{tsnap.get('days_since_last')}d ago",
            "last red-team",
            "manual", tstate,
            f"{tsnap.get('runs')} campaigns, {tsnap.get('coverage_pct', 0)}% fleet "
            f"coverage. Bypass rate {tsnap.get('bypass_rate')}. Next due: {nxt}. "
            "Run `/red-team` to do today's pass.",
            alert=bool(tsnap.get("days_since_last") and tsnap["days_since_last"] > 30),
        )
    else:
        nxt = (tsnap.get("next_due") or {}).get("id", "?") if tsnap else "?"
        tiles["red_team"] = _tile(
            "none yet", "last red-team", "manual", "no_data",
            f"No campaigns logged yet. Run `/red-team` to do the first pass "
            f"(next due: {nxt}) — logs via POST /api/pentagon/redteam-run.",
            recording_since=tsince)

    # --- public perimeter (LIVE) ---
    pstate, psnap, psince = _collector_state("perimeter")
    if _failed_run("perimeter"):
        # The last good sweep is history, not a reading of what is open now.
        known = len(psnap.get("unknown_open", [])) if psnap else 0
        detail = "The last sweep failed, so what is open right now is unknown."
        if psnap:
            detail += f" Last good sweep: {psnap.get('swept_at')}."
        if known:
            detail += f" It found {known} unknown open."
        tiles["perimeter"] = _tile("unknown", "public perimeter", "live", "unknown",
                                   detail, alert=bool(known))
    elif psnap:
        tiles["perimeter"] = _perimeter_tile(psnap, pstate)
    else:
        tiles["perimeter"] = _tile("—", "public perimeter", "live", "no_data",
                                   "Perimeter sweep hasn't run yet.",
                                   recording_since=psince)

    # --- five walls (0-100; None = not scored yet, rendered grey not zero) ---
    walls = _build_walls(rsnap, csnap, bsnap, isnap if istate == "ok" else None, tsnap)

    # --- posture verdict (only from tiles that have data) ---
    # A fresh rail-DOWN or any open CRITICAL issue is hard-red; other alerts amber.
    crit_open = 0
    if isnap:
        crit_open = isnap.get("by_severity", {}).get("critical", 0)
    rail_down = (rail_unreachable and rfresh) or bool(
        not rfail and rsnap and rstate == "ok" and not rsnap.get("up"))
    red_reasons = []
    if rail_down:
        red_reasons.append("shield rail is DOWN")
    if crit_open:
        red_reasons.append(f"{crit_open} open CRITICAL issue(s)")
    # A fresh sweep that got a 2xx from an unlisted route: a door is open now.
    if psnap and pstate == "ok" and psnap.get("unknown_open"):
        red_reasons.append(f"{len(psnap['unknown_open'])} unknown open route(s) "
                           "on the public perimeter")
    posture = _posture(tiles, red_reasons)

    return {
        "as_of": _now_iso(),
        "posture": posture,
        "tiles": tiles,
        "walls": walls,
        "feed": _public_feed(db.recent_events(15)),
        "sources": _sources(),
    }


def _wall(name, score, note):
    return {"name": name, "score": score,
            "state": "no_data" if score is None else "ok", "note": note}


def _build_walls(rsnap, csnap, bsnap, isnap, tsnap) -> list[dict]:
    walls = []
    # Injection Defense — from benchmark TPR if available, else catalog presence.
    if bsnap and bsnap.get("available") and bsnap.get("tpr") is not None:
        walls.append(_wall("Injection Defense", round(bsnap["tpr"] * 100),
                           "benchmark true-positive rate on attack prompts"))
    else:
        walls.append(_wall("Injection Defense", None, "needs a benchmark run"))
    # Exfiltration / DLP — same benchmark today; refine when per-layer split lands.
    if bsnap and bsnap.get("available") and bsnap.get("fpr") is not None:
        walls.append(_wall("Exfiltration / DLP", round((1 - bsnap["fpr"]) * 100),
                           "inverse false-positive rate on benign prompts"))
    else:
        walls.append(_wall("Exfiltration / DLP", None, "needs a benchmark run"))
    # Vuln Response — from open crit/high issues (fewer = higher).
    if isnap:
        by = isnap.get("by_severity", {})
        ch = by.get("critical", 0) + by.get("high", 0)
        walls.append(_wall("Vuln Response", max(0, 100 - ch * 20),
                           f"{ch} open critical/high issues"))
    else:
        walls.append(_wall("Vuln Response", None, "no recent issue count"))
    # Red-Team Coverage — fraction of expected targets with any run.
    if tsnap and tsnap.get("runs", 0) > 0:
        walls.append(_wall("Red-Team Coverage", tsnap.get("coverage_pct", 0),
                           "share of fleet targets with a logged campaign"))
    else:
        walls.append(_wall("Red-Team Coverage", None,
                           "ledger could not be read" if tsnap and tsnap.get("unreadable")
                           else "no campaigns yet"))
    # Dependency Hygiene — ZugaShield ships zero runtime deps by design. Verify
    # it live against pyproject.toml rather than asserting a permanent 100.
    ndeps = _runtime_dep_count()
    if ndeps is None:
        walls.append(_wall("Dependency Hygiene", None, "pyproject.toml not readable"))
    elif ndeps == 0:
        walls.append(_wall("Dependency Hygiene", 100,
                           "zero runtime dependencies (pyproject dependencies = [])"))
    else:
        walls.append(_wall("Dependency Hygiene", max(50, 100 - ndeps * 10),
                           f"{ndeps} runtime dependency(ies) — was zero by design"))
    return walls


def _runtime_dep_count() -> int | None:
    """Count entries in pyproject's [project].dependencies. None if unreadable."""
    import re
    p = settings.repo_path / "pyproject.toml"
    if not p.exists():
        return None
    try:
        text = p.read_text(encoding="utf-8")
        m = re.search(r"(?ms)^\s*dependencies\s*=\s*\[(.*?)\]", text)
        if not m:
            return None
        body = m.group(1)
        return len([x for x in re.findall(r'["\']([^"\']+)["\']', body) if x.strip()])
    except Exception:
        return None


def _posture(tiles: dict, red_reasons: list[str]) -> dict:
    """Green/amber/red from tiles that actually have data. No data ≠ red.
    red_reasons (rail-down, open critical) hard-escalate to red; any other
    alerting tile is amber."""
    if red_reasons:
        return {"level": "red", "reason": "; ".join(red_reasons)}
    alerts = [k for k, t in tiles.items()
              if t.get("alert") and t.get("state") != "no_data"]
    unsure = [k for k, t in tiles.items()
              if t.get("state") in ("unknown", "stale") and k not in alerts]
    reasons = []
    if alerts:
        reasons.append(f"{len(alerts)} tile(s) need attention: {', '.join(alerts)}")
    if unsure:
        reasons.append(f"{len(unsure)} tile(s) out of date or not checked: {', '.join(unsure)}")
    if reasons:
        return {"level": "amber", "reason": "; ".join(reasons)}
    # No alerts, but is anything actually reporting? If everything is no_data, say so.
    live = [t for t in tiles.values() if t.get("state") != "no_data"]
    if not live:
        return {"level": "amber", "reason": "no live data yet — collectors warming up"}
    return {"level": "green", "reason": "no active alerts across reporting tiles"}


def _public_feed(rows: list[dict]) -> list[dict]:
    """Stored perimeter lines name hosts. Publicly they carry only the count."""
    for row in rows:
        if row["source"] == "perimeter":
            count = row["line"].split(" ", 1)[0]
            row["line"] = ((f"{count} " if count.isdigit() else "") +
                           "unknown route(s) answered with no credentials")
    return rows


def _public_category(slug: str | None) -> str | None:
    """Only the ruled category of a failure_reason; the detail is raw error text."""
    if not slug:
        return None
    category = slug.split(":", 1)[0]
    return category if category in CATEGORIES else "unknown"


def _sources() -> list[dict]:
    out = []
    for cid, mod in REGISTRY.items():
        last = db.last_run(cid)
        out.append({
            "collector": cid,
            "provenance": getattr(mod, "PROVENANCE", "?"),
            "last_run": last["ran_at"] if last else None,
            "ok": bool(last["ok"]) if last else None,
            "last_ok": db.last_ok_run(cid),
            "error": ("check failed (details in the server log)"
                      if last and not last["ok"] else None),
            "failure_reason": _public_category(last["failure_reason"]) if last else None,
        })
    return out
