"""Home network security scanner.

Commands:
  daemon                 run forever: nightly quick scan, weekly deep scan + heartbeat
  run quick|deep         run one scan now  [--dry-run] [--limit N] [--no-eero]
  accept [--replace]     accept the latest scan as known-good (merge, or replace the baseline)
  status                 show baseline age and unaccepted findings
  eero-login             one-time Eero login (Eero sends a code)
  test-notify            send a test notification
  test-triage            ask Claude to triage a made-up finding and print the result
  test-alert             end-to-end: pretend one port from the last scan is new, triage it, notify
"""
import argparse
import json
import logging
import sys
import time
from datetime import datetime

from . import config, diff, eero, exposure, netscan, notify, state, triage

log = logging.getLogger("scanner")
ACCEPT_HINT = "If this is expected: `docker compose run --rm scanner accept`"


def _eero_snapshot(cfg, st, dry_run):
    if not cfg["eero"]["enabled"]:
        return None
    try:
        snap = eero.snapshot()
        if st.get("eero_auth_alerted"):
            st["eero_auth_alerted"] = None
            notify.send(cfg, "Eero checks are back", "Eero login works again; settings checks resumed.",
                        "info", dry_run)
        return snap
    except eero.EeroAuthError as e:
        log.warning("Eero auth: %s", e)
        if not st.get("eero_auth_alerted"):
            ok = notify.send(cfg, "Eero login needed",
                             f"{e} Port scans keep running; Eero settings checks are paused until you log in again:\n\n"
                             f"`{eero.LOGIN_HINT}`", "medium", dry_run)
            if ok:
                st["eero_auth_alerted"] = state.now_iso()
    except Exception as e:  # Eero cloud trouble must not stop the port scan
        log.warning("Eero check skipped: %s", e)
    return None


def _counts(snap):
    hosts = snap["net"]["hosts"]
    return len(hosts), sum(len(h["ports"]) for h in hosts.values())


def run(cfg, kind, dry_run=False, limit=None, use_eero=True):
    with state.scan_lock():
        st = state.load("state.json", {})
        run_dir = state.new_run_dir(kind)
        started = state.now_iso()
        e = _eero_snapshot(cfg, st, dry_run) if use_eero else None
        state.save("state.json", st)  # keep the Eero-alert flag even if the scan below fails
        net = netscan.scan(cfg, kind, (e or {}).get("devices"), run_dir, limit)
        pub = exposure.check(cfg, (e or {}).get("public_ip"))
        snap = {"kind": kind, "started": started, "finished": state.now_iso(), "net": net, "public": pub,
                "eero": {k: v for k, v in e.items() if k != "devices"} if e else None}
        state.save(f"{run_dir.relative_to(config.DATA_DIR)}/snapshot.json", snap)
        st["last_snapshot"] = str(run_dir.relative_to(config.DATA_DIR) / "snapshot.json")
        if kind == "deep":
            st["last_deep_snapshot"] = st["last_snapshot"]
        n_hosts, n_ports = _counts(snap)
        log.info("%s scan: %d hosts, %d open ports", kind, n_hosts, n_ports)

        base = state.load("baseline.json")
        if base is None:
            if limit:
                log.info("no baseline yet; a --limit run does not create one")
            else:
                state.save("baseline.json", diff.merge_into_baseline({}, snap))
                notify.send(cfg, "Network baseline created",
                            f"Recorded {n_hosts} devices with {n_ports} open ports as known-good. "
                            f"From now on you'll hear about newly open ports, Eero setting changes and "
                            f"internet exposure.", "low", dry_run)
            state.save("state.json", st)
            return

        found = diff.findings(cfg, snap, base, st)
        current_ids = {f["id"] for f in found}
        alerted = st.setdefault("alerted", {})
        for fid in list(alerted):
            if diff.still_present(fid, snap, current_ids) is False:
                del alerted[fid]  # gone; alert again if it ever comes back
        new = [f for f in found if f["id"] not in alerted]
        state.save(f"{run_dir.relative_to(config.DATA_DIR)}/findings.json", {"all": found, "new": new})

        if new:
            result = None
            key = cfg.secret("anthropic_api_key")
            if cfg["triage"]["enabled"] and key:
                try:
                    result = triage.triage(cfg, key, new, snap, cfg.secret("device_notes.txt"))
                except Exception as ex:
                    log.warning("triage failed, sending plain alert: %s", ex)
            result = result or triage.plain(new)
            state.save(f"{run_dir.relative_to(config.DATA_DIR)}/triage.json", result)
            min_sev = cfg["alerts"]["min_severity"]
            sent = True
            if triage.SEVERITIES.index(result["severity"]) >= triage.SEVERITIES.index(min_sev):
                body = result["message"] + "\n\n" + ACCEPT_HINT
                sent = notify.send(cfg, result["title"], body, result["severity"], dry_run)
            if sent:
                for f in new:
                    alerted[f["id"]] = {"at": state.now_iso(), "summary": f["summary"],
                                        "severity": f["severity"]}

        if kind == "deep" and cfg["alerts"]["heartbeat"]:
            pending = list(alerted.values())
            standing = diff.standing_exposure(snap)
            reminder = ("\n\nStill exposed (accepted): " + "; ".join(standing)) if standing else ""
            if pending:
                lines = "\n".join(f"- {p['summary']}" for p in pending[:10])
                body = (f"Weekly deep scan done: {n_hosts} devices, {n_ports} open ports. "
                        f"{len(pending)} change(s) not yet accepted:\n{lines}\n\n{ACCEPT_HINT}{reminder}")
                notify.send(cfg, "Weekly scan: changes pending", body, "low", dry_run)
            else:
                eero_ok = "Eero settings unchanged" if snap["eero"] else "Eero not checked"
                notify.send(cfg, "Weekly scan: all clear",
                            f"{n_hosts} devices, {n_ports} open ports, nothing new. {eero_ok}; "
                            f"public IP {pub.get('ip') or '(unknown)'}.{reminder}", "info", dry_run)
        state.save("state.json", st)
        state.prune_runs(cfg["retention"]["keep_run_days"])


def accept(cfg, replace=False):
    st = state.load("state.json", {})
    path = st.get("last_deep_snapshot" if replace else "last_snapshot")
    if not path:
        sys.exit("No scan to accept yet." + (" (--replace needs a deep scan)" if replace else ""))
    snap = state.load(path)
    base = {} if replace else state.load("baseline.json", {})
    state.save("baseline.json", diff.merge_into_baseline(base, snap))
    st["alerted"] = {}
    st["firmware_pending_since"] = None
    state.save("state.json", st)
    print(f"Baseline {'replaced' if replace else 'updated'} from {path}.")


def status(cfg):
    st = state.load("state.json", {})
    base = state.load("baseline.json")
    print("baseline:", base["updated"] if base else "none yet")
    print("last scan:", st.get("last_snapshot"))
    print("last quick/deep run dates:", st.get("last_quick_date"), st.get("last_deep_date"))
    print("eero login problem since:", st.get("eero_auth_alerted"))
    for fid, a in (st.get("alerted") or {}).items():
        print(f"unaccepted: [{a['severity']}] {a['summary']}")


def daemon(cfg):
    s = cfg["schedule"]
    days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    deep_day = days.index(s["deep_day"].lower()[:3])
    log.info("daemon: quick daily at %s, deep %s at %s (container TZ)", s["quick_time"], s["deep_day"], s["deep_time"])
    if s["bootstrap_on_start"] and state.load("baseline.json") is None:
        _guarded(cfg, "deep")
        # The bootstrap scan counts as today's run: don't follow it with a scheduled one.
        today = datetime.now().date().isoformat()
        _mark(today, "deep")
        _mark(today, "quick")
    while True:
        now = datetime.now()
        today, hm = now.date().isoformat(), now.strftime("%H:%M")
        st = state.load("state.json", {})
        if now.weekday() == deep_day and hm >= s["deep_time"] and st.get("last_deep_date") != today:
            _mark(today, "deep")
            _guarded(cfg, "deep")
        elif (hm >= s["quick_time"] and st.get("last_quick_date") != today
              and not (now.weekday() == deep_day)):
            _mark(today, "quick")
            _guarded(cfg, "quick")
        time.sleep(30)


def _mark(today, kind):
    st = state.load("state.json", {})
    st[f"last_{kind}_date"] = today
    state.save("state.json", st)


def _guarded(cfg, kind):
    try:
        run(cfg, kind)
    except Exception as e:
        log.exception("%s scan failed", kind)
        st = state.load("state.json", {})
        today = datetime.now().date().isoformat()
        if st.get("last_error_alert") != today:
            notify.send(cfg, f"Network scan failed ({kind})", f"{type(e).__name__}: {str(e)[:500]}", "medium")
            st["last_error_alert"] = today
            state.save("state.json", st)


def test_triage(cfg):
    key = cfg.secret("anthropic_api_key")
    if not key:
        sys.exit("No Anthropic API key at /config/anthropic_api_key")
    fake = [{"id": "port:aa:bb:cc:dd:ee:ff:tcp/23", "kind": "new_port", "severity": "high",
             "summary": "tcp/23 newly open on Living room camera (192.168.1.99)",
             "detail": {"port": "tcp/23", "service": {"name": "telnet", "product": "BusyBox telnetd"},
                        "device_name": "Living room camera", "manufacturer": "Hangzhou Hikvision",
                        "baseline_ports": ["tcp/80", "tcp/554"], "new_device": False}}]
    snap = {"kind": "test", "net": {"targets": 1}, "eero": None, "public": {}}
    print(json.dumps(triage.triage(cfg, key, fake, snap, None), indent=2))


def test_alert(cfg):
    """Replay the last scan against a baseline with one open port removed, through triage and notify."""
    st = state.load("state.json", {})
    snap = state.load(st.get("last_snapshot") or "") if st.get("last_snapshot") else None
    base = state.load("baseline.json")
    if not snap or not base:
        sys.exit("Run a scan first (and have a baseline).")
    victim = next(((k, p) for k, h in snap["net"]["hosts"].items() for p in h["ports"]), None)
    if not victim:
        sys.exit("The last scan found no open ports to use.")
    base = json.loads(json.dumps(base))
    base["hosts"].get(victim[0], {}).get("ports", {}).pop(victim[1], None)
    found = [f for f in diff.findings(cfg, snap, base, {}) if f["kind"] == "new_port"]
    key = cfg.secret("anthropic_api_key")
    result = triage.triage(cfg, key, found, snap, cfg.secret("device_notes.txt")) if key else triage.plain(found)
    print(json.dumps(result, indent=2))
    ok = notify.send(cfg, "[TEST] " + result["title"], result["message"] + "\n\n(This was a test alert.)",
                     result["severity"])
    sys.exit(0 if ok else 1)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="scanner", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("daemon")
    r = sub.add_parser("run")
    r.add_argument("kind", choices=["quick", "deep"])
    r.add_argument("--dry-run", action="store_true", help="print notifications instead of sending")
    r.add_argument("--limit", type=int, help="scan only the first N hosts (testing)")
    r.add_argument("--no-eero", action="store_true")
    a = sub.add_parser("accept")
    a.add_argument("--replace", action="store_true", help="rebuild the baseline from the last deep scan")
    for c in ("status", "eero-login", "test-notify", "test-triage", "test-alert"):
        sub.add_parser(c)
    args = p.parse_args()

    if args.cmd == "eero-login":
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        return eero.login()
    cfg = config.load()
    if args.cmd == "daemon":
        daemon(cfg)
    elif args.cmd == "run":
        run(cfg, args.kind, args.dry_run, args.limit, not args.no_eero)
    elif args.cmd == "accept":
        accept(cfg, args.replace)
    elif args.cmd == "status":
        status(cfg)
    elif args.cmd == "test-notify":
        ok = notify.send(cfg, "Scanner test", "If you can read this, notifications work.", "low")
        sys.exit(0 if ok else 1)
    elif args.cmd == "test-triage":
        test_triage(cfg)
    elif args.cmd == "test-alert":
        test_alert(cfg)


if __name__ == "__main__":
    main()
