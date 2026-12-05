"""Compare a snapshot with the known-good baseline and produce findings.

Alerts only on changes that matter (no alerts for new devices: Eero already does that):
- a port open now that the baseline never saw on that device,
- an Eero setting that changed from the baseline (UPnP, DNS, WPA3, double NAT, port forwards...),
- Eero firmware updates pending longer than the grace period,
- anything the internet can see on the public IP.
Closed ports and devices going offline are never alerts.
"""
from datetime import datetime, timezone

from .netscan import ports_from_spec

RISKY_PORTS = {"tcp/21", "tcp/23", "tcp/2323", "tcp/445", "tcp/139", "tcp/3389", "tcp/5900", "tcp/5901",
               "tcp/7547", "udp/161", "udp/69", "tcp/1433", "tcp/3306", "tcp/5432", "tcp/6379", "tcp/27017"}
# Settings where one direction is a regression and the other an improvement.
GOOD_VALUES = {"upnp": False, "wpa3": True, "double_nat": False, "guest_network": True, "ddns": False}


def _f(fid, kind, severity, summary, **detail):
    return {"id": fid, "kind": kind, "severity": severity, "summary": summary, "detail": detail}


def port_findings(cfg, snap, base) -> list[dict]:
    out = []
    bhosts = base.get("hosts", {})
    for key, h in snap["net"]["hosts"].items():
        b = bhosts.get(key)
        if b is None and not cfg["alerts"]["ports_on_new_devices"]:
            continue
        known = set((b or {}).get("ports", {}))
        for port, info in h["ports"].items():
            if port in known:
                continue
            sev = "high" if port in RISKY_PORTS else "medium"
            label = h.get("name") or h.get("manufacturer") or h["ip"]
            out.append(_f(f"port:{key}:{port}", "new_port", sev,
                          f"{port} newly open on {label} ({h['ip']})",
                          device=key, ip=h["ip"], port=port, service=info, new_device=b is None,
                          device_name=h.get("name"), manufacturer=h.get("manufacturer"),
                          eero_type=h.get("eero_type"), os=h.get("os"),
                          baseline_ports=sorted(known), all_open_ports=sorted(h["ports"])))
    return out


def eero_findings(cfg, snap, base, state) -> list[dict]:
    out = []
    cur, old = snap.get("eero"), base.get("eero")
    if not cur or not old:
        return out
    for k, v in cur["settings"].items():
        ov = old["settings"].get(k)
        if v is None or ov is None or v == ov:
            continue
        if k in GOOD_VALUES:
            sev = "info" if v == GOOD_VALUES[k] else ("high" if k in ("wpa3", "upnp") else "medium")
        elif k == "port_forwards":
            added = sorted(set(v) - set(ov))
            sev = "high" if added else "info"
        else:
            sev = "medium"
        out.append(_f(f"eero:{k}:{v}", "eero_setting", sev, f"Eero {k} changed: {ov} -> {v}",
                      setting=k, before=ov, after=v))
    # Firmware: Eero normally auto-updates overnight, so only flag a long-pending update.
    fw = cur["firmware"]
    pending = state.setdefault("firmware_pending_since", None)
    if fw.get("update_required") or fw.get("has_update"):
        now = datetime.now(timezone.utc)
        if not pending:
            state["firmware_pending_since"] = now.isoformat()
        elif (now - datetime.fromisoformat(pending)).days >= cfg["alerts"]["firmware_grace_days"]:
            out.append(_f(f"eero:firmware:{fw.get('target_firmware')}", "eero_firmware", "medium",
                          f"Eero firmware {fw.get('target_firmware')} pending since {pending[:10]}",
                          target=fw.get("target_firmware"),
                          nodes={s: n["os"] for s, n in fw["nodes"].items()}))
    else:
        state["firmware_pending_since"] = None
    return out


def public_findings(cfg, snap, base) -> list[dict]:
    """Ports Shodan has seen on the public IP that were not accepted before.
    Port forwards and UPnP are Eero settings, so eero_findings covers their changes."""
    out = []
    pub = snap.get("public") or {}
    idb = pub.get("internetdb") or {}
    known = set(base.get("public_ports", []))
    for p in idb.get("ports", []):
        if p in known:
            continue
        out.append(_f(f"public:{p}", "public_port", "high",
                      f"Shodan saw port {p} open on your public IP {pub['ip']}",
                      ip=pub["ip"], port=p, vulns=idb.get("vulns", [])[:10], hostnames=idb.get("hostnames", [])))
    return out


def standing_exposure(snap) -> list[str]:
    """Accepted-but-worth-remembering exposure, repeated in the weekly heartbeat."""
    s = ((snap.get("eero") or {}).get("settings") or {})
    out = [f"Eero port forward {f}" for f in s.get("port_forwards") or []]
    if s.get("upnp"):
        out.append("UPnP is on")
    out += [f"public port {p} (Shodan)" for p in ((snap.get("public") or {}).get("internetdb") or {}).get("ports", [])]
    return out


def findings(cfg, snap, base, state) -> list[dict]:
    out = []
    if cfg["alerts"]["new_ports"]:
        out += port_findings(cfg, snap, base)
    if cfg["alerts"]["eero_settings"]:
        out += eero_findings(cfg, snap, base, state)
    if cfg["alerts"]["public_exposure"]:
        out += public_findings(cfg, snap, base)
    return out


def still_present(fid: str, snap, current_ids: set) -> bool | None:
    """Is a previously alerted finding still there? None = this scan could not tell."""
    if fid in current_ids:
        return True
    if fid.startswith("port:"):
        key, port = fid[len("port:"):].rsplit(":", 1)
        h = snap["net"]["hosts"].get(key)
        proto, num = port.split("/")
        covered = int(num) in ports_from_spec(snap["net"]["scanned_ports"].get(proto, ""))
        if not h or not h.get("scanned") or not covered:
            return None
        return port in h["ports"]
    if fid.startswith(("eero:", "forward:", "upnp:")) and not snap.get("eero"):
        return None  # Eero checks were skipped this run
    if fid.startswith("public:") and not (snap.get("public") or {}).get("internetdb"):
        return None
    return False


def merge_into_baseline(base, snap) -> dict:
    """Accept the snapshot as known-good: union of ports per device, latest Eero settings."""
    new = {"hosts": dict(base.get("hosts", {})), "eero": snap.get("eero") or base.get("eero"),
           "updated": snap["finished"]}
    for key, h in snap["net"]["hosts"].items():
        b = dict(new["hosts"].get(key, {}))
        ports = dict(b.get("ports", {}))
        ports.update(h["ports"])
        b.update({k: h.get(k) for k in ("ip", "name", "manufacturer", "eero_type", "os") if h.get(k)})
        b["ports"] = ports
        new["hosts"][key] = b
    idb = (snap.get("public") or {}).get("internetdb") or {}
    new["public_ports"] = sorted(set(base.get("public_ports", [])) | set(idb.get("ports", [])))
    if new.get("eero"):
        new["eero"] = {k: new["eero"][k] for k in ("settings", "firmware") if k in new["eero"]}
    return new
