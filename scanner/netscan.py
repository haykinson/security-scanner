"""LAN discovery (arp-scan + Eero's device list) and nmap port scans, parsed into a snapshot.

Every target is checked against the configured private subnet before nmap sees it.
"""
import ipaddress
import logging
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

log = logging.getLogger(__name__)

QUICK_TCP = ["-sS", "--top-ports", "1000", "-T4", "--max-retries", "2", "--host-timeout", "6m",
             "-sV", "--version-light"]
DEEP_TCP = ["-sS", "-p-", "-T4", "--min-rate", "800", "--max-retries", "1", "--host-timeout", "25m",
            "-sV", "--version-light", "-O", "--osscan-guess"]
DEEP_UDP = ["-sU", "--top-ports", "50", "-T4", "--max-retries", "1", "--host-timeout", "6m"]


def privileged() -> bool:
    return os.geteuid() == 0


def default_interface() -> str:
    out = subprocess.run(["ip", "route", "get", "1.1.1.1"], capture_output=True, text=True).stdout
    m = re.search(r"\bdev (\S+)", out)
    return m.group(1) if m else "eth0"


def in_scope(ip: str, subnet, exclude) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a in subnet and ip not in exclude and a != subnet.network_address and a != subnet.broadcast_address


def discover(cfg, eero_devices: dict | None, run_dir: Path) -> dict[str, str | None]:
    """Return {ip: mac-or-None} of live hosts in the subnet."""
    subnet, exclude = cfg.subnet, set(cfg["network"]["exclude"])
    hosts: dict[str, str | None] = {}
    if privileged():
        iface = cfg["network"]["interface"] or default_interface()
        r = subprocess.run(["arp-scan", f"--interface={iface}", "--retry=3", "--quiet", str(subnet)],
                           capture_output=True, text=True, timeout=300)
        (run_dir / "arp-scan.txt").write_text(r.stdout + r.stderr)
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and in_scope(parts[0], subnet, exclude):
                hosts[parts[0]] = parts[1].lower()
    else:
        # Unprivileged (e.g. testing on a laptop): plain ping/connect discovery.
        r = subprocess.run(["nmap", "-sn", "-oX", "-", str(subnet)], capture_output=True, text=True, timeout=600)
        for ip, mac in _parse_hosts_only(r.stdout):
            if in_scope(ip, subnet, exclude):
                hosts[ip] = mac
    for mac, d in (eero_devices or {}).items():
        ip = d.get("ip")
        if d.get("connected") and ip and in_scope(ip, subnet, exclude):
            hosts.setdefault(ip, mac)
            hosts[ip] = hosts[ip] or mac
    log.info("discovered %d hosts", len(hosts))
    return hosts


def _parse_hosts_only(xml_text: str):
    if not xml_text.strip():
        return
    root = ET.fromstring(xml_text)
    for h in root.iter("host"):
        if h.find("status") is not None and h.find("status").get("state") != "up":
            continue
        ip = mac = None
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac = a.get("addr").lower()
        if ip:
            yield ip, mac


def ports_from_spec(spec: str) -> set[int]:
    out = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.update(range(int(a), int(b) + 1))
        elif part:
            out.add(int(part))
    return out


def ports_to_spec(ports) -> str:
    """{1,2,3,5} -> "1-3,5" (compact form stored in snapshots)."""
    out, ps = [], sorted(ports)
    i = 0
    while i < len(ps):
        j = i
        while j + 1 < len(ps) and ps[j + 1] == ps[j] + 1:
            j += 1
        out.append(str(ps[i]) if i == j else f"{ps[i]}-{ps[j]}")
        i = j + 1
    return ",".join(out)


def parse_nmap(xml_text: str) -> tuple[dict, dict]:
    """Parse nmap XML. Returns (hosts, scanned) where
    hosts = {ip: {"mac", "vendor", "os", "ports": {"tcp/22": {...}}}} and
    scanned = {"tcp": set(ports), "udp": set(ports)} (what this scan covered)."""
    root = ET.fromstring(xml_text)
    scanned = {"tcp": set(), "udp": set()}
    for si in root.findall("scaninfo"):
        scanned.setdefault(si.get("protocol"), set()).update(ports_from_spec(si.get("services", "")))
    hosts = {}
    for h in root.iter("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        if h.get("timedout") == "true":
            continue  # nmap gave up on this host: we know nothing about its ports
        ip = mac = vendor = None
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr").lower(), a.get("vendor")
        if not ip:
            continue
        ports = {}
        for p in h.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":  # skip filtered and open|filtered
                continue
            svc = p.find("service")
            info = {}
            if svc is not None:
                for k in ("name", "product", "version", "extrainfo"):
                    if svc.get(k):
                        info[k] = svc.get(k)[:80]
            ports[f"{p.get('protocol')}/{p.get('portid')}"] = info
        osm = h.find("os/osmatch")
        hosts[ip] = {"mac": mac, "vendor": vendor, "ports": ports,
                     "os": osm.get("name") if osm is not None else None}
    return hosts, scanned


def run_nmap(args: list[str], targets: list[str], run_dir: Path, label: str, cfg) -> tuple[dict, dict]:
    subnet, exclude = cfg.subnet, set(cfg["network"]["exclude"])
    targets = [t for t in targets if in_scope(t, subnet, exclude)]
    if not targets:
        return {}, {"tcp": set(), "udp": set()}
    if not privileged():
        # Fallback for laptops without root: connect scan, no OS detection, no UDP.
        if "-sU" in args:
            return {}, {"tcp": set(), "udp": set()}
        args = ["-sT" if a == "-sS" else a for a in args if a not in ("-O", "--osscan-guess")]
    tfile = run_dir / f"{label}-targets.txt"
    tfile.write_text("\n".join(targets) + "\n")
    xml_path = run_dir / f"{label}.xml"
    cmd = ["nmap", "-Pn", "-n", *args, "-iL", str(tfile), "-oX", str(xml_path)]
    log.info("running: %s", " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=6 * 3600)
    if r.returncode != 0:
        raise RuntimeError(f"nmap {label} failed: {r.stderr[-500:]}")
    return parse_nmap(xml_path.read_text())


def scan(cfg, kind: str, eero_devices: dict | None, run_dir: Path, limit: int | None = None) -> dict:
    """Run discovery and the port scans for `kind` ("quick" or "deep")."""
    live = discover(cfg, eero_devices, run_dir)
    targets = sorted(live, key=lambda s: tuple(int(x) for x in s.split(".")))
    if limit:
        targets = targets[:limit]
    tcp_hosts, scanned = run_nmap(QUICK_TCP if kind == "quick" else DEEP_TCP, targets, run_dir, "tcp", cfg)
    udp_hosts = {}
    if kind == "deep":
        udp_hosts, udp_scanned = run_nmap(DEEP_UDP, targets, run_dir, "udp", cfg)
        scanned["udp"] = udp_scanned.get("udp", set())
    hosts = {}
    for ip in targets:
        t, u = tcp_hosts.get(ip, {}), udp_hosts.get(ip, {})
        mac = (t.get("mac") or u.get("mac") or live.get(ip) or "").lower() or None
        ed = (eero_devices or {}).get(mac or "", {})
        key = mac or f"ip:{ip}"
        hosts[key] = {
            "ip": ip, "mac": mac,
            "name": ed.get("name"), "manufacturer": ed.get("manufacturer") or t.get("vendor"),
            "eero_type": ed.get("type"), "os": t.get("os"),
            "ports": {**t.get("ports", {}), **u.get("ports", {})},
            "scanned": ip in tcp_hosts,
        }
    return {"hosts": hosts,
            "scanned_ports": {k: ports_to_spec(v) for k, v in scanned.items()},
            "privileged": privileged(), "targets": len(targets)}
