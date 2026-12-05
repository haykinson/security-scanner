"""Unit tests for nmap parsing and the baseline diff. Run: python -m pytest tests"""
from scanner import diff, netscan
from scanner.config import Config, DEFAULTS

XML = """<?xml version="1.0"?>
<nmaprun>
<scaninfo type="syn" protocol="tcp" numservices="5" services="21-23,80,8080"/>
<host><status state="up"/>
 <address addr="192.168.1.24" addrtype="ipv4"/>
 <address addr="02:00:00:00:00:01" addrtype="mac" vendor="Example Corp"/>
 <ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.4p1"/></port>
  <port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
  <port protocol="tcp" portid="80"><state state="filtered"/></port>
 </ports>
</host>
</nmaprun>"""


def cfg():
    return Config(DEFAULTS)


def snap_from(xml, eero=None):
    hosts, scanned = netscan.parse_nmap(xml)
    h = hosts["192.168.1.24"]
    return {"kind": "quick", "finished": "now",
            "net": {"hosts": {h["mac"]: {"ip": "192.168.1.24", "mac": h["mac"], "name": "test device",
                                         "manufacturer": h["vendor"], "ports": h["ports"], "scanned": True}},
                    "scanned_ports": {k: netscan.ports_to_spec(v) for k, v in scanned.items()}, "targets": 1},
            "public": {"ip": "203.0.113.10", "internetdb": {"ports": []}},
            "eero": eero}


EERO = {"settings": {"upnp": False, "wpa3": True, "dns_mode": "custom", "dns_custom_ips": ["1.0.0.2", "1.1.1.2"],
                     "double_nat": False, "guest_network": False, "ddns": False, "port_forwards": []},
        "firmware": {"update_required": False, "has_update": False, "nodes": {}}}


def test_parse():
    hosts, scanned = netscan.parse_nmap(XML)
    assert set(hosts["192.168.1.24"]["ports"]) == {"tcp/22", "tcp/23"}
    assert scanned["tcp"] == {21, 22, 23, 80, 8080}
    assert netscan.ports_to_spec(scanned["tcp"]) == "21-23,80,8080"


def test_new_port_only():
    s = snap_from(XML, EERO)
    base = diff.merge_into_baseline({}, s)
    base["hosts"]["02:00:00:00:00:01"]["ports"].pop("tcp/23")
    found = diff.findings(cfg(), s, base, {})
    assert [f["id"] for f in found] == ["port:02:00:00:00:00:01:tcp/23"]
    assert found[0]["severity"] == "high"  # telnet


def test_eero_regression_and_improvement():
    s = snap_from(XML, {**EERO, "settings": {**EERO["settings"], "upnp": True, "guest_network": True}})
    base = diff.merge_into_baseline({}, snap_from(XML, EERO))
    found = {f["id"]: f for f in diff.findings(cfg(), s, base, {})}
    assert found["eero:upnp:True"]["severity"] == "high"
    assert found["eero:guest_network:True"]["severity"] == "info"
    assert diff.standing_exposure(s) == ["UPnP is on"]


def test_still_present():
    s = snap_from(XML, EERO)
    assert diff.still_present("port:02:00:00:00:00:01:tcp/23", s, set()) is True
    assert diff.still_present("port:02:00:00:00:00:01:tcp/21", s, set()) is False
    assert diff.still_present("port:02:00:00:00:00:01:tcp/443", s, set()) is None  # not scanned
    assert diff.still_present("eero:upnp:True", s, set()) is False


def test_scope_guard():
    assert netscan.in_scope("192.168.1.5", cfg().subnet, set())
    assert not netscan.in_scope("8.8.8.8", cfg().subnet, set())
    assert not netscan.in_scope("192.168.1.255", cfg().subnet, set())
