"""Public-IP exposure: what the internet can see.

Two read-only sources, neither of which sends traffic at the home connection itself:
- Eero's own port-forward list and UPnP setting (collected in eero.py).
- Shodan InternetDB (free, no key): the ports Shodan's scanners last saw open on the public IP.
  Its data can be days to weeks old, and may reflect a previous holder of a recently changed IP.
"""
import ipaddress
import json
import urllib.error
import urllib.request


def _get_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "home-security-scanner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def public_ip(eero_ip: str | None) -> str | None:
    ip = eero_ip
    if not ip:
        try:
            ip = _get_json("https://api.ipify.org?format=json")["ip"]
        except Exception:
            return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return ip if a.is_global else None


def internetdb(ip: str) -> dict:
    try:
        d = _get_json(f"https://internetdb.shodan.io/{ip}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"ports": [], "vulns": [], "hostnames": [], "note": "no record"}
        return {"error": f"HTTP {e.code}"}
    except Exception as e:  # network trouble should not stop the scan
        return {"error": str(e)[:200]}
    return {k: d.get(k, []) for k in ("ports", "vulns", "hostnames", "cpes", "tags")}


def check(cfg, eero_public_ip: str | None) -> dict:
    ip = public_ip(eero_public_ip)
    out = {"ip": ip}
    if ip and cfg["public"]["shodan_internetdb"]:
        out["internetdb"] = internetdb(ip)
    return out
