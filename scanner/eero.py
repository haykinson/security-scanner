"""Read-only Eero checks through Eero's unofficial cloud API (the one the eero app uses).

After the one-time login, only GET requests are made, except POST login/refresh, which renews
the session token when Eero says it has expired. Nothing on the network is ever changed.

The live session token lives in /data/eero_token (mode 600). On first use it is seeded from
/config/eero_token, so a token from an earlier login can simply be copied into the config folder.
"""
import json
import os
import shutil
import urllib.error
import urllib.request

from .config import CONFIG_DIR, DATA_DIR

BASE = "https://api-user.e2ro.com/2.2/"
TOKEN_FILE = DATA_DIR / "eero_token"
SEED_FILE = CONFIG_DIR / "eero_token"
LOGIN_HINT = "docker compose run --rm scanner eero-login"


class EeroAuthError(Exception):
    """The Eero session is gone and could not be refreshed: a new login is needed."""


class EeroError(Exception):
    pass


def _request(path, method="GET", body=None, token=None):
    if path.startswith("/2.2/"):
        path = path[len("/2.2/"):]
    req = urllib.request.Request(BASE + path.lstrip("/"), method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "home-security-scanner/1.0")
    if token:
        req.add_header("Cookie", f"s={token}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def _save_token(tok: str):
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(tok)


def _load_token() -> str:
    if not TOKEN_FILE.exists() and SEED_FILE.exists():
        shutil.copyfile(SEED_FILE, TOKEN_FILE)
        os.chmod(TOKEN_FILE, 0o600)
    if not TOKEN_FILE.exists():
        raise EeroAuthError("No Eero token yet.")
    return TOKEN_FILE.read_text().strip()


class Client:
    def __init__(self):
        self.token = _load_token()
        self.refreshed = False

    def _refresh(self):
        try:
            new = _request("login/refresh", "POST", {}, token=self.token)["data"]["user_token"]
        except urllib.error.HTTPError as e:
            raise EeroAuthError(f"Eero session refresh failed (HTTP {e.code}).") from e
        except (KeyError, TypeError, ValueError) as e:
            raise EeroAuthError("Eero session refresh returned no token.") from e
        self.token = new
        _save_token(self.token)
        self.refreshed = True

    def get(self, path):
        for attempt in (1, 2):
            try:
                return _request(path, token=self.token)["data"]
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 1:
                    # Eero answers 401 (error.session.refresh) when the session needs renewing.
                    self._refresh()
                    continue
                if e.code in (401, 403):
                    raise EeroAuthError(f"Eero rejected the session (HTTP {e.code}).") from e
                raise EeroError(f"GET {path} failed: HTTP {e.code}") from e
            except urllib.error.URLError as e:
                raise EeroError(f"GET {path} failed: {e.reason}") from e


def login():
    """Interactive one-time login: Eero sends a code by SMS or email."""
    ident = input("Eero account email or phone (+1...): ").strip()
    tok = _request("login", "POST", {"login": ident})["data"]["user_token"]
    code = input("Code Eero just sent you: ").strip()
    _request("login/verify", "POST", {"code": code}, token=tok)
    _save_token(tok)
    print(f"Logged in. Token saved to {TOKEN_FILE}")


def snapshot() -> dict:
    """Collect the Eero settings worth watching, the device list, and port forwards."""
    c = Client()
    acct = c.get("account")
    nets = acct["networks"]["data"]
    if not nets:
        raise EeroError("Eero account has no networks.")
    n = nets[0]
    net = c.get(n["url"])
    devices = c.get(n["url"] + "/devices")
    eeros = c.get(n["url"] + "/eeros")
    try:
        forwards = c.get(net["resources"]["forwards"])
    except (EeroError, KeyError):
        forwards = None

    dns = net.get("dns") or {}
    upd = net.get("updates") or {}
    ip_settings = net.get("ip_settings") or {}
    settings = {
        "upnp": net.get("upnp"),
        "wpa3": net.get("wpa3"),
        "dns_mode": dns.get("mode"),
        "dns_custom_ips": sorted((dns.get("custom") or {}).get("ips") or []),
        "double_nat": ip_settings.get("double_nat"),
        "guest_network": (net.get("guest_network") or {}).get("enabled"),
        "ddns": (net.get("ddns") or {}).get("enabled"),
        "port_forwards": sorted(
            f"{f.get('protocol', 'tcp')}/{f.get('gateway_port')} -> {f.get('ip')}:{f.get('client_port')} ({(f.get('description') or '')[:40]})"
            for f in (forwards or []) if f.get("enabled", True)
        ) if forwards is not None else None,
    }
    firmware = {
        "update_required": upd.get("update_required"),
        "has_update": upd.get("has_update"),
        "target_firmware": upd.get("target_firmware"),
        "nodes": {e.get("serial", e.get("url")): {"location": e.get("location"), "model": e.get("model"),
                                                   "os": e.get("os_version") or e.get("os")}
                  for e in eeros},
    }
    devs = {}
    for d in devices:
        mac = (d.get("mac") or "").lower()
        if not mac:
            continue
        devs[mac] = {
            "name": d.get("nickname") or d.get("display_name") or d.get("hostname"),
            "hostname": d.get("hostname"),
            "manufacturer": d.get("manufacturer"),
            "type": d.get("device_type"),
            "ip": d.get("ip"),
            "connected": d.get("connected"),
            "profile": (d.get("profile") or {}).get("name") if isinstance(d.get("profile"), dict) else None,
        }
    return {
        "network_name": net.get("name"),
        "public_ip": ip_settings.get("public_ip") or net.get("wan_ip"),
        "settings": settings,
        "firmware": firmware,
        "devices": devs,
        "token_refreshed": c.refreshed,
    }
