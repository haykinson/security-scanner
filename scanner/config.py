"""Configuration: /config/config.toml plus secrets kept as separate files in /config."""
import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("SCANNER_CONFIG", "/config"))
DATA_DIR = Path(os.environ.get("SCANNER_DATA", "/data"))

DEFAULTS = {
    "network": {"subnet": "192.168.1.0/24", "interface": "", "exclude": []},
    "schedule": {
        "quick_time": "03:15",
        "deep_day": "sun",
        "deep_time": "03:45",
        "bootstrap_on_start": True,
    },
    "alerts": {
        "new_ports": True,
        "ports_on_new_devices": True,
        "eero_settings": True,
        "public_exposure": True,
        "min_severity": "low",
        "firmware_grace_days": 7,
        "heartbeat": True,
    },
    "eero": {"enabled": True},
    "public": {"shodan_internetdb": True},
    "triage": {"enabled": True, "model": "claude-opus-5-5", "effort": "low"},
    "notify": {
        "ntfy_server": "https://ntfy.sh",
        "email": {"enabled": False, "mode": "fallback", "smtp_host": "", "smtp_port": 587,
                  "username": "", "from": "", "to": ""},
    },
    "retention": {"keep_run_days": 60},
}


def _merge(base, over):
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


@dataclass
class Config:
    raw: dict = field(default_factory=dict)

    def __getitem__(self, k):
        return self.raw[k]

    @property
    def subnet(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.raw["network"]["subnet"], strict=False)

    def secret(self, name: str) -> str | None:
        """Read a secret from /config/<name> (or env var NAME). Returns None if absent."""
        env = os.environ.get(name.upper())
        if env:
            return env.strip()
        p = CONFIG_DIR / name
        if p.exists():
            v = p.read_text().strip()
            return v or None
        return None


def load() -> Config:
    raw = DEFAULTS
    p = CONFIG_DIR / "config.toml"
    if p.exists():
        with open(p, "rb") as f:
            raw = _merge(DEFAULTS, tomllib.load(f))
    cfg = Config(raw)
    net = cfg.subnet
    # Scope guard: this tool only scans a private home LAN.
    if not net.is_private or net.prefixlen < 16:
        raise SystemExit(f"Refusing to scan {net}: only private subnets of /16 or smaller are allowed.")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return cfg
