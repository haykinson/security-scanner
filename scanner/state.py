"""Small JSON state files under /data, plus a lock so two scans never overlap."""
import fcntl
import json
import os
import shutil
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import DATA_DIR


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load(name: str, default=None):
    p = DATA_DIR / name
    if not p.exists():
        return default
    with open(p) as f:
        return json.load(f)


def save(name: str, obj) -> Path:
    p = DATA_DIR / name
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True, default=str)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    return p


def new_run_dir(kind: str) -> Path:
    d = DATA_DIR / "runs" / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{kind}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def prune_runs(keep_days: int):
    root = DATA_DIR / "runs"
    if not root.exists():
        return
    cutoff = time.time() - keep_days * 86400
    for d in root.iterdir():
        if d.is_dir() and d.stat().st_mtime < cutoff:
            shutil.rmtree(d, ignore_errors=True)


@contextmanager
def scan_lock():
    p = DATA_DIR / ".lock"
    with open(p, "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another scan is already running.")
        yield
