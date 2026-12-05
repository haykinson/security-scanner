"""Notifications: ntfy push (primary) and optional SMTP email (fallback or always)."""
import logging
import smtplib
import urllib.request
from email.message import EmailMessage

log = logging.getLogger(__name__)

PRIORITY = {"info": 2, "low": 3, "medium": 4, "high": 5, "critical": 5}
TAGS = {"info": "white_check_mark", "low": "information_source", "medium": "warning",
        "high": "rotating_light", "critical": "rotating_light"}


def _ntfy(cfg, title, body, severity) -> bool:
    topic = cfg.secret("ntfy_topic")
    if not topic:
        log.warning("no ntfy topic configured")
        return False
    url = cfg["notify"]["ntfy_server"].rstrip("/") + "/" + topic
    req = urllib.request.Request(url, data=body.encode()[:4000], method="POST")
    # HTTP headers must be latin-1; ntfy also accepts RFC 2047, but plain ASCII is simplest.
    req.add_header("Title", title.encode("ascii", "replace").decode()[:120])
    req.add_header("Priority", str(PRIORITY.get(severity, 3)))
    req.add_header("Tags", TAGS.get(severity, "lock"))
    req.add_header("Markdown", "yes")
    tok = cfg.secret("ntfy_token")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return 200 <= r.status < 300
    except Exception as e:
        log.error("ntfy failed: %s", e)
        return False


def _email(cfg, title, body) -> bool:
    e = cfg["notify"]["email"]
    if not e.get("enabled"):
        return False
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = f"[home scanner] {title}", e["from"], e["to"]
    msg.set_content(body)
    try:
        with smtplib.SMTP(e["smtp_host"], int(e["smtp_port"]), timeout=30) as s:
            s.starttls()
            pw = cfg.secret("smtp_password")
            if e.get("username") and pw:
                s.login(e["username"], pw)
            s.send_message(msg)
        return True
    except Exception as ex:
        log.error("email failed: %s", ex)
        return False


def send(cfg, title: str, body: str, severity: str = "low", dry_run: bool = False) -> bool:
    if dry_run:
        print(f"--- notification ({severity}) ---\n{title}\n\n{body}\n---")
        return True
    ok = _ntfy(cfg, title, body, severity)
    mode = cfg["notify"]["email"].get("mode", "fallback")
    if mode == "always" or not ok:
        ok = _email(cfg, title, body) or ok
    return ok
