# Home network security scanner

A small Docker container that watches a home LAN behind an Eero mesh and
pushes an alert to your phone when something changes for the worse. Built to run on a Raspberry Pi
(ARM64) on wired Ethernet; also runs on a Mac with Colima for testing.

## What it does

| When | What runs |
|---|---|
| Every night (03:15) | **Quick scan**: finds live devices (ARP + Eero's device list), scans each one's top 1000 TCP ports, reads Eero settings, checks the public IP. |
| Sunday (03:45) | **Deep scan**: all 65,535 TCP ports, top 50 UDP ports and an OS guess, then a weekly heartbeat ("all clear" or "changes pending"). |
| First start | A deep scan that becomes the **known-good baseline**. |

Each scan is compared with the baseline. You get an alert only for:

- **a port that's newly open** on a device (including ports on devices the baseline hasn't seen yet; new devices themselves are not alerted, because Eero already does that),
- **an Eero setting that changed**: UPnP, DNS servers, WPA3, double NAT, guest network, DDNS, port forwards. An Eero firmware update still pending after 7 days also counts,
- **something visible from the internet** on your public IP (Shodan InternetDB; a passive lookup, nothing is sent at your connection).

Closed ports and devices going offline never alert. Each finding is alerted once. It stays "pending"
(listed in the weekly heartbeat) until you accept it, and alerts again only if it goes away and comes back.

When there's something new, **Claude triages it**: it rates how risky the change is given what the
device is (Eero name, maker, ports it had before) and writes the notification. Alerts Claude rates
`info` (e.g. an AirPlay port on a Mac) aren't pushed. If the API key is missing or the call fails,
you get a plain alert listing the findings instead. Claude is only called when the diff isn't empty,
so most nights cost nothing.

Notifications go to [ntfy](https://ntfy.sh) (free push app for iOS/Android), with optional email as
a fallback.

### Scope and safety

- nmap and arp-scan only ever target the private subnet in `config.toml` (the code refuses anything else).
- The public IP is never scanned. It's checked by looking it up in Shodan's InternetDB and Eero's port-forward list.
- The Eero API is used read-only. The only POST is `login/refresh` to renew an expired session.
- The container runs with host networking and only the `NET_RAW`/`NET_ADMIN` capabilities, with a read-only root filesystem and `no-new-privileges`. It is not `--privileged`.

### Eero login

You log in once. When Eero's session expires, the scanner renews it automatically with the same
`login/refresh` call the community Eero clients use. If renewal ever fails, you get **one**
notification with the re-login command. Port scans keep running in the meantime; only the
Eero checks pause. Eero doesn't document its session lifetime, so the auto-refresh has been
checked for errors but not yet against a real expiry.

## Files

```
Dockerfile, compose.yaml     the image and how it runs
scanner/                     the Python code (python -m scanner --help)
config.example/config.toml   copy to the config folder and edit
tests/                       unit tests for parsing and the diff
```

Config and state live **outside this repo** (secrets!). By default they're in
`/opt/security-scanner/config` (read-only in the container) and `/opt/security-scanner/data`.
Secrets are one file each in the config folder, mode 600:

| File | What |
|---|---|
| `ntfy_topic` | Your private ntfy topic name. Anyone who knows it can read your alerts, so make it long and random. |
| `anthropic_api_key` | Claude API key for triage (optional). |
| `eero_token` | Optional: seed with an existing Eero session token instead of logging in again. |
| `ntfy_token`, `smtp_password` | Only if you use a protected ntfy topic or email. |
| `device_notes.txt` | Optional notes for Claude, e.g. `.50 is an old Wi-Fi extender, known risk`. |

## Deploying on the Raspberry Pi

1. **Prepare the Pi.** Install Raspberry Pi OS Lite (64-bit), plug it into Ethernet, enable SSH with a key (no passwords), and turn on unattended upgrades:
   ```bash
   sudo apt update && sudo apt install -y unattended-upgrades git && sudo dpkg-reconfigure -plow unattended-upgrades
   ```
   In the Eero app, give the Pi a reserved IP, and name it so it's easy to recognize.

2. **Install Docker** (Docker's convenience script; it adds Docker's apt repo):
   ```bash
   curl -fsSL https://get.docker.com | sudo sh
   sudo usermod -aG docker $USER   # log out and back in afterwards
   ```

3. **Get the code.** Clone your repo, or copy it from your computer. If you copy it, leave out
   `.env`, because it holds your computer's paths:
   ```bash
   git clone <your-repo-url> ~/security-scanner && cd ~/security-scanner
   # or, from your computer: rsync -a --exclude .env security-scanner/ <user>@<pi-ip>:security-scanner/
   ```

4. **Create the config and data folders** outside the repo:
   ```bash
   sudo install -d -m 700 /opt/security-scanner/config /opt/security-scanner/data
   sudo cp config.example/config.toml /opt/security-scanner/config/
   ```

5. **Set your subnet and time zone.** Edit `subnet` in the config (find yours with `ip -4 addr`;
   e.g. `192.168.1.0/24`), and put your time zone in a `.env` file next to `compose.yaml`
   (scan times use it; it defaults to UTC):
   ```bash
   sudo nano /opt/security-scanner/config/config.toml          # subnet = "192.168.1.0/24"
   echo "TZ=America/New_York" > ~/security-scanner/.env          # your zone
   ```

6. **Add the secrets.** Either carry them over from a test setup on your computer, or create new ones.
   - *Carry over* (keeps the ntfy topic your phone already follows, and the Eero login):
     ```bash
     # on your computer, from your test config folder:
     scp ntfy_topic anthropic_api_key eero_token <user>@<pi-ip>:/tmp/
     # on the Pi:
     sudo mv /tmp/ntfy_topic /tmp/anthropic_api_key /tmp/eero_token /opt/security-scanner/config/
     ```
   - *Create new:*
     ```bash
     echo "home-scan-$(openssl rand -hex 12)" | sudo tee /opt/security-scanner/config/ntfy_topic
     sudo sh -c 'cat > /opt/security-scanner/config/anthropic_api_key'   # paste key, Enter, Ctrl-D
     ```
     Subscribe to the topic in the ntfy phone app (tap +, paste the name).
   - Then lock them down: `sudo chown root:root /opt/security-scanner/config/* && sudo chmod 600 /opt/security-scanner/config/*`

7. **Build and test** (from `~/security-scanner`):
   ```bash
   docker compose build
   docker compose run --rm scanner eero-login    # skip if you copied eero_token; Eero texts/emails a code
   docker compose run --rm scanner test-notify   # your phone should buzz
   docker compose run --rm scanner test-triage   # prints Claude's take on a made-up finding
   ```

8. **Start it:**
   ```bash
   docker compose up -d
   docker compose logs -f     # the first deep scan takes roughly 15-40 minutes
   ```
   When it finishes you get a "baseline created" notification. From then on it runs on its own and
   restarts after reboots.

9. **Check the whole alert path** once the baseline exists:
   ```bash
   docker compose run --rm scanner test-alert    # sends a "[TEST]" alert written by Claude
   docker compose run --rm scanner status
   ```

## Day to day

```bash
docker compose run --rm scanner status          # baseline age, pending findings
docker compose run --rm scanner accept          # "that change is fine": fold the latest scan into the baseline
docker compose run --rm scanner accept --replace  # rebuild the baseline from the last deep scan
docker compose run --rm scanner run quick --dry-run   # scan now, print instead of notifying
docker compose logs --tail 100
git pull && docker compose up -d --build        # update
```

Each run's raw nmap XML, snapshot, findings and triage are kept in `/opt/security-scanner/data/runs/`
for 60 days.

## Testing on the Mac

The Mac uses Colima (`colima start`). A `.env` file in the repo (gitignored) points the volumes at
local config and data folders (`SCANNER_CONFIG_DIR`, `SCANNER_DATA_DIR`). Colima's VM sits behind NAT, so
arp-scan can't see the LAN there; the scan falls back to Eero's device list for targets. Scans are
also much slower over Wi-Fi through the VM, so use `--limit`:

```bash
docker compose run --rm -T scanner run quick --limit 5 --dry-run
```

Unit tests:

```bash
docker run --rm -v "$PWD/tests:/app/tests:ro" -e SCANNER_DATA=/tmp/d --entrypoint sh home-security-scanner -c "pip install -q pytest && python -m pytest -q -p no:cacheprovider tests"
```

## Changing it

- Alert rules: `scanner/diff.py` (`RISKY_PORTS`, which Eero settings count as regressions).
- Claude's instructions and output format: `scanner/triage.py`. The model is set in `config.toml` (default `claude-opus-5-5`, effort `low`), with Anthropic's server-side fallback turned on in case a request is declined.
- Scan intensity: the nmap arguments at the top of `scanner/netscan.py`.
