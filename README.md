# honeypot-threat-intel

Automated reporting pipeline that turns a [T-Pot](https://github.com/telekom-security/tpotce) honeypot into a 24/7 contributor to global threat-intelligence feeds. Captured malware samples, malware URLs, and attacker login attempts are pulled from the sensor and submitted — hands-off, deduplicated, and survivable across the honeypot's daily reset.

I built this to do something useful with the attacks my honeypot sees every day instead of letting them sit in a log. It currently feeds **four** platforms:

| Platform | What gets reported | Trigger |
|---|---|---|
| **MalwareBazaar** (abuse.ch) | captured binary samples (ELF/PE) | new sample seen |
| **URLhaus** (abuse.ch) | malware payload-delivery URLs | new download URL seen |
| **ThreatFox** (abuse.ch) | C2 IOCs | manual, with family label |
| **SANS DShield / ISC** | every login attempt (IP, user, pass) | hourly |

## How it works

```
T-Pot honeypot VM ──(SSH + Elasticsearch query)──> reporter (host)
                                                        │
                          ┌─────────────────────────────┼───────────────────────────┐
                          ▼                             ▼                             ▼
                   MalwareBazaar                     URLhaus                    SANS DShield
                  (binary samples)             (malware URLs)              (login attempts)
```

- **Decoupled by design.** T-Pot bakes its honeypot config into the container image and wipes it on a daily `docker compose down -v`, so the native plugins can't be persisted cleanly. Instead the reporters run on the **host**, query the sensor's Elasticsearch over SSH, and submit from there. The whole thing survives the daily reset because it doesn't touch the honeypot's internals.
- **Credentials stay off the exposed box.** API keys live in `~/.config/` on the host (mode `600`), never on the internet-facing honeypot.
- **Idempotent + deduplicated.** Reported sample hashes, URLs, and a submission-timestamp watermark are tracked in state files so nothing is ever sent twice — even across restarts.
- **Conservative on purpose.** High-confidence IOCs (binary samples, payload URLs) are auto-submitted; ambiguous ones are queued for human review rather than blindly fired at the feeds. Mislabeled junk is how you get an API key flagged.

## Components

| File | What it does |
|---|---|
| `report-samples.sh` | finds new ELF/PE binaries in the honeypot, verifies them, uploads to MalwareBazaar, auto-submits payload URLs to URLhaus |
| `report-dshield.py` | pulls cowrie login attempts from Elasticsearch and submits them to SANS DShield (replicates cowrie's ISC-HMAC-SHA256 auth format) |
| `honeypot-report.service` / `.timer` | systemd units to run both reporters hourly |

## Setup

1. Copy `config.example.env` to `config.env` and set your honeypot host, SSH details, and paths.
2. Put your abuse.ch Auth-Key in `~/.config/abuse-ch/auth-key` and your DShield `userid` / `authkey` in `~/.config/dshield/` (all `chmod 600`).
3. Install the systemd timer:
   ```bash
   sudo cp honeypot-report.{service,timer} /etc/systemd/system/
   sudo systemctl enable --now honeypot-report.timer
   ```

> **Note:** this is a sanitized portfolio copy. Hosts, IPs, and paths are placeholders — set them in `config.env`. No keys or internal addresses are included.

## What I learned building it

- Replicating an HMAC-signed submission API (DShield's `ISC-HMAC-SHA256`) by reading the reference implementation
- Querying Elasticsearch via its REST API and shaping the results into a submission batch
- Designing for an environment that actively resets itself, by decoupling instead of patching
- Watermark/dedup logic so an hourly job is safe to run repeatedly without double-reporting

## License

MIT
