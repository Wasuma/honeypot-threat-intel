#!/usr/bin/env python3
"""
Honeypot -> SANS DShield submitter.

Pulls cowrie login attempts from the honeypot's Elasticsearch and POSTs them to
the DShield submit API, replicating cowrie's ISC-HMAC-SHA256 auth format. Runs
from the host so it survives T-Pot's daily container reset. Watermarked so the
same attempt is never submitted twice.

Config is read from config.env (see config.example.env). Credentials live in
~/.config/dshield/{userid,authkey} (chmod 600) and are never stored in this repo.
"""
import base64, hashlib, hmac, json, os, subprocess, sys, urllib.request
from datetime import datetime, timezone


def load_config():
    cfg, path = {}, os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.env")
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = os.path.expandvars(v.strip().strip('"'))
    return cfg


CFG = load_config()
BASE = CFG["BASE"]
LOG = f"{BASE}/report-dshield.log"
STATE = f"{BASE}/.dshield_last"
USERID = open(CFG["DSHIELD_USERID_FILE"]).read().strip()
AUTHKEY = open(CFG["DSHIELD_AUTHKEY_FILE"]).read().strip()

SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=15",
       "-i", CFG["SSH_KEY"], "-p", CFG["SSH_PORT"], f'{CFG["SSH_USER"]}@{CFG["HONEYPOT_HOST"]}']
ES = CFG["ES_URL"]
SUBMIT_URL = "https://www.dshield.org/submitapi/"
VERSION = 20260506
MAX_BATCH, CHUNK = 10000, 1000


def now(): return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
def logln(m):
    with open(LOG, "a") as f: f.write(f"[{now()}] {m}\n")


def es_search(query):
    b64 = base64.b64encode(json.dumps(query).encode()).decode()
    cmd = f"echo {b64} | base64 -d | curl -s --max-time 30 '{ES}/logstash-*/_search' -H 'Content-Type: application/json' --data-binary @-"
    return json.loads(subprocess.run(SSH + [cmd], capture_output=True, timeout=60).stdout)


def to_epoch(iso):
    iso = iso.replace("Z", "+00:00")
    try:
        return int(datetime.fromisoformat(iso).timestamp())
    except ValueError:
        return int(datetime.fromisoformat(iso.split(".")[0] + "+00:00").timestamp())


def auth_header():
    nonce = base64.b64encode(os.urandom(8)).decode("ascii")
    digest = hmac.new((nonce + str(USERID)).encode(), msg=AUTHKEY.encode(), digestmod=hashlib.sha256).digest()
    return f"ISC-HMAC-SHA256 Credentials={base64.b64encode(digest).decode()} Userid={USERID} Nonce={nonce}"


def submit(batch):
    auth = auth_header()
    payload = json.dumps({"type": "cowrie", "logs": batch, "authheader": auth}).encode()
    req = urllib.request.Request(SUBMIT_URL, data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", f"Cowrie-{VERSION}")
    req.add_header("X-ISC-Authorization", auth)
    req.add_header("X-ISC-LogType", "cowrie")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            ok = 200 <= r.status < 300
            logln(f"{'submitted' if ok else 'ERROR'} {len(batch)} -> {r.status} {r.read().decode(errors='replace')[:200]}")
            return ok
    except Exception as e:
        logln(f"submit failed: {e}"); return False


def main():
    if subprocess.run(SSH + ["true"], capture_output=True).returncode != 0:
        logln("honeypot unreachable, skipping"); return
    since = open(STATE).read().strip() if os.path.exists(STATE) else "now-2h"
    res = es_search({
        "size": MAX_BATCH,
        "_source": ["src_ip", "username", "password", "timestamp", "@timestamp", "input"],
        "query": {"bool": {"filter": [
            {"terms": {"eventid": ["cowrie.login.success", "cowrie.login.failed"]}},
            {"range": {"@timestamp": {"gt": since}}}]}},
        "sort": [{"@timestamp": "asc"}]})
    hits = res.get("hits", {}).get("hits", [])
    if not hits:
        logln(f"no new attempts since {since}"); return

    batch, newest = [], since
    for h in hits:
        s = h["_source"]
        if not s.get("src_ip"): continue
        batch.append({"timestamp": to_epoch(s.get("timestamp", s.get("@timestamp"))),
                      "source_ip": s["src_ip"], "user": s.get("username", ""),
                      "password": s.get("password", ""), "lastcommand": s.get("input", ""),
                      "hassh": "", "banner": ""})
        newest = s.get("@timestamp", newest)

    for i in range(0, len(batch), CHUNK):
        if not submit(batch[i:i + CHUNK]):
            logln(f"run incomplete: watermark held at {since}"); return
    with open(STATE, "w") as f: f.write(newest)
    logln(f"run done: {len(batch)} attempts, watermark -> {newest}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        logln(f"FATAL {e}"); sys.exit(1)
