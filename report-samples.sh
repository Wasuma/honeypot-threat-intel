#!/usr/bin/env bash
# Honeypot -> abuse.ch reporter.
#   * new captured binaries (ELF/PE) -> MalwareBazaar
#   * malware download URLs           -> URLhaus
# Runs from the host, queries the honeypot over SSH, keeps keys off the
# internet-facing box. Idempotent: nothing is reported twice.
set -uo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/config.env"

SAMPLES="$BASE/samples"
STATE="$BASE/.reported_samples"      # sha256 of binaries already handled
URL_STATE="$BASE/.seen_urls"
PENDING="$BASE/pending-iocs.txt"     # URLs queued for manual review
LOG="$BASE/report-samples.log"
DL=/home/cowrie/cowrie/dl            # path inside the cowrie container

SSH=(ssh -o StrictHostKeyChecking=no -o ConnectTimeout=15 -i "$SSH_KEY" -p "$SSH_PORT" "$SSH_USER@$HONEYPOT_HOST")

mkdir -p "$SAMPLES"; touch "$STATE" "$URL_STATE" "$PENDING"
KEY=$(tr -d '[:space:]' < "$ABUSECH_KEY_FILE")

ts(){ date '+%Y-%m-%d %H:%M:%S'; }
log(){ echo "[$(ts)] $*" >> "$LOG"; }

"${SSH[@]}" true 2>/dev/null || { log "honeypot unreachable, skipping"; exit 0; }
log "=== run start ==="

urlhaus_submit(){
  python3 - "$1" "$KEY" <<'PY'
import sys, json, urllib.request
url, key = sys.argv[1], sys.argv[2]
body = json.dumps({"anonymous": 0, "Auth-Key": key,
                   "submission": [{"url": url, "threat": "malware_download",
                                   "tags": "honeypot,t-pot,cowrie"}]}).encode()
req = urllib.request.Request("https://urlhaus.abuse.ch/api/", data=body, method="POST")
req.add_header("Auth-Key", key); req.add_header("Content-Type", "application/json")
try:
    print(urllib.request.urlopen(req, timeout=30).read().decode(errors="replace").strip()[:200])
except Exception as e:
    print(f"ERR {e}")
PY
}

# --- 1) new binaries -> MalwareBazaar -------------------------------------
mapfile -t CANDS < <("${SSH[@]}" "sudo docker exec cowrie sh -c '
  for f in \$(find $DL -type f ! -name \"*redir*\" -size +0c 2>/dev/null); do
    m=\$(head -c4 \"\$f\" | od -An -tx1 | tr -d \" \")
    case \"\$m\" in 7f454c46*|4d5a*) echo \"\$(basename \$f)\";; esac
  done'" 2>>"$LOG")

new=0
for sha in "${CANDS[@]}"; do
  [[ "$sha" =~ ^[a-f0-9]{64}$ ]] || continue
  grep -qx "$sha" "$STATE" && continue
  dest="$SAMPLES/$sha"
  "${SSH[@]}" "sudo docker exec cowrie cat $DL/$sha" > "$dest" 2>>"$LOG"
  [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ] || { log "WARN hash mismatch $sha"; rm -f "$dest"; continue; }
  chmod 600 "$dest"
  resp=$(curl -s --max-time 60 -X POST https://mb-api.abuse.ch/api/v1/ \
    -H "Auth-Key: $KEY" -F 'json_data={"tags":["honeypot","t-pot","cowrie"]}' -F "file=@$dest")
  status=$(echo "$resp" | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("query_status","?"))
except: print("parse_error")' 2>/dev/null)
  case "$status" in
    ok|inserted|file_already_known|duplicate) echo "$sha" >> "$STATE"; new=$((new+1)); log "MB $sha -> $status";;
    *) log "MB $sha -> UNEXPECTED '$status' (retry next run)";;
  esac
done

# --- 2) malware download URLs -> URLhaus ----------------------------------
URLS=$("${SSH[@]}" "curl -s --max-time 20 '$ES_URL/logstash-*/_search' -H 'Content-Type: application/json' -d '{\"size\":200,\"_source\":[\"url\"],\"query\":{\"bool\":{\"filter\":[{\"term\":{\"eventid\":\"cowrie.session.file_download\"}},{\"exists\":{\"field\":\"url\"}},{\"range\":{\"@timestamp\":{\"gte\":\"now-3h\"}}}]}}}'" 2>>"$LOG" \
  | python3 -c 'import sys,json
try:
  for h in json.load(sys.stdin).get("hits",{}).get("hits",[]):
    u=h.get("_source",{}).get("url")
    if u: print(u)
except: pass' 2>/dev/null)

sent=0
while IFS= read -r u; do
  [ -z "$u" ] && continue
  case "$u" in http://*|https://*) ;; *) continue ;; esac
  grep -qxF "$u" "$URL_STATE" && continue
  resp=$(urlhaus_submit "$u")
  case "$resp" in
    inserted*|*already*|*duplicate*) echo "$u" >> "$URL_STATE"; sent=$((sent+1)); log "URLhaus $u -> $resp";;
    *) log "URLhaus $u -> '$resp' (retry next run)";;
  esac
done < <(printf '%s\n' "$URLS" | sort -u)

log "run done: $new sample(s) -> MalwareBazaar, $sent URL(s) -> URLhaus"
