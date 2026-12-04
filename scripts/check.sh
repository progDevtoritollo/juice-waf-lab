#!/usr/bin/env bash
# End-to-end smoke test for the local lab. Run after bash scripts/start.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo "Run bash scripts/start.sh first" >&2; exit 1; }
port=$(sed -n 's/^LAB_HTTP_PORT=//p' .env | tail -n1)
port=${port:-80}
base="http://127.0.0.1:${port}/"
tag="labcheck-$(date +%s)-$$"
echo "Test ID: $tag"

request() {
  local expected="$1" host="$2" mode="$3" status
  shift 3
  status=$(curl --max-time 15 -sS -o /dev/null -w '%{http_code}' \
    -H "Host: $host" "$@" "$base")
  echo "$mode: $host -> HTTP $status (expected $expected)"
  [[ "$status" == "$expected" ]] || return 1
}

request 200 juicyshop.test normal
request 200 securejuicyshop.test normal
# Wait for the monitoring API on a fresh installation.
health=000
for _ in $(seq 1 30); do
  health=$(curl --max-time 3 -s -o /dev/null -w '%{http_code}' \
      -H 'Host: siem.test' "http://127.0.0.1:${port}/healthz" || true)
  [[ "$health" == 200 ]] && break
  sleep 2
done
echo "mini-siem: siem.test/healthz -> HTTP $health (expected 200)"
[[ "$health" == '200' ]] || { echo 'Mini SIEM proxy is not ready.' >&2; exit 1; }
request 200 juicyshop.test suspicious-direct -G \
  --data-urlencode "lab_probe=$tag" \
  --data-urlencode 'foo=/etc/passwd' \
  --data-urlencode 'bar=/bin/sh'
request 403 securejuicyshop.test suspicious-protected -G \
  --data-urlencode "lab_probe=$tag" \
  --data-urlencode 'foo=/etc/passwd' \
  --data-urlencode 'bar=/bin/sh'

found=0
for _ in $(seq 1 20); do
  if grep -Fq "$tag" runtime/nginx/access.jsonl 2>/dev/null && \
     grep -Fq "$tag" runtime/normalized/events.jsonl 2>/dev/null; then
    found=1; break
  fi
  sleep 1
done
[[ "$found" == 1 ]] || { echo "Missing Nginx or WAF JSON event; inspect runtime/ and container logs." >&2; exit 1; }
echo 'OK: Nginx access log and normalized WAF log contain the test ID.'
python3 - "$tag" <<'PYTEST'
from pathlib import Path
import json, sys
needle = sys.argv[1]
matching = []
for line in Path('runtime/normalized/events.jsonl').open(encoding='utf-8'):
    if needle in line:
        matching.append(json.loads(line))
if not any(e.get('http_status') == 403 and
           e.get('is_interrupted') is True and e.get('rule_ids') for e in matching):
    sys.exit('FAIL: No confirmed 403 WAF interruption with rule IDs')
print('OK: WAF event shows interrupted=true, HTTP 403 and CRS rule IDs.')
PYTEST
python3 scripts/check_monitoring.py "$tag"
