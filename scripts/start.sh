#!/usr/bin/env bash
set -euo pipefail
usage() { echo "Usage: bash scripts/start.sh [--no-check]"; }
RUN_CHECK=1
if [[ $# -gt 1 ]]; then usage >&2; exit 2; fi
if [[ $# -eq 1 ]]; then
  case "$1" in
    --no-check) RUN_CHECK=0 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
fi
cd "$(dirname "$0")/.."

command -v docker >/dev/null || { echo "Docker is required." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required for first setup." >&2; exit 1; }

if [[ ! -f .env ]]; then
  python3 - <<'PY2'
from pathlib import Path
import secrets
# Guarantee all password classes required by OpenObserve (without Compose $-expansion).
password = 'Aa1!' + secrets.token_hex(24)
Path('.env').write_text(
    '# Local lab settings. Never commit this file.\n'
    'LAB_BIND_IP=127.0.0.1\nLAB_HTTP_PORT=80\nLAB_O2_PORT=5080\n'
    'ZO_ROOT_USER_EMAIL=lab@example.test\n'
    f'ZO_ROOT_USER_PASSWORD={password}\n', encoding='utf-8')
Path('.env').chmod(0o600)
PY2
  echo "Created .env with a random local dashboard password."
fi

# Fail early if an existing .env contains a password OpenObserve will reject.
python3 - <<'PY_PASS_CHECK'
from pathlib import Path
import re
lines = Path('.env').read_text(encoding='utf-8').splitlines()
values = dict(line.split('=', 1) for line in lines if '=' in line and not line.lstrip().startswith('#'))
pw = values.get('ZO_ROOT_USER_PASSWORD', '')
if pw.startswith(('REPLACE_', 'CHANGE_ME')) or not (8 <= len(pw) <= 128 and re.search(r'[a-z]', pw) and
        re.search(r'[A-Z]', pw) and re.search(r'[0-9]', pw) and
        re.search(r'[^A-Za-z0-9]', pw)):
    raise SystemExit('Invalid ZO_ROOT_USER_PASSWORD in .env: use 8-128 chars, upper/lowercase, digit and special character. Edit .env before starting.')
PY_PASS_CHECK

mkdir -p runtime/nginx runtime/waf runtime/normalized
# Lab only: Nginx and ModSecurity containers use different service UIDs.
# Port binding is localhost-only and the runtime tree is ignored by Git.
chmod 0777 runtime/nginx runtime/waf runtime/normalized

DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
  if sudo docker info >/dev/null 2>&1; then DOCKER=(sudo docker)
  else echo "Docker daemon is not available." >&2; exit 1
  fi
fi
"${DOCKER[@]}" compose config -q
# Existing bind-mounted config changes require a new process to load them.
# A fresh install needs only one Compose up; an existing installation also
# recreates the three services whose live configuration can change.
existing_waf=$("${DOCKER[@]}" compose ps --all -q waf 2>/dev/null || true)
"${DOCKER[@]}" compose up -d
if [[ -n "$existing_waf" ]]; then
  "${DOCKER[@]}" compose up -d --no-deps --force-recreate waf nginx vector
fi
"${DOCKER[@]}" compose ps

port=$(sed -n 's/^LAB_HTTP_PORT=//p' .env | tail -n1)
monitor_port=$(sed -n 's/^LAB_O2_PORT=//p' .env | tail -n1)
echo
route_port=""
if [[ -n "$port" && "$port" != "80" ]]; then route_port=":$port"; fi
echo "App (direct):    http://juicyshop.test${route_port}"
echo "App (protected): http://securejuicyshop.test${route_port}"
echo "Mini SIEM:       http://siem.test${route_port}"
echo "Monitoring API:  http://127.0.0.1:${monitor_port:-5080}"
echo "Dashboard user:  $(sed -n 's/^ZO_ROOT_USER_EMAIL=//p' .env | tail -n1)"
echo 'Dashboard password: see ZO_ROOT_USER_PASSWORD in .env'
echo 'Add "127.0.0.1 juicyshop.test securejuicyshop.test siem.test" to /etc/hosts.'
if [[ "$RUN_CHECK" == 1 ]]; then
  echo 'Running local end-to-end smoke test...'
  bash scripts/check.sh
else
  echo 'Smoke test skipped. Run: bash scripts/check.sh'
fi
