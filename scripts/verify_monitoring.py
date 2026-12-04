#!/usr/bin/env python3
"""Read-only checks of OpenObserve auth and streams; never print credentials."""
import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


def settings(path=Path('.env')):
    if not path.is_file():
        raise RuntimeError('Missing .env: run bash scripts/start.sh')
    pairs = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            pairs[key] = value
    return pairs


def inspect(cfg):
    base = 'http://127.0.0.1:' + cfg.get('LAB_O2_PORT', '5080')
    login = cfg['ZO_ROOT_USER_EMAIL'] + ':' + cfg['ZO_ROOT_USER_PASSWORD']
    token = base64.b64encode(login.encode()).decode()
    req = urllib.request.Request(
        base + '/api/default/streams?type=logs',
        headers={'Authorization': 'Basic ' + token},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            print('FAIL: OpenObserve rejected .env credentials (HTTP %s).' % exc.code)
            print('Existing OpenObserve accounts are stored in openobserve-data;')
            print('editing .env does not reset the existing dashboard password.')
            return 2
        print('FAIL: OpenObserve API error HTTP %s.' % exc.code)
        return 2
    except urllib.error.URLError as exc:
        print('FAIL: Cannot reach OpenObserve on ' + base + ' (' + str(exc.reason) + ')')
        return 2
    print('PASS: OpenObserve API accepts the account in .env.')
    streams = sorted(s.get('name', '?') for s in result.get('list', []))
    print('Log streams: ' + (', '.join(streams) if streams else '(none yet)'))
    if not {'http_traffic', 'waf_events'}.issubset(streams):
        print('INFO: Missing streams. Run bash scripts/check.sh, then check Vector logs.')
        return 1
    return 0


if __name__ == '__main__':
    try:
        sys.exit(inspect(settings()))
    except (KeyError, ValueError, json.JSONDecodeError) as e:
        print('FAIL: Invalid .env or OpenObserve response: %s' % e)
        sys.exit(2)
