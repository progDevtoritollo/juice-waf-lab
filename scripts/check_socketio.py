#!/usr/bin/env python3
"""Test normal Engine.IO HTTP polling through both local routes.

This does not test a WebSocket upgrade or vulnerability exploit.
"""
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]


def get_port():
    env = ROOT / '.env'
    if not env.is_file():
        raise RuntimeError('Missing .env. Run bash scripts/start.sh first.')
    values = dict(line.split('=', 1) for line in env.read_text().splitlines()
                  if '=' in line and not line.lstrip().startswith('#'))
    return values.get('LAB_HTTP_PORT', '80')


def parse_session(payload):
    """Return sid from an Engine.IO OPEN packet, or raise ValueError."""
    if not payload.startswith('0'):
        raise ValueError('Missing Engine.IO opening packet')
    try:
        packet = json.loads(payload[1:])
    except json.JSONDecodeError as exc:
        raise ValueError('Invalid Engine.IO opening JSON') from exc
    if not isinstance(packet, dict) or not isinstance(packet.get('sid'), str) or not packet['sid']:
        raise ValueError('Missing Engine.IO session ID')
    return packet['sid']


def http(host, method, path, data=None):
    cmd = ['curl', '--silent', '--show-error', '--max-time', '10',
           '--request', method, '--header', f'Host: {host}',
           '--write-out', '\n__HTTP_STATUS__%{http_code}',
           f'http://127.0.0.1:{get_port()}{path}']
    if data is not None:
        cmd += ['--header', 'Content-Type: text/plain;charset=UTF-8',
                '--data-binary', data]
    response = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if response.returncode != 0 or '__HTTP_STATUS__' not in response.stdout:
        raise RuntimeError(f'{host} request failed: {response.stderr.strip()}')
    payload, status = response.stdout.rsplit('\n__HTTP_STATUS__', 1)
    return int(status), payload


def main():
    for host in ('juicyshop.test', 'securejuicyshop.test'):
        status, body = http(host, 'GET', '/socket.io/?EIO=4&transport=polling')
        print(f'{host} polling GET: HTTP {status}')
        if status != 200:
            print('Engine.IO GET failed. Check Nginx and backend.', file=sys.stderr)
            return 1
        try:
            sid = parse_session(body)
        except ValueError as exc:
            print(f'Invalid Engine.IO session: {exc}', file=sys.stderr)
            return 1
        path = '/socket.io/?EIO=4&transport=polling&sid=' + quote(sid, safe='')
        status, body = http(host, 'POST', path, '40')
        print(f'{host} polling POST (text/plain): HTTP {status}')
        if status != 200:
            print(f'Polling POST failed: HTTP {status}; response={body[:160]!r}', file=sys.stderr)
            return 1
    print('PASS: normal polling GET and POST work through both routes.')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError) as exc:
        sys.exit(f'FAIL: {exc}')
