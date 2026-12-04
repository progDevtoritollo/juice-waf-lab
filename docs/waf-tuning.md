# WAF tuning: Socket.IO polling false positive

## Evidence and decision

The exported OpenObserve dataset contains 50 events from November 9, 2026.
All have host `securejuicyshop.test`, method `POST`, path `/socket.io/`,
query parameters `EIO=4` and `transport=polling`, and status `403`.
All list CRS rules `920420,949110`.

- `920420` rejects a request Content-Type that is not on the allowed list.
- `949110` blocks when the incoming anomaly score reaches the limit.
- The export does not contain the actual Content-Type request header.

This pattern is consistent with a false positive on legitimate Engine.IO
long-polling traffic, but confirm with browser Developer Tools before using
this approach outside a local lab. WebSocket upgrade is a separate issue.

## Scope of the local exception

File: `waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`.

The rule removes only CRS rule `920420`, only for requests meeting **all**
conditions:

1. Host is `securejuicyshop.test`.
2. HTTP method is POST.
3. Path is exactly `/socket.io/`.
4. Query argument `EIO` equals `4`.
5. Query argument `transport` equals `polling`.

Other CRS rules and the final evaluation rule `949110` remain enabled.
A malicious request with a different signature may still be blocked.
The rule does not fix every type of WebSocket upgrade failure.

## Apply and verify

```bash
bash scripts/start.sh
sudo docker compose exec waf nginx -t
python3 scripts/check_socketio.py
bash scripts/check.sh
```

If `check_socketio.py` fails with 403, inspect recent `waf_events` data and
check the mounted rule file inside the WAF container. If the request is 400,
check Socket.IO protocol/session handling on the backend. If the browser
reports WebSocket refusal, compare WebSocket upgrade responses on both hosts.

**Note:** `scripts/start.sh` force-recreates WAF on every launch so the
mounted exclusion file is loaded. It preserves Compose volumes and JSONL logs.

## Defender workflow

1. Collect a full request sample and the CRS rule IDs, including Content-Type.
2. Reproduce on direct and protected routes.
3. Decide whether the activity is expected and legitimate.
4. Scope the smallest exclusion (host, path, method, protocol, rule ID).
5. Test normal traffic, SQLi/XSS protections, and the final score evaluation.
6. Document the exception, approver, date, reason, and rollback path.
7. Review after application or CRS upgrades.

Do not disable the rule engine for the entire path, remove `949110`, or raise
`ANOMALY_INBOUND` just to suppress this warning.
