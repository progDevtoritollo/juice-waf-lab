#!/usr/bin/env python3
"""Convert ModSecurity serial JSON audit records to one JSON object per line.

This simple local collector uses a checkpoint. On an unexpected crash, an event
can be replayed. OpenObserve may therefore contain a duplicate transaction_id.
"""
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

SOURCE = Path(os.environ.get("WAF_AUDIT_SOURCE", "/input/audit.json"))
DEST = Path(os.environ.get("WAF_EVENT_OUTPUT", "/output/events.jsonl"))
CHECKPOINT = Path(os.environ.get("WAF_CHECKPOINT", "/output/checkpoint.json"))
DECODER = json.JSONDecoder()
MAX_BUFFER = 16 * 1024 * 1024


def normalize(obj):
    if not isinstance(obj, dict):
        return None
    txn = obj.get("transaction")
    if not isinstance(txn, dict):
        return None
    request = txn.get("request") or {}
    response = txn.get("response") or {}
    messages = txn.get("messages") or []
    if not isinstance(request, dict):
        request = {}
    if not isinstance(response, dict):
        response = {}
    if not isinstance(messages, list):
        messages = []

    ids, summaries = [], []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        details = msg.get("details") or {}
        if isinstance(details, dict) and details.get("ruleId") is not None:
            ids.append(str(details["ruleId"]))
        if msg.get("message"):
            summaries.append(str(msg["message"])[:180])

    headers = request.get("headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    raw_status = response.get("http_code")
    try:
        status = int(raw_status)
    except (TypeError, ValueError):
        status = 0
    # ModSecurity can interrupt an HTTP transaction, e.g. with a deny action.
    interrupted = txn.get("is_interrupted") is True
    decision = "blocked" if interrupted else "observed"
    return {
        "integration": "juice_lab_waf",
        "event_type": "crs_match" if messages else "audit_transaction",
        "waf_decision": decision,
        "is_interrupted": interrupted,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "audit_timestamp": str(txn.get("time_stamp", "")),
        "transaction_id": str(txn.get("unique_id", "")),
        "host": str(request.get("hostname") or lower_headers.get("host", "")),
        "client_ip": str(txn.get("client_ip", "")),
        "forwarded_for": lower_headers.get("x-forwarded-for", ""),
        "request_id": lower_headers.get("x-request-id", ""),
        "method": str(request.get("method", "")),
        "uri": str(request.get("uri", ""))[:2048],
        "http_status": status,
        "rule_count": len(messages),
        "rule_ids": ",".join(ids)[:1024],
        "rule_messages": " | ".join(summaries)[:2048],
    }


def save_checkpoint(identity, position, pending):
    path = CHECKPOINT.with_suffix(".tmp")
    path.write_text(json.dumps({"source_identity": identity, "position": position,
                                "remaining": pending}), encoding="utf-8")
    path.replace(CHECKPOINT)


def run():
    DEST.parent.mkdir(parents=True, exist_ok=True)
    DEST.touch(exist_ok=True)
    position, remaining, identity = 0, "", None
    if CHECKPOINT.exists():
        try:
            state = json.loads(CHECKPOINT.read_text(encoding="utf-8"))
            position = int(state.get("position", 0))
            remaining = str(state.get("remaining", ""))
            identity = state.get("source_identity")
        except (OSError, ValueError, TypeError):
            print("Checkpoint error; starting from the beginning", flush=True)
            position, remaining, identity = 0, "", None
    while True:
        try:
            if not SOURCE.exists():
                time.sleep(1)
                continue
            stat = SOURCE.stat()
            current_id = f"{stat.st_dev}:{stat.st_ino}"
            if identity != current_id or stat.st_size < position:
                identity, position, remaining = current_id, 0, ""
            with SOURCE.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(position)
                chunk = fh.read()
                position = fh.tell()
            if chunk:
                remaining += chunk
                while True:
                    remaining = remaining.lstrip()
                    if not remaining:
                        break
                    try:
                        obj, used = DECODER.raw_decode(remaining)
                    except json.JSONDecodeError:
                        if len(remaining) > MAX_BUFFER:
                            print("Discarding oversized or invalid audit data", flush=True)
                            remaining = ""
                        break
                    remaining = remaining[used:]
                    event = normalize(obj)
                    if event:
                        with DEST.open("a", encoding="utf-8") as out:
                            out.write(json.dumps(event, ensure_ascii=True,
                                                 separators=(",", ":")) + "\n")
                        print(f"WAF event: {event['event_type']} / {event['http_status']} / {event['waf_decision']}",
                              flush=True)
            save_checkpoint(identity, position, remaining)
        except (OSError, ValueError) as exc:
            print(f"Normalizer warning: {exc}", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    run()
