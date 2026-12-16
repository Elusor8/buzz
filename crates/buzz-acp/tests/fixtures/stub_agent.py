"""Minimal ACP agent used by unverified-relay security tests.

Records every stdin JSON-RPC message. Replies to the handshake and to
session/prompt. When a prompt contains HOLD-TURN, waits until the hold
file disappears before answering, so an in-flight turn can be observed.
"""

import json
import os
import sys
import time

log_path = sys.argv[1]
hold_path = os.environ.get("STUB_HOLD_FILE", "")
session_ids = []


def log(obj):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(obj, separators=(",", ":")) + "\n")
        handle.flush()


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
    log({"dir": "out", "msg": obj})


for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        log({"dir": "in", "raw": line})
        continue
    log({"dir": "in", "msg": msg})
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send(
            {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": 2,
                    "agentCapabilities": {},
                    "agentInfo": {"name": "stub-agent", "version": "0"},
                },
            }
        )
    elif method == "session/new":
        session_id = f"session-{len(session_ids) + 1}"
        session_ids.append(session_id)
        send(
            {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"sessionId": session_id},
            }
        )
    elif method == "session/prompt":
        blob = json.dumps(msg.get("params", {}))
        if "HOLD-TURN" in blob and hold_path:
            while os.path.exists(hold_path):
                time.sleep(0.05)
        send(
            {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"stopReason": "end_turn"},
            }
        )
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
