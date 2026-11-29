#!/usr/bin/env python3
import json, os, sys, time

if len(sys.argv) != 2:
    print(json.dumps({"error": "usage: ipc_probe.py <named-pipe-or-socket-path>"}))
    raise SystemExit(2)
target = sys.argv[1]
obs = {"target": target, "exists": os.path.exists(target), "checked_at": int(time.time()), "note": "presence only; protocol/content requires observed evidence"}
print(json.dumps(obs, indent=2))
