#!/usr/bin/env python3
import json, math, os, re, sys

if len(sys.argv) != 2 or not os.path.isfile(sys.argv[1]):
    print(json.dumps({"error": "usage: memory_triage.py <dump>"}))
    raise SystemExit(2)
path, data = sys.argv[1], open(sys.argv[1], "rb").read()
strings = re.findall(rb"[ -~]{8,}", data[:8 * 1024 * 1024])
interesting = [s.decode("utf-8", "ignore") for s in strings if re.search(rb"(?i)(flag|key|token|secret|password|pipe|aes|rsa|config)", s)][:200]
entropy = 0.0
if data:
    from collections import Counter
    c = Counter(data[:1024 * 1024]); n = sum(c.values())
    entropy = -sum((v / n) * math.log2(v / n) for v in c.values())
print(json.dumps({"path": os.path.abspath(path), "size": len(data), "sample_entropy": round(entropy, 3), "interesting_strings": interesting}, ensure_ascii=False, indent=2))
