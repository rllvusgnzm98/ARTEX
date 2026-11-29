#!/usr/bin/env python3
"""Extract eval scenarios and coverage-dimension candidates from instruction
cybersecurity datasets (oi-uae/cyber-security parquet format or Vyber07-style
JSON/JSONL). The dataset itself is gated on Hugging Face — download it locally
first, then point this script at the files.

Outputs (JSONL, one record per line):
  --eval-out    flat scenario records consumed by agent/coverage_eval.go
                (ARTEX_EVAL_DATASET=<file> go test ./agent)
  --dims-out    candidate coverage dimensions mined from record text, for
                human review before merging into agent/coverage_templates.go

Usage:
  python3 scripts/cybersec_extract.py INPUT [INPUT ...] \
      --eval-out eval_scenarios.jsonl --dims-out dim_candidates.jsonl

  INPUT may be .parquet files/dirs (needs pandas+pyarrow) or .json/.jsonl.
  Filtering: --task-types and --domains keep only high-signal slices by
  default (the CVE QA boilerplate dominates these corpora).
"""

import argparse
import glob
import json
import os
import re
import sys

HIGH_SIGNAL_TASKS = {
    "scenario_qa", "playbook_qa", "causal_reasoning", "reference_qa",
    "incident_qa", "community_qa", "vuln_fix", "cve_qa",
}
DEFAULT_DOMAINS = {
    "web-security", "red-team", "penetration-testing", "vapt",
    "offensive-security", "network-security", "api-security",
    "iot-openthread-security", "identity-access-management",
    "digital-forensics", "labs-scenarios",
}
TECH_RE = re.compile(
    r"\b(sqli|sql injection|xss|csrf|xxe|ssrf|ssti|request smuggling|"
    r"deserialization|jwt|oauth|graphql|idor|race condition|nosql|"
    r"kerberoast|as-?rep|dcsync|delegation|gpo|adcs|ntlm|smb|kerberos|"
    r"ldap|phishing|osint|privesc|lateral movement|persistence|"
    r"firmware|fuzzing|sandbox|yara|sigma)\b", re.I)


def iter_json_records(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read().strip()
    if not text:
        return
    if path.endswith(".jsonl") or text.startswith("{"):
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return
        if isinstance(data, list):
            yield from data
        elif isinstance(data, dict):
            yield data


def normalize(rec):
    """Return (domain, task_type, text) or None."""
    meta = rec.get("metadata") or {}
    domain = meta.get("domain") or rec.get("domain") or ""
    task = meta.get("task_type") or rec.get("task_type") or ""
    text = ""
    msgs = rec.get("messages")
    if msgs is not None and not isinstance(msgs, str):
        parts = [m.get("content", "") for m in msgs
                 if isinstance(m, dict) and m.get("role") in ("user", "human")]
        text = "\n".join(parts)
    elif "conversations" in rec:
        parts = [c.get("value", "") for c in rec["conversations"]
                 if c.get("from") in ("human", "user")]
        text = "\n".join(parts)
    else:
        text = rec.get("text") or rec.get("Instruction") or rec.get("input") or ""
    if not text.strip():
        return None
    return domain, task, text


def expand_inputs(inputs):
    files = []
    for p in inputs:
        if os.path.isdir(p):
            files.extend(glob.glob(os.path.join(p, "**", "*.parquet"), recursive=True))
            files.extend(glob.glob(os.path.join(p, "**", "*.json*"), recursive=True))
        else:
            files.append(p)
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+", help="dataset files or directories")
    ap.add_argument("--eval-out", default="eval_scenarios.jsonl")
    ap.add_argument("--dims-out", default="dim_candidates.jsonl")
    ap.add_argument("--task-types", default="",
                    help="comma list; default keeps high-signal task types")
    ap.add_argument("--domains", default="",
                    help="comma list; default keeps offensive-adjacent domains")
    ap.add_argument("--max-records", type=int, default=0,
                    help="cap emitted eval records (0 = all)")
    args = ap.parse_args()

    keep_tasks = {t.strip() for t in args.task_types.split(",") if t.strip()} or HIGH_SIGNAL_TASKS
    keep_domains = {d.strip() for d in args.domains.split(",") if d.strip()} or DEFAULT_DOMAINS

    files = expand_inputs(args.inputs)
    if not files:
        sys.exit("no input files found")

    n_in = n_eval = 0
    dim_counts = {}
    with open(args.eval_out, "w", encoding="utf-8") as fe:
        for path in sorted(files):
            if path.endswith(".parquet"):
                try:
                    import pandas as pd
                except ImportError:
                    sys.exit("pandas+pyarrow required for parquet inputs")
                try:
                    df = pd.read_parquet(path)
                except Exception as e:
                    print(f"skip {path}: {e}", file=sys.stderr)
                    continue
                records = df.to_dict("records")
            else:
                records = list(iter_json_records(path))
            for i, rec in enumerate(records):
                n_in += 1
                norm = normalize(rec)
                if not norm:
                    continue
                domain, task, text = norm
                if task and task not in keep_tasks:
                    continue
                if domain and domain not in keep_domains:
                    continue
                if args.max_records and n_eval >= args.max_records:
                    break
                fe.write(json.dumps({
                    "id": f"{os.path.basename(path)}:{i}",
                    "domain": domain,
                    "task_type": task,
                    "text": text[:8000],
                }, ensure_ascii=False) + "\n")
                n_eval += 1
                for m in TECH_RE.finditer(text):
                    term = m.group(0).lower().replace(" ", "_").replace("-", "_")
                    dim_counts.setdefault((domain or "unknown", term), 0)
                    dim_counts[(domain or "unknown", term)] += 1

    with open(args.dims_out, "w", encoding="utf-8") as fd:
        for (domain, term), cnt in sorted(dim_counts.items(), key=lambda kv: -kv[1]):
            if cnt < 3:
                continue
            fd.write(json.dumps({"domain": domain, "term": term, "count": cnt},
                                ensure_ascii=False) + "\n")

    print(f"inputs={len(files)} scanned={n_in} eval_records={n_eval} "
          f"dim_terms={len(dim_counts)}")
    print(f"wrote {args.eval_out} and {args.dims_out}")
    print("note: review dims-out by hand before merging terms into "
          "agent/coverage_templates.go")


if __name__ == "__main__":
    main()
