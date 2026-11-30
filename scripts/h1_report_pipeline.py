#!/usr/bin/env python3
"""HackerOne disclosed-report harvest → vuln-class classify → skill-gap pipeline.

Adapted from elementalsouls/Claude-BugHunter research/reports (MIT/CC-BY-4.0).
Keyless public GraphQL only. Resumable, rate-limited, personal-research scale.

  python3 scripts/h1_report_pipeline.py harvest --sort votes --limit 100 \
      --raw-out raw_reports.jsonl
  python3 scripts/h1_report_pipeline.py gaps --raw raw_reports.jsonl \
      --skills-dir ../skills --gaps-out gaps.md

Raw reports are intelligence for curation; nothing here writes skill content.
"""

import argparse
import base64
import json
import re
import sys
import time
import urllib.request

GRAPHQL_URL = "https://hackerone.com/graphql"
HEADERS = {"Content-Type": "application/json",
           "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"}
PAGE = 50

REPORT_FIELDS = """... on HacktivityDocument {
  id severity_rating total_awarded_amount currency cwe cve_ids votes
  disclosed_at
  team { handle name } reporter { username }
  report { _id title url }
}"""

# vuln-class → hunt-* skill, ordered most-specific first.
CLASS_MAP = [
    (r"ssrf|server[- ]side request forgery", "hunt-ssrf"),
    (r"idor|bola|insecure direct object|越权|broken object", "hunt-idor"),
    (r"\bxss\b|cross[- ]site script", "hunt-xss"),
    (r"\bsqli\b|sql injection|sql注入", "hunt-sqli"),
    (r"\bxxe\b|xml external", "hunt-xxe"),
    (r"ssti|template injection|模板注入", "hunt-ssti"),
    (r"request smuggling|http desync|cl\.te|te\.cl", "hunt-http-smuggling"),
    (r"deserialization|unserialize|shiro|ysoserial|jndi", "hunt-deserialization"),
    (r"jwt|json web token", "hunt-jwt-crypto"),
    (r"oauth|oidc|redirect_uri", "hunt-oauth"),
    (r"saml", "hunt-saml"),
    (r"file upload|upload.*(bypass|vuln)|webshell", "hunt-file-upload"),
    (r"open redirect|url redirect", "hunt-open-redirect"),
    (r"cors", "hunt-cors"),
    (r"csrf|cross[- ]site request forgery", "hunt-csrf"),
    (r"race condition|toctou|竞态", "hunt-race-condition"),
    (r"host header|x-forwarded-host|password reset poison", "hunt-host-header"),
    (r"cache (poison|deception)", "hunt-cache-poison"),
    (r"graphql", "hunt-graphql"),
    (r"websocket|cswsh", "hunt-websocket"),
    (r"mfa|2fa|two[- ]factor|otp bypass", "hunt-mfa-bypass"),
    (r"auth bypass|authentication bypass|未授权", "hunt-auth-bypass"),
    (r"account takeover|ato|账户接管", "hunt-ato"),
    (r"business logic|业务逻辑", "hunt-business-logic"),
    (r"\.git|source.{0,4}leak|exposed .env|actuator|信息泄[漏露]", "hunt-source-leak"),
    (r"subdomain takeover|子域接管", "hunt-subdomain"),
    (r"postmessage|prototype pollution|dom clobber", "hunt-dom"),
    (r"nosql|mongo", "hunt-nosqli"),
    (r"\brce\b|remote code execution|远程代码执行|command injection|命令注入", "hunt-rce"),
    (r"crlf|header injection", "hunt-host-header"),
]

CWE_MAP = {
    "CWE-918": "hunt-ssrf", "CWE-639": "hunt-idor", "CWE-284": "hunt-auth-bypass",
    "CWE-79": "hunt-xss", "CWE-89": "hunt-sqli", "CWE-611": "hunt-xxe",
    "CWE-94": "hunt-ssti", "CWE-502": "hunt-deserialization", "CWE-352": "hunt-csrf",
    "CWE-362": "hunt-race-condition", "CWE-346": "hunt-cors", "CWE-287": "hunt-auth-bypass",
    "CWE-306": "hunt-auth-bypass", "CWE-308": "hunt-mfa-bypass", "CWE-78": "hunt-rce",
    "CWE-77": "hunt-rce", "CWE-22": "hunt-file-upload", "CWE-23": "hunt-file-upload",
    "CWE-601": "hunt-open-redirect", "CWE-200": "hunt-source-leak",
    "CWE-444": "hunt-http-smuggling", "CWE-113": "hunt-host-header",
    "CWE-943": "hunt-nosqli", "CWE-840": "hunt-business-logic",
}


def graphql(query):
    req = urllib.request.Request(
        GRAPHQL_URL, data=json.dumps({"query": query}).encode(),
        headers=HEADERS, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if data.get("errors"):
        raise RuntimeError("GraphQL: " + "; ".join(e["message"] for e in data["errors"]))
    return data.get("data") or {}


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def cursor(n):
    return base64.b64encode(str(n).encode()).decode()


def cmd_harvest(args):
    terms = []
    if args.query:
        terms.append(f"({args.query})")
    if args.program:
        terms.append(f"team_handle:{args.program}")
    qstr = esc(" AND ".join(terms) if terms else "true")
    sort = "latest_disclosed_at" if args.sort == "latest" else \
        "popular" if args.sort == "votes" else "total_awarded_amount"
    seen = set()
    if args.append:
        try:
            for line in open(args.raw_out):
                seen.add(json.loads(line).get("report_id"))
        except FileNotFoundError:
            pass
    out = open(args.raw_out, "a" if args.append else "w", encoding="utf-8")
    got = offset = 0
    while got < args.limit:
        n = min(PAGE, args.limit - got)
        q = (f'{{ search(index: CompleteHacktivityReportIndex, '
             f'query_string: "{qstr}", first: {n}, after: "{cursor(offset)}") '
             f'{{ total_count nodes {{ {REPORT_FIELDS} }} }} }}')
        nodes = (graphql(q).get("search") or {}).get("nodes") or []
        if not nodes:
            break
        for node in nodes:
            rep = node.get("report") or {}
            rid = rep.get("_id")
            if not rid or rid in seen:
                continue
            seen.add(rid)
            out.write(json.dumps({
                "report_id": rid, "title": rep.get("title"), "url": rep.get("url"),
                "program": (node.get("team") or {}).get("handle"),
                "severity": (node.get("severity_rating") or "").lower(),
                "cwe": node.get("cwe"), "cve_ids": node.get("cve_ids") or [],
                "bounty": node.get("total_awarded_amount"),
                "votes": node.get("votes") or 0,
                "disclosed_at": node.get("disclosed_at"),
            }, ensure_ascii=False) + "\n")
            got += 1
            if got >= args.limit:
                break
        offset += len(nodes)
        if len(nodes) < n:
            break
        time.sleep(args.sleep)
    out.close()
    print(f"harvested {got} reports -> {args.raw_out}")


def classify(rec):
    cwe = (rec.get("cwe") or "").strip()
    if cwe in CWE_MAP:
        return CWE_MAP[cwe]
    text = (rec.get("title") or "").lower()
    for pat, skill in CLASS_MAP:
        if re.search(pat, text, re.I):
            return skill
    return None


def cmd_classify(args):
    n = classified = 0
    out = open(args.out, "w", encoding="utf-8")
    for line in open(args.raw):
        rec = json.loads(line)
        n += 1
        skill = classify(rec)
        if skill:
            classified += 1
        rec["mapped_skill"] = skill
        out.write(json.dumps(rec, ensure_ascii=False) + "\n")
    out.close()
    print(f"classified {classified}/{n}")


def cmd_gaps(args):
    have = set()
    try:
        import os
        for e in os.listdir(args.skills_dir):
            have.add(e)
    except OSError:
        pass
    counts = {}
    uncovered = []
    for line in open(args.raw):
        rec = json.loads(line)
        skill = rec.get("mapped_skill") or classify(rec)
        if skill and skill in have:
            counts[skill] = counts.get(skill, 0) + 1
        elif skill:
            uncovered.append(rec)
        else:
            counts["<unmapped>"] = counts.get("<unmapped>", 0) + 1
    with open(args.gaps_out, "w", encoding="utf-8") as f:
        f.write("# Skill coverage gaps from disclosed reports\n\n")
        f.write("## Covered skills (report hits)\n")
        for s, c in sorted(counts.items(), key=lambda kv: -kv[1]):
            f.write(f"- {s}: {c}\n")
        f.write("\n## Reports mapping to MISSING skills (curation candidates)\n")
        for rec in uncovered:
            f.write(f"- [{rec.get('title')}]({rec.get('url')}) "
                    f"→ {rec.get('mapped_skill')} (program={rec.get('program')}, "
                    f"cwe={rec.get('cwe')}, votes={rec.get('votes')})\n")
    print(f"gaps -> {args.gaps_out}  covered={sum(v for k,v in counts.items() if k!='<unmapped>')} "
          f"uncovered={len(uncovered)} unmapped={counts.get('<unmapped>',0)}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("harvest")
    h.add_argument("--query", default="")
    h.add_argument("--program", default="")
    h.add_argument("--sort", default="votes", choices=["votes", "bounty", "latest"])
    h.add_argument("--limit", type=int, default=100)
    h.add_argument("--sleep", type=float, default=1.5)
    h.add_argument("--raw-out", default="raw_reports.jsonl")
    h.add_argument("--append", action="store_true")
    h.set_defaults(fn=cmd_harvest)
    c = sub.add_parser("classify")
    c.add_argument("--raw", default="raw_reports.jsonl")
    c.add_argument("--out", default="classified_reports.jsonl")
    c.set_defaults(fn=cmd_classify)
    g = sub.add_parser("gaps")
    g.add_argument("--raw", default="classified_reports.jsonl")
    g.add_argument("--skills-dir", default="skills")
    g.add_argument("--gaps-out", default="gaps.md")
    g.set_defaults(fn=cmd_gaps)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
