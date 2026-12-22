#!/usr/bin/env python3
"""
jackpot_filter.py - drop catch-all / soft-404 noise from a breadth-first path sweep.

Input : httpx -json output of `httpx -l live -path data/jackpot-paths.txt -mc 200,401,403 -hash mmh3`
        plus the baseline httpx.json of the same hosts (root page hashes).
Logic : a hit is kept only if
          * its body hash differs from that host's root-page hash, AND
          * the same body hash is not returned for >=3 different paths on that host
            (SPA catch-all / custom 404 returning 200), AND
          * for 200s on "data" paths (.git/.env/.json/.yml/.sql/...) the content-type is not text/html.
        401/403 hits are kept and tagged as leads (auth-protected sensitive path).
Output: one line per surviving hit: "<status> <length> <content-type> <url>"

Usage: jackpot_filter.py sweep.json baseline.json > jackpot.txt
"""
import collections
import json
import re
import sys
from urllib.parse import urlsplit

DATA_PATH = re.compile(r"(\.git/|\.env|\.svn|\.hg|\.ds_store|\.json$|\.ya?ml$|\.sql$|\.zip$|\.lock$|\.xml$|"
                       r"\.npmrc|\.htpasswd|\.dockercfg|heapdump|/env$|/mappings$|jolokia|debug/vars|api/tags|v1/models)", re.I)


def load(path):
    out = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass
    return out


def bhash(r):
    h = r.get("hash") or {}
    return h.get("body_mmh3") or h.get("body_sha256") if isinstance(h, dict) else None


def hostkey(url):
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


sweep = load(sys.argv[1])
base = {hostkey(r.get("url", "")): bhash(r) for r in load(sys.argv[2]) if r.get("url")}

per_host = collections.Counter((hostkey(r.get("url", "")), bhash(r)) for r in sweep)
for r in sweep:
    url = r.get("url", "")
    hk, bh = hostkey(url), bhash(r)
    ct = (r.get("content_type") or "").lower()
    path = urlsplit(url).path
    if bh and bh == base.get(hk):
        continue
    if per_host[(hk, bh)] >= 3:
        continue
    sc = r.get("status_code", "")
    if str(sc) == "200" and DATA_PATH.search(path) and "html" in ct:   # 401/403 pages are html by nature
        continue
    tag = "" if str(sc) == "200" else "  [lead: auth-protected — try ../access-control 403-bypass ladder]"
    print(f"{sc} {r.get('content_length', '')} {ct or '-'} {url}{tag}")
