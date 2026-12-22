#!/usr/bin/env python3
"""
scope.py - hard scope gate for every recon stage.

Reads hostnames / URLs / IPs / host:port lines on stdin and prints only the
lines whose host is IN scope and NOT out of scope. Every active stage of
recon.sh pipes its target list through this filter, so an out-of-scope
asset can never be probed by accident.

Scope file syntax (one rule per line, '#' comments allowed):
    example.com          exact host
    *.example.com        any subdomain of example.com (NOT the apex itself)
    .example.com         apex AND any subdomain
    10.0.0.0/24          IPv4/IPv6 CIDR
    203.0.113.7          single IP
    re:^api[0-9]*\\.example\\.com$   raw regex on the host
    !admin.example.com   exclusion (any of the forms above, prefixed with '!')

Usage:
    cat hosts.txt | scope.py -s scope.txt [-x outscope.txt] [--rejected rej.txt]
    scope.py -s scope.txt --check sub.example.com     # exit 0 if in scope
"""
import argparse
import ipaddress
import re
import sys
from urllib.parse import urlsplit


def parse_rules(path):
    inc, exc = [], []
    if not path:
        return inc, exc
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("re:") else raw.strip()
            if not line:
                continue
            neg = line.startswith("!")
            if neg:
                line = line[1:].strip()
            rule = compile_rule(line)
            if rule is None:
                print(f"[scope] ignoring unparseable rule: {raw.strip()}", file=sys.stderr)
                continue
            (exc if neg else inc).append(rule)
    return inc, exc


def compile_rule(r):
    r = r.strip().lower()
    # strip scheme / path if someone pasted a URL into the scope file
    if "://" in r:
        r = urlsplit(r).hostname or ""
    if r.startswith("re:"):
        try:
            rx = re.compile(r[3:], re.I)
        except re.error:
            return None
        return ("re", rx)
    try:
        return ("net", ipaddress.ip_network(r, strict=False))
    except ValueError:
        pass
    r = r.rstrip(".").split("/")[0]
    if r.startswith("*."):
        return ("sub", r[2:])
    if r.startswith("."):
        return ("apex+sub", r[1:])
    if r:
        return ("exact", r)
    return None


def host_of(line):
    s = line.strip()
    if not s:
        return None
    # tolerate tool output like "host [A] [1.2.3.4]" or "host,ip" or "url status"
    s = re.split(r"[\s,\t]", s, maxsplit=1)[0]
    if "://" not in s:
        s = "//" + s
    try:
        h = urlsplit(s).hostname
    except ValueError:
        return None
    return h.rstrip(".").lower() if h else None


def match(rule, host):
    kind, val = rule
    if kind == "exact":
        return host == val
    if kind == "sub":
        return host.endswith("." + val)
    if kind == "apex+sub":
        return host == val or host.endswith("." + val)
    if kind == "re":
        return bool(val.search(host))
    if kind == "net":
        try:
            return ipaddress.ip_address(host) in val
        except ValueError:
            return False
    return False


def in_scope(host, inc, exc):
    if host is None:
        return False
    if any(match(r, host) for r in exc):
        return False
    return any(match(r, host) for r in inc)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-s", "--scope", required=True, help="in-scope rules file")
    ap.add_argument("-x", "--exclude", help="extra out-of-scope rules file (no '!' needed)")
    ap.add_argument("--rejected", help="write rejected lines here (audit trail)")
    ap.add_argument("--check", help="check a single host/URL; exit code 0 = in scope")
    a = ap.parse_args()

    inc, exc = parse_rules(a.scope)
    if a.exclude:
        extra_inc, extra_exc = parse_rules(a.exclude)
        exc += extra_inc + extra_exc
    if not inc:
        print("[scope] no in-scope rules - refusing to pass anything", file=sys.stderr)
        sys.exit(2)

    if a.check:
        ok = in_scope(host_of(a.check), inc, exc)
        print("IN" if ok else "OUT")
        sys.exit(0 if ok else 1)

    rej = open(a.rejected, "a", encoding="utf-8") if a.rejected else None
    seen = set()
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line.strip() or line in seen:
            continue
        seen.add(line)
        if in_scope(host_of(line), inc, exc):
            sys.stdout.write(line + "\n")
        elif rej:
            rej.write(line + "\n")
    if rej:
        rej.close()


if __name__ == "__main__":
    main()
