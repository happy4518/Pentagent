#!/usr/bin/env python3
"""
triage.py - turn a recon output directory into a ranked attack plan.

Reads whatever recon.sh produced (all inputs optional):
  subs/all.txt          every discovered subdomain
  subs/resolved.txt     resolved subdomains
  live/httpx.json       httpx -json output (one object per line)
  urls/all.txt          every collected URL (archives + crawl)
  js/secrets.txt        jsluice / regex secret hits
  vulns/nuclei.jsonl    nuclei -jsonl output
  vulns/takeover.txt    subzy / nuclei takeover hits

Writes:
  report.md             human report: tiered hosts, URL buckets, findings, next steps
  targets/priority.txt  live URLs sorted by score (feed to manual testing / bankai)
  targets/*.txt         URL buckets (params, redirects, ssrf-ish, files, api, ...)

Usage: triage.py <outdir> [--top 40]
"""
import argparse
import collections
import json
import os
import re
import sys
from urllib.parse import urlsplit, parse_qsl

# ---------------------------------------------------------------- weights ---
HOST_WORDS = {
    # environment / hygiene signals - non-prod is where the bugs are
    r"\b(dev|devel|develop|development)\b": 8, r"\b(stag|stage|staging|stg)\b": 8,
    r"\b(uat|qa|test|testing|sit|preprod|pre-prod|sandbox|demo|beta|canary|preview)\b": 7,
    r"\b(old|legacy|bak|backup|archive|v1|deprecated|temp|tmp)\b": 6,
    # high-value functions
    r"\b(admin|administrator|manage|manager|mgmt|console|cpanel|backoffice|back-office|ops)\b": 9,
    r"\b(internal|intranet|corp|private|priv|employee|staff|hr)\b": 9,
    r"\b(sso|auth|login|signin|idp|identity|oauth|okta|adfs|saml|cas|account|accounts)\b": 7,
    r"\b(api|apis|gateway|gw|graphql|gql|rest|rpc|grpc|ws|socket)\b": 6,
    r"\b(jenkins|ci|cd|build|gitlab|git|bitbucket|jira|confluence|wiki|sonar|nexus|artifactory|harbor|registry|argo|vault|consul|k8s|kube|rancher|portainer)\b": 10,
    r"\b(grafana|kibana|prometheus|elastic|elasticsearch|splunk|monitor|metrics|status|logs|log|sentry|jaeger)\b": 8,
    r"\b(vpn|remote|citrix|rdp|owa|exchange|mail|webmail|autodiscover)\b": 5,
    r"\b(upload|uploads|files|file|cdn-origin|origin|static-origin|assets-origin|storage|s3|bucket|media)\b": 5,
    r"\b(partner|partners|vendor|supplier|b2b|reseller|affiliate|merchant|billing|pay|payment|payments|checkout|invoice)\b": 7,
    r"\b(support|helpdesk|ticket|crm|erp|sap|salesforce)\b": 5,
    r"\b(ai|llm|chat|bot|assistant|copilot|mcp|agent|vector|embed)\b": 6,
}
TECH_WEIGHTS = {
    "jenkins": 10, "gitlab": 8, "grafana": 8, "kibana": 8, "elasticsearch": 9, "jira": 6,
    "confluence": 9, "spring": 7, "struts": 9, "weblogic": 9, "jboss": 8, "tomcat": 5,
    "coldfusion": 9, "drupal": 6, "wordpress": 5, "joomla": 6, "magento": 6, "liferay": 7,
    "sharepoint": 7, "citrix": 8, "fortinet": 8, "pulse": 8, "ivanti": 9, "f5": 7,
    "phpmyadmin": 10, "adminer": 10, "swagger": 7, "graphql": 7, "laravel": 5, "django": 4,
    "rails": 4, "express": 3, "next.js": 4, "nuxt": 4, "php": 2, "asp.net": 3, "iis": 3,
    "apache airflow": 9, "jupyter": 10, "rabbitmq": 8, "minio": 8, "keycloak": 6,
    "sonarqube": 8, "nexus": 8, "argocd": 9, "portainer": 9, "solr": 8, "zabbix": 7,
    "nagios": 7, "prometheus": 7, "firebase": 6, "supabase": 6, "strapi": 6, "ghost": 3,
}
TITLE_WORDS = {
    r"index of /": 10, r"swagger|openapi|api docs|redoc": 8, r"graphql|graphiql|playground|apollo": 8,
    r"dashboard|admin|console|control panel|management": 8, r"login|sign in|log in|sso": 4,
    r"jenkins|grafana|kibana|phpmyadmin|adminer|jupyter|airflow|portainer|rabbitmq": 10,
    r"error|exception|traceback|stack trace|debug|whitelabel error|werkzeug": 7,
    r"\btest\b|\bstaging\b|\bdevelopment\b|\bdev\b": 6, r"default|welcome to nginx|it works|iis windows server": 3,
    r"forbidden|unauthorized|access denied": 3, r"setup|install|configuration wizard": 9,
}
STATUS_WEIGHTS = {200: 2, 401: 6, 403: 5, 405: 3, 500: 5, 502: 3, 503: 3}

URL_BUCKETS = {
    "redirect-params": r"[?&](next|url|redirect|redirect_uri|redirect_url|return|returnto|return_to|returnurl|continue|dest|destination|goto|target|rurl|out|view|to|forward|callback|cb|checkout_url|success_url|fail_url)=",
    "ssrf-params": r"[?&](url|uri|path|dest|host|domain|site|feed|fetch|proxy|image|img|load|request|webhook|callback|link|src|source|endpoint|server|preview|pdf|html|import|export)=",
    "file-params": r"[?&](file|filename|path|folder|dir|doc|document|page|template|include|inc|lang|locale|style|layout|download|read|load|conf|config|log)=",
    "idor-params": r"[?&](id|uid|user|user_id|userid|account|account_id|acct|order|order_id|invoice|doc_id|no|number|pid|cid|org|org_id|tenant|team|group|profile|member)=",
    "sqli-ish": r"[?&](q|query|search|s|keyword|filter|sort|order|orderby|order_by|column|category|cat|where|select|table|limit|offset|report)=",
    "xss-ish": r"[?&](q|s|search|term|query|keyword|msg|message|text|name|title|comment|error|err|ref|lang|callback|jsonp)=",
    "auth-flows": r"/(oauth|oauth2|authorize|callback|saml|sso|login|logout|signin|signup|register|reset|forgot|password|2fa|mfa|otp|verify|token|session|jwks|\.well-known)",
    "api": r"/(api|apis|v[0-9]+|rest|graphql|gql|rpc|jsonrpc|odata|soap|ws|wsdl)(/|$|\?)",
    "api-specs": r"(swagger|openapi|api-docs|apidocs|redoc|\.wadl|\.wsdl|graphiql|altair|playground|postman_collection)",
    "sensitive-files": r"\.(env|git|svn|hg|bak|backup|old|orig|save|swp|sql|sqlite|db|dump|tar|tgz|gz|zip|rar|7z|log|ini|conf|config|cfg|yml|yaml|toml|pem|key|p12|pfx|jks|kdbx|csv|xls|xlsx|docx|pdf|DS_Store)(\?|$)",
    "admin-debug": r"/(admin|administrator|manage|console|debug|actuator|heapdump|env|trace|metrics|_profiler|phpinfo|server-status|server-info|elmah|status|health|internal|jolokia|__debug__|telescope|horizon)",
    "upload": r"/(upload|uploads|import|attachment|attachments|avatar|media|file-upload|fileupload)",
    "js": r"\.(js|mjs|map)(\?|$)",
}
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|css|mp4|mp3|webm|avi|mov)(\?|$)", re.I)


def read_lines(path):
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return [l.strip() for l in fh if l.strip()]


def read_jsonl(path):
    out = []
    for l in read_lines(path):
        try:
            out.append(json.loads(l))
        except json.JSONDecodeError:
            pass
    return out


def g(o, *keys, default=None):
    for k in keys:
        if k in o and o[k] not in (None, ""):
            return o[k]
    return default


def score_host(rec, hashcount):
    reasons, score = [], 0
    host = (g(rec, "host", "input", default="") or "").lower()
    url = g(rec, "url", default="")
    labels = host.replace("-", " ").replace(".", " ").replace("_", " ")
    for rx, w in HOST_WORDS.items():
        m = re.search(rx, labels)
        if m:
            score += w
            reasons.append(f"name:{m.group(0)}")
    title = (g(rec, "title", default="") or "").lower()
    for rx, w in TITLE_WORDS.items():
        if re.search(rx, title):
            score += w
            reasons.append(f"title:{rx.split('|')[0]}")
    techs = [t.lower() for t in (g(rec, "tech", "technologies", default=[]) or [])]
    for t in techs:
        for k, w in TECH_WEIGHTS.items():
            if k in t:
                score += w
                reasons.append(f"tech:{t}")
                break
    sc = g(rec, "status_code", "status-code", default=0) or 0
    try:
        sc = int(sc)
    except (TypeError, ValueError):
        sc = 0
    if sc in STATUS_WEIGHTS:
        score += STATUS_WEIGHTS[sc]
        if sc in (401, 403, 500):
            reasons.append(f"status:{sc}")
    port = str(g(rec, "port", default=""))
    if port and port not in ("80", "443"):
        score += 5
        reasons.append(f"port:{port}")
    cdn = g(rec, "cdn", default=False) or g(rec, "cdn_name", default="")
    if not cdn:
        score += 2
        reasons.append("no-cdn")
    h = g(rec, "hash", default={}) or {}
    bh = h.get("body_mmh3") or h.get("body_sha256") if isinstance(h, dict) else None
    if bh and hashcount.get(bh, 0) == 1:
        score += 3
        reasons.append("unique-body")
    elif bh and hashcount.get(bh, 0) > 10:
        score -= 4  # parked / catch-all / identical clones
    return score, reasons, sc, title, techs, url


def bucket_urls(urls):
    buckets = collections.defaultdict(set)
    for u in urls:
        if SKIP_EXT.search(u):
            continue
        for name, rx in URL_BUCKETS.items():
            if re.search(rx, u, re.I):
                buckets[name].add(u)
    return buckets


def param_frequency(urls):
    c = collections.Counter()
    for u in urls:
        try:
            for k, _ in parse_qsl(urlsplit(u).query, keep_blank_values=True):
                c[k.lower()] += 1
        except ValueError:
            continue
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir")
    ap.add_argument("--top", type=int, default=40)
    a = ap.parse_args()
    d = a.outdir
    os.makedirs(os.path.join(d, "targets"), exist_ok=True)

    subs = read_lines(f"{d}/subs/all.txt")
    resolved = read_lines(f"{d}/subs/resolved.txt")
    live = read_jsonl(f"{d}/live/httpx.json")
    urls = sorted(set(read_lines(f"{d}/urls/all.txt")))
    secrets = read_lines(f"{d}/js/secrets.txt")
    nuclei = read_jsonl(f"{d}/vulns/nuclei.jsonl")
    takeover = read_lines(f"{d}/vulns/takeover.txt")
    jackpot = read_lines(f"{d}/vulns/jackpot.txt")
    sourcemaps = read_lines(f"{d}/js/sourcemaps.txt")
    content_hits = read_lines(f"{d}/content/hits.txt")
    arjun = read_lines(f"{d}/params/arjun.txt")

    hashcount = collections.Counter()
    for r in live:
        h = r.get("hash") or {}
        if isinstance(h, dict) and (h.get("body_mmh3") or h.get("body_sha256")):
            hashcount[h.get("body_mmh3") or h.get("body_sha256")] += 1

    scored = []
    for r in live:
        s, why, sc, title, techs, url = score_host(r, hashcount)
        scored.append((s, url, sc, title, techs, why))
    scored.sort(key=lambda x: -x[0])

    with open(f"{d}/targets/priority.txt", "w") as fh:
        for s, url, *_ in scored:
            fh.write(f"{url}\n")

    buckets = bucket_urls(urls)
    for name, items in buckets.items():
        with open(f"{d}/targets/{name}.txt", "w") as fh:
            fh.write("\n".join(sorted(items)) + "\n")

    techs = collections.Counter(t for r in live for t in (r.get("tech") or []))
    pf = param_frequency(urls)
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
    nuclei.sort(key=lambda n: sev_order.get((n.get("info") or {}).get("severity", "unknown"), 5))

    md = []
    md.append(f"# Recon report — {os.path.basename(os.path.abspath(d))}\n")
    md.append("| Metric | Count |\n|---|---|")
    for k, v in [("Subdomains found", len(subs)), ("Resolved", len(resolved)),
                 ("Live web services", len(live)),
                 ("URLs collected", len(urls)), ("Secret hits (verify!)", len(secrets)),
                 ("Nuclei findings", len(nuclei)), ("Takeover candidates", len(takeover)),
                 ("Jackpot path hits", len(jackpot)), ("Exposed source maps", len(sourcemaps)),
                 ("Content-discovery hits", len(content_hits)), ("Hidden params (arjun)", len(arjun))]:
        md.append(f"| {k} | {v} |")

    if takeover:
        md.append("\n## 🔥 Subdomain takeover candidates (verify manually — see ../subdomain-takeover)\n")
        md += [f"- `{t}`" for t in takeover[:50]]

    crit = [n for n in nuclei if (n.get("info") or {}).get("severity") in ("critical", "high", "medium")]
    if crit:
        md.append("\n## 🔥 Nuclei critical/high/medium (verify each by hand before reporting)\n")
        md.append("| Sev | Template | Matched |\n|---|---|---|")
        for n in crit[:80]:
            md.append(f"| {n['info'].get('severity')} | {n.get('template-id')} | `{n.get('matched-at', n.get('host'))}` |")

    if jackpot:
        md.append("\n## 🔥 Jackpot path hits (catch-all filtered — open each, confirm real content)\n")
        md += [f"- `{j}`" for j in jackpot[:80]]

    if sourcemaps:
        md.append("\n## 🗺️ Source maps serving original source (sourcesContent) — reconstruct with sourcemapper\n")
        md += [f"- `{m}`" for m in sourcemaps[:40]]

    if secrets:
        md.append("\n## 🔑 Secret candidates (most are false positives — validate scope + liveness, never use beyond PoC)\n")
        md += [f"- `{s[:200]}`" for s in secrets[:40]]

    md.append(f"\n## 🎯 Top {a.top} hosts by attack score\n")
    md.append("| Score | URL | Status | Title | Why |\n|---|---|---|---|---|")
    for s, url, sc, title, tech, why in scored[:a.top]:
        md.append(f"| {s} | {url} | {sc} | {title[:40].replace('|','/')} | {', '.join(why[:6])} |")

    if techs:
        md.append("\n## 🧱 Technology inventory (map versions → CVEs / class skills)\n")
        md.append(", ".join(f"{t} ({c})" for t, c in techs.most_common(40)))

    if buckets:
        md.append("\n## 🪣 URL buckets (files in targets/)\n")
        md.append("| Bucket | Count | Feed to skill |\n|---|---|---|")
        feed = {"redirect-params": "open-redirect / oauth-saml", "ssrf-params": "ssrf",
                "file-params": "lfi-path-traversal", "idor-params": "idor / access-control",
                "sqli-ish": "sqli / nosqli", "xss-ish": "xss", "auth-flows": "auth / oauth-saml / jwt",
                "api": "api-security / graphql", "api-specs": "api-security (import spec!)",
                "sensitive-files": "recon-info-disclosure", "admin-debug": "access-control / recon-info-disclosure",
                "upload": "file-upload", "js": "recon (JS mining, 04-js-content)"}
        for name in URL_BUCKETS:
            if name in buckets:
                md.append(f"| {name} | {len(buckets[name])} | {feed.get(name, '')} |")

    if pf:
        md.append("\n## 🔤 Most common parameters (build a target-specific param wordlist)\n")
        md.append(", ".join(f"{k}({v})" for k, v in pf.most_common(60)))
        with open(f"{d}/targets/params-wordlist.txt", "w") as fh:
            fh.write("\n".join(k for k, _ in pf.most_common()) + "\n")

    if content_hits:
        md.append("\n## 📂 Content-discovery hits (status length url) — top 60\n")
        md += [f"- `{c}`" for c in content_hits[:60]]

    if arjun:
        md.append("\n## 🧪 Hidden parameters (arjun)\n")
        md += [f"- `{x}`" for x in arjun[:40]]

    low = [n for n in nuclei if (n.get("info") or {}).get("severity") in ("low", "info")]
    if low:
        md.append(f"\n## ℹ️ Nuclei low/info: {len(low)} (versions/tech — grep vulns/nuclei.jsonl for CVE research)\n")
        c = collections.Counter(n.get("template-id") for n in low)
        md.append(", ".join(f"{k}({v})" for k, v in c.most_common(30)))

    md.append("""
## ➡️ Next steps
1. Work the takeover + nuclei crit/high list first — verify by hand, screenshot, report fast (dupes race).
2. Open the top-scored hosts in Burp; browse them as a user to populate the site map before fuzzing.
3. Feed each URL bucket to its class skill (table above). Import any API spec into Burp/Postman.
4. Diff this run against the previous one (`anew`) — **new** assets are the highest-yield targets.
""")
    with open(f"{d}/report.md", "w") as fh:
        fh.write("\n".join(md) + "\n")
    print(f"[triage] report: {d}/report.md  | priority list: {d}/targets/priority.txt", file=sys.stderr)


if __name__ == "__main__":
    main()
