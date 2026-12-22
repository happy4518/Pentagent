"""Bug-hunting tools, added to BlackArc's toolkit group: scope checks, passive recon, quick tests, scoring, and
the finding list/validate tools the Validator uses. Ported from the blackpearl crew and adapted to BlackArc:
network calls go through the toolkit's fetch, findings go through BlackArc's findings store, and scope is given
per call (there is no separate program store here — the task defines the scope).
"""
from __future__ import annotations

import difflib
import fnmatch
import math
import os
import re
import shutil
from typing import Any
from urllib.parse import quote, urlsplit


def _fetch(*args: Any, **kwargs: Any):
    from .toolkit import _fetch as fetch   # lazy, to avoid an import cycle with toolkit
    return fetch(*args, **kwargs)


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + f"\n… [{len(text) - limit} more characters cut]"


def _s(kind: str, description: str, **extra) -> dict:
    return {"type": kind, "description": description, **extra}


def _host(target: str) -> str:
    t = (target or "").strip()
    return (urlsplit(t).hostname or t.split("/")[0].split(":")[0]).lower().removeprefix("*.")


def _matches(host: str, pattern: str) -> bool:
    p = _host(pattern)
    return host == p or host.endswith("." + p) or fnmatch.fnmatch(host, pattern.lower())


# ---------- scope ----------

def scope_check(targets: list[str], in_scope: list[str] | None = None, out_of_scope: list[str] | None = None) -> dict:
    """Check targets against the scope you were given in the task. Out of scope always wins. Pass the program's
    in-scope and out-of-scope lists; with none given, this only parses the hosts and reminds you the task rules."""
    ins, outs = in_scope or [], out_of_scope or []
    results = []
    for t in (targets or [])[:200]:
        h = _host(t)
        if any(_matches(h, p) for p in outs):
            verdict = "OUT OF SCOPE"
        elif not ins:
            verdict = "scope not given — check against your task"
        elif any(_matches(h, p) for p in ins):
            verdict = "in scope"
        else:
            verdict = "NOT in the in-scope list"
        results.append({"target": t, "host": h, "verdict": verdict})
    return {"in_scope": ins, "out_of_scope": outs, "results": results,
            "note": "Only test targets that are in scope. If you did not pass a scope, the scope is whatever your task names."}


def _tag(hosts: list[str]) -> dict:
    return {"hosts": hosts}


# ---------- passive recon ----------

def subdomains_passive(domain: str, max_results: int = 1000) -> dict:
    domain = domain.strip().lower().removeprefix("*.").split("/")[0]
    names: set[str] = set()
    sources = {}
    try:
        r = _fetch(f"https://crt.sh/?q={quote('%.' + domain)}&output=json", timeout=60)
        if r.status_code == 200:
            for row in r.json():
                for n in str(row.get("name_value", "")).splitlines():
                    n = n.strip().lower().removeprefix("*.")
                    if n.endswith(domain):
                        names.add(n)
            sources["crt.sh"] = "ok"
        else:
            sources["crt.sh"] = f"HTTP {r.status_code}"
    except Exception as exc:  # noqa: BLE001 - a source failing is reported, the other still runs
        sources["crt.sh"] = f"failed: {type(exc).__name__}"
    try:
        r = _fetch(f"https://api.hackertarget.com/hostsearch/?q={quote(domain)}", timeout=30)
        if r.status_code == 200 and "," in r.text:
            names.update(line.split(",")[0].strip().lower() for line in r.text.splitlines() if "," in line)
            sources["hackertarget"] = "ok"
        else:
            sources["hackertarget"] = (r.text or f"HTTP {r.status_code}")[:120]
    except Exception as exc:  # noqa: BLE001
        sources["hackertarget"] = f"failed: {type(exc).__name__}"
    found = sorted(n for n in names if n and n.endswith(domain))[:max(1, min(int(max_results), 10000))]
    return {"domain": domain, "count": len(found), "sources": sources, "subdomains": found,
            "note": "Passive sources only. Resolve and probe the in-scope names before testing them."}


_JUICY_EXT = re.compile(r"\.(json|xml|yml|yaml|env|bak|old|sql|zip|tar|gz|7z|log|conf|config|ini|txt|csv|xls|xlsx|doc|docx|pdf|key|pem|p12|swp|git|svn|DS_Store|php|asp|aspx|jsp|do|action)(\?|$)", re.I)
_JUICY_WORD = re.compile(r"(admin|internal|debug|test|staging|dev|backup|api|graphql|swagger|openapi|token|key|secret|password|reset|callback|redirect|return|next|url=|uri=|file=|path=|upload|export|import|oauth|sso|saml)", re.I)


def wayback_urls(domain: str, contains: str = "", max_results: int = 2000) -> dict:
    domain = domain.strip().lower().removeprefix("*.").split("/")[0]
    limit = max(1, min(int(max_results), 20000))
    url = (f"https://web.archive.org/cdx/search/cdx?url=*.{quote(domain)}/*&output=txt&fl=original&collapse=urlkey"
           f"&limit={limit}" + (f"&filter=original:.*{quote(contains)}.*" if contains else ""))
    r = _fetch(url, timeout=60)
    if r.status_code != 200:
        return {"error": f"The Wayback Machine answered HTTP {r.status_code}", "body": r.text[:300]}
    urls = list(dict.fromkeys(u.strip() for u in r.text.splitlines() if u.strip()))
    with_params = [u for u in urls if "?" in u]
    juicy = [u for u in urls if _JUICY_EXT.search(u) or _JUICY_WORD.search(u)]
    params: dict[str, int] = {}
    for u in with_params:
        for k in re.findall(r"[?&]([^=&#]+)=", u):
            params[k] = params.get(k, 0) + 1
    hosts = sorted({urlsplit(u).hostname or "" for u in urls} - {""})
    return {"domain": domain, "count": len(urls), "hosts": hosts, "parameters": dict(sorted(params.items(), key=lambda x: -x[1])[:80]),
            "interesting": juicy[:300], "with_parameters": with_params[:300], "sample": urls[:200],
            "note": "Archived URLs may no longer exist. Check each one live, and only on in-scope hosts."}


_SECRET_PATTERNS = {
    "aws_access_key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "slack_token": r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b",
    "github_token": r"\bgh[pousr]_[0-9A-Za-z]{36,}\b",
    "stripe_key": r"\b(sk|rk)_(live|test)_[0-9A-Za-z]{16,}\b",
    "private_key": r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    "firebase": r"\b[a-z0-9-]+\.firebaseio\.com\b",
    "s3_bucket": r"\b[a-z0-9.\-]+\.s3[.\-][a-z0-9\-.]*amazonaws\.com\b|\bs3://[a-z0-9.\-]+",
    "generic_secret": r"(?i)\b(api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
}


def js_analyze(url: str, max_items: int = 300) -> dict:
    r = _fetch(url, timeout=40)
    text = r.text
    limit = max(10, min(int(max_items), 2000))
    full = sorted(set(re.findall(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s\"'`<>()\\]*)?", text)))
    paths = sorted(set(m for m in re.findall(r"[\"'`](/(?:[A-Za-z0-9_\-.~%]+/)*[A-Za-z0-9_\-.~%{}:]*(?:\?[^\"'`\s]*)?)[\"'`]", text)
                       if len(m) > 2 and not m.startswith("//") and not re.search(r"\.(png|jpe?g|gif|svg|css|woff2?|ttf|ico)$", m, re.I)))
    secrets = []
    for kind, pat in _SECRET_PATTERNS.items():
        for m in re.finditer(pat, text):
            secrets.append({"kind": kind, "match": m.group(0)[:200], "context": text[max(0, m.start() - 60):m.end() + 60].replace("\n", " ")})
            if len(secrets) >= 100:
                break
    source_map = re.findall(r"//[#@]\s*sourceMappingURL=(\S+)", text)
    return {"url": str(r.url), "status": r.status_code, "size": len(text), "endpoints": paths[:limit], "urls": full[:limit],
            "hosts": sorted({urlsplit(u).hostname or "" for u in full} - {""}), "possible_secrets": secrets,
            "source_maps": source_map[:20],
            "note": "Possible secrets are pattern matches: confirm one is live and sensitive before reporting it."}


# ---------- quick tests ----------

_TECH_MARKERS = {
    "WordPress": r"wp-content|wp-includes", "Drupal": r"Drupal|/sites/default/", "Joomla": r"/media/jui/|Joomla",
    "Next.js": r"__NEXT_DATA__|/_next/", "Nuxt": r"__NUXT__|/_nuxt/", "React": r"data-reactroot|react-dom",
    "Angular": r"ng-version|ng-app", "Vue": r"data-v-[0-9a-f]{8}|__VUE__", "Laravel": r"laravel_session|XSRF-TOKEN",
    "Django": r"csrfmiddlewaretoken|django", "Rails": r"csrf-param|_rails|authenticity_token", "ASP.NET": r"__VIEWSTATE|ASP\.NET",
    "Spring": r"JSESSIONID|Whitelabel Error Page", "Shopify": r"cdn\.shopify\.com", "GraphQL": r"graphql",
    "Swagger/OpenAPI": r"swagger-ui|openapi", "Cloudflare": r"cloudflare|__cf_bm|cf-ray", "Akamai": r"akamai",
    "AWS": r"amazonaws\.com|x-amz-", "Firebase": r"firebaseio\.com|firebaseapp", "Salesforce": r"force\.com|salesforce",
    "Okta": r"okta\.com", "Auth0": r"auth0", "Keycloak": r"keycloak", "jQuery": r"jquery[.-]?(\d+\.\d+\.\d+)?",
}


def tech_fingerprint(url: str) -> dict:
    r = _fetch(url)
    heads = {k.lower(): v for k, v in r.headers.items()}
    blob = r.text[:400000] + "\n" + "\n".join(f"{k}: {v}" for k, v in heads.items())
    found = {}
    for name, pat in _TECH_MARKERS.items():
        m = re.search(pat, blob, re.I)
        if m:
            found[name] = m.group(0)[:80]
    versions = sorted(set(re.findall(r"(?i)\b([a-z][a-z0-9_.\-]{1,30})[/@ -]v?(\d+\.\d+(?:\.\d+)?)\b", " ".join(
        [heads.get("server", ""), heads.get("x-powered-by", ""), *re.findall(r"<meta[^>]+generator[^>]+>", r.text, re.I)]))))
    return {"url": str(r.url), "status": r.status_code, "title": (re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S) or [None, ""])[1].strip()[:200],
            "server": heads.get("server"), "powered_by": heads.get("x-powered-by"), "via": heads.get("via"),
            "cookies": [c.split("=", 1)[0] for c in r.headers.get_list("set-cookie")], "technologies": found,
            "versions": [f"{a} {b}" for a, b in versions], "next": "Look up versioned components with cve_lookup."}


def cve_lookup(product: str, version: str = "", max_results: int = 15) -> dict:
    query = f"{product} {version}".strip()
    r = _fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote(query)}&resultsPerPage={max(1, min(int(max_results), 50))}", timeout=45)
    if r.status_code != 200:
        return {"error": f"NVD answered HTTP {r.status_code} (it limits requests without a key; wait and retry)"}
    out = []
    for item in r.json().get("vulnerabilities", []):
        c = item.get("cve", {})
        metrics = c.get("metrics", {})
        score = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                d = metrics[key][0].get("cvssData", {})
                score = f"{d.get('baseScore')} {d.get('baseSeverity', metrics[key][0].get('baseSeverity', ''))} ({d.get('vectorString', '')})"
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"id": c.get("id"), "published": c.get("published", "")[:10], "score": score, "summary": desc[:400],
                    "url": f"https://nvd.nist.gov/vuln/detail/{c.get('id')}"})
    out.sort(key=lambda x: x["published"], reverse=True)
    return {"query": query, "total": r.json().get("totalResults", 0), "results": out,
            "note": "Keyword matches: confirm the affected version range applies before testing or reporting."}


def authz_compare(url: str, method: str = "GET", headers_a: dict | None = None, headers_b: dict | None = None,
                  body: str = "", include_anonymous: bool = True) -> dict:
    """Same request as user A (owner), user B (other account) and anonymous: the core IDOR/BOLA check."""
    runs = {"a_owner": headers_a or {}, "b_other_user": headers_b or {}}
    if include_anonymous:
        runs["anonymous"] = {}
    got = {}
    for who, h in runs.items():
        got[who] = _fetch(url, method, h, body or None, follow_redirects=False)
    base = got["a_owner"].text
    out = {}
    for who, r in got.items():
        sim = 1.0 if who == "a_owner" else round(difflib.SequenceMatcher(None, base[:50000], r.text[:50000]).ratio(), 3)
        out[who] = {"status": r.status_code, "length": len(r.text), "similarity_to_owner": sim, "body_start": _clip(r.text, 600)}
    leaks = [who for who in out if who != "a_owner" and out[who]["status"] < 300 and got["a_owner"].status_code < 300
             and out[who]["similarity_to_owner"] > 0.9 and len(base) > 50]
    return {"url": url, "method": method.upper(), "responses": out,
            "verdict": ("POSSIBLE BROKEN ACCESS CONTROL: " + ", ".join(leaks) + " got (nearly) the owner's response") if leaks
            else "No sign that the other user or anonymous got the owner's data",
            "note": "Confirm by checking that the response holds A's private data (not public data or a generic page), "
                    "and use two accounts you own."}


# ---------- scoring and environment ----------

_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
      "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss_score(vector: str) -> dict:
    parts = dict(p.split(":", 1) for p in vector.strip().removeprefix("CVSS:3.1/").removeprefix("CVSS:3.0/").split("/") if ":" in p)
    need = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(k not in parts for k in need):
        raise ValueError("Give a full CVSS 3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")
    try:
        changed = parts["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[parts["PR"]]
        iss = 1 - (1 - _W["C"][parts["C"]]) * (1 - _W["I"][parts["I"]]) * (1 - _W["A"][parts["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _W["AV"][parts["AV"]] * _W["AC"][parts["AC"]] * pr * _W["UI"][parts["UI"]]
    except KeyError as exc:
        raise ValueError(f"Unknown value in the vector: {exc}") from None
    score = 0.0 if impact <= 0 else _roundup(min((1.08 if changed else 1) * (impact + expl), 10))
    rating = "none" if score == 0 else "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"
    return {"vector": "CVSS:3.1/" + "/".join(f"{k}:{parts[k]}" for k in need), "score": score, "severity": rating}


_CLI = ("subfinder", "amass", "assetfinder", "dnsx", "puredns", "httpx", "naabu", "nmap", "rustscan", "katana", "gospider",
        "hakrawler", "gau", "waymore", "waybackurls", "nuclei", "ffuf", "feroxbuster", "dirsearch", "arjun", "fallparams",
        "dalfox", "kxss", "xsstrike", "sqlmap", "crlfuzz", "jsluice", "trufflehog", "gitleaks", "subjack", "s3scanner",
        "interactsh-client", "gowitness", "qsreplace", "gf", "anew", "uro", "jq", "curl", "wget", "nc", "whatweb", "wafw00f", "gobuster", "nikto")


def recon_tools() -> dict:
    found = {t: shutil.which(t) for t in _CLI}
    return {"installed": {k: v for k, v in found.items() if v}, "missing": sorted(k for k, v in found.items() if not v),
            "note": "Run them with the terminal tool, on in-scope hosts only, with modest rates (e.g. -rl / -t / --rate). "
                    "ProjectDiscovery's httpx may be named httpx; check `httpx -version` prints ProjectDiscovery."}


def list_findings(_run_id: str | None = None) -> dict:
    from . import findings
    return findings.list_for_run(_run_id)


def set_finding_status(finding_id: str, status: str, note: str = "", severity: str = "", cvss_vector: str = "",
                       _run_id: str | None = None) -> dict:
    from . import findings
    return findings.set_status(finding_id, status, note, level=severity, cvss_vector=cvss_vector, by_run=_run_id)


TOOLS: list[dict] = [
    {"fn": scope_check, "group": "Hunting", "description": "Check hosts, URLs or IPs against the scope you were given in the task before touching them. Out of scope always wins. Pass the in-scope and out-of-scope lists from your task.",
     "props": {"targets": _s("array", "Hosts, URLs or IPs to check", items={"type": "string"}),
               "in_scope": _s("array", "In-scope hosts/patterns from your task, e.g. *.example.com", items={"type": "string"}),
               "out_of_scope": _s("array", "Out-of-scope hosts/patterns", items={"type": "string"})}, "required": ["targets"]},
    {"fn": subdomains_passive, "group": "Hunting", "description": "Passive subdomain discovery from certificate transparency (crt.sh) and HackerTarget. Sends nothing to the target.",
     "props": {"domain": _s("string", "Root domain, e.g. example.com"), "max_results": _s("integer", "Default 1000")}, "required": ["domain"]},
    {"fn": wayback_urls, "group": "Hunting", "description": "Archived URLs for a domain from the Wayback Machine: parameters seen, interesting files and endpoints. Sends nothing to the target.",
     "props": {"domain": _s("string", "Root domain"), "contains": _s("string", "Only URLs containing this text, e.g. api or .json"), "max_results": _s("integer", "Default 2000")}, "required": ["domain"]},
    {"fn": js_analyze, "group": "Hunting", "description": "Fetch a JavaScript file and pull out API endpoints, full URLs, hosts, source maps and possible hard-coded secrets.",
     "props": {"url": _s("string", "URL of the .js file"), "max_items": _s("integer", "Default 300")}, "required": ["url"]},
    {"fn": tech_fingerprint, "group": "Hunting", "description": "Identify a site's technologies and versions from headers, cookies and page markers.",
     "props": {"url": _s("string", "Page address")}, "required": ["url"]},
    {"fn": cve_lookup, "group": "Hunting", "description": "Search the NVD for CVEs of a product and version, newest first, with scores.",
     "props": {"product": _s("string", "e.g. nginx, Apache Struts, jQuery"), "version": _s("string", "e.g. 1.18.0"), "max_results": _s("integer", "Default 15")}, "required": ["product"]},
    {"fn": authz_compare, "group": "Hunting", "description": "IDOR/BOLA check: send the same request as the owner (A), another of your accounts (B) and anonymously, and compare the responses.",
     "props": {"url": _s("string", "The object's URL, e.g. https://app.example.com/api/orders/123"), "method": _s("string", "Default GET"),
               "headers_a": _s("object", "Auth headers of the owning account (Cookie / Authorization)"), "headers_b": _s("object", "Auth headers of the second account"),
               "body": _s("string", "Request body, if any"), "include_anonymous": _s("boolean", "Also send it without auth. Default true")}, "required": ["url", "headers_a", "headers_b"]},
    {"fn": cvss_score, "group": "Hunting", "description": "Compute a CVSS 3.1 base score and rating from a vector string.",
     "props": {"vector": _s("string", "e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")}, "required": ["vector"]},
    {"fn": recon_tools, "group": "Hunting", "description": "List which command-line security tools (subfinder, httpx, nuclei, katana, ffuf, dalfox, sqlmap, …) are installed for use with the terminal.",
     "props": {}, "required": []},
    {"fn": list_findings, "group": "Reporting", "needs_run": True,
     "description": "List the findings already recorded for this hunt (ids, titles, severities, statuses), to avoid duplicates and to pick ones to validate.",
     "props": {}, "required": []},
    {"fn": set_finding_status, "group": "Reporting", "needs_run": True,
     "description": "Validator: mark a finding confirmed (reproduced independently with evidence), false_positive, needs_info or duplicate, with a note on how you checked. Optionally correct its severity or CVSS vector.",
     "props": {"finding_id": _s("string", "Id from list_findings"), "status": _s("string", "New status", enum=["confirmed", "false_positive", "needs_info", "duplicate", "new"]),
               "note": _s("string", "How you verified it, or why it is not valid"), "severity": _s("string", "Corrected severity, if it was wrong", enum=["critical", "high", "medium", "low", "info"]),
               "cvss_vector": _s("string", "Corrected CVSS 3.1 vector, if any")}, "required": ["finding_id", "status", "note"]},
]
