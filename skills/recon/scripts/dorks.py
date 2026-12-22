#!/usr/bin/env python3
"""
dorks.py - generate copy-paste OSINT queries for a target (zero target traffic).

Usage:
  dorks.py -d example.com [-d example.net] [-o "Example Inc"] [-g example-org]
           [--favicon -123456789] [--ga UA-1234567] [--out dorks.md]

Produces one markdown file with Google/Bing, GitHub, Shodan, Censys, FOFA,
ZoomEye, Netlas, Hunter.how, urlscan, Postman, grep.app and cloud-storage
queries, plus clickable links where the engine supports URL queries.
"""
import argparse
from urllib.parse import quote_plus

ap = argparse.ArgumentParser()
ap.add_argument("-d", "--domain", action="append", required=True)
ap.add_argument("-o", "--org", help='organisation name, e.g. "Example Inc"')
ap.add_argument("-g", "--github-org", help="GitHub org handle")
ap.add_argument("--favicon", help="mmh3 favicon hash (httpx -favicon gives it)")
ap.add_argument("--ga", help="analytics / GTM id to pivot on")
ap.add_argument("--out", default="dorks.md")
a = ap.parse_args()

L = []
def h(t): L.append(f"\n## {t}\n")
def q(engine_url, query):
    L.append(f"- `{query}`" + (f" — [open]({engine_url}{quote_plus(query)})" if engine_url else ""))

G = "https://www.google.com/search?q="
GH = "https://github.com/search?type=code&q="
SH = "https://www.shodan.io/search?query="
CE = "https://platform.censys.io/search?q="
UR = "https://urlscan.io/search/#"
GA = "https://grep.app/search?q="
org = a.org or a.domain[0].split(".")[0]

for d in a.domain:
    root = d.split(".")[0]
    L.append(f"# Dorks for `{d}`")
    h("Google / Bing — exposure")
    for s in [
        f"site:{d} -www", f"site:*.{d} -site:www.{d}", f"site:*.*.{d}",
        f"site:{d} ext:env | ext:log | ext:sql | ext:bak | ext:old | ext:conf | ext:cfg | ext:ini | ext:yml",
        f"site:{d} ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:csv \"confidential\" | \"internal\"",
        f"site:{d} inurl:admin | inurl:dashboard | inurl:console | inurl:portal | inurl:manage",
        f"site:{d} inurl:login | inurl:signin | inurl:sso | inurl:auth",
        f"site:{d} inurl:api | inurl:/v1/ | inurl:/v2/ | inurl:graphql | inurl:swagger | inurl:api-docs",
        f"site:{d} intitle:\"index of\"",
        f"site:{d} \"stack trace\" | \"traceback\" | \"exception\" | \"Whitelabel Error Page\" | \"Warning: \"",
        f"site:{d} inurl:redirect= | inurl:url= | inurl:next= | inurl:return= | inurl:returnUrl=",
        f"site:{d} inurl:dev | inurl:staging | inurl:test | inurl:uat | inurl:qa | inurl:sandbox",
        f"site:{d} ext:php | ext:asp | ext:aspx | ext:jsp | ext:cfm inurl:\"?\"",
        f"site:{d} inurl:wp-content | inurl:wp-json | inurl:xmlrpc",
        f"site:{d} \"phpinfo()\" | \"PHP Version\"",
        f"site:{d} inurl:\".git\" | inurl:\".svn\" | inurl:\".env\" | inurl:\".DS_Store\"",
        f"site:pastebin.com | site:ghostbin.co | site:justpaste.it \"{d}\"",
        f"site:trello.com | site:*.atlassian.net | site:notion.site | site:docs.google.com \"{d}\"",
        f"site:s3.amazonaws.com | site:storage.googleapis.com | site:blob.core.windows.net | site:digitaloceanspaces.com \"{root}\"",
        f"site:postman.com | site:documenter.getpostman.com \"{d}\"",
        f"site:stackoverflow.com | site:gist.github.com \"{d}\"",
        f"site:jsfiddle.net | site:codepen.io | site:replit.com \"{d}\"",
        f"site:vercel.app | site:netlify.app | site:herokuapp.com | site:pages.dev | site:onrender.com | site:fly.dev \"{root}\"",
        f"site:firebaseio.com | site:supabase.co \"{root}\"",
        f"site:{d} inurl:\"/.well-known/\" | inurl:openid-configuration | inurl:jwks",
        f"\"{d}\" \"api_key\" | \"apikey\" | \"secret_key\" | \"access_token\" -site:{d}",
        f"site:{d} intitle:\"swagger ui\" | intitle:\"graphiql\" | intitle:\"api documentation\"",
        f"\"@{d}\" filetype:xls | filetype:csv | filetype:txt  (email harvesting for user-enum wordlists)",
    ]:
        q(G, s)

    h("GitHub code search (needs login) — leaks & endpoints")
    for s in [
        f"\"{d}\" password", f"\"{d}\" api_key OR apikey OR secret OR token", f"\"{d}\" AWS_SECRET_ACCESS_KEY",
        f"\"{d}\" filename:.env", f"\"{d}\" filename:config.json OR filename:settings.py OR filename:application.yml",
        f"\"{d}\" path:**/docker-compose.yml", f"\"{d}\" filename:.npmrc _auth", f"\"{d}\" filename:id_rsa OR filename:.pem",
        f"\"{d}\" \"BEGIN RSA PRIVATE KEY\"", f"\"{d}\" jdbc: OR mongodb+srv:// OR postgres:// OR redis://",
        f"\"{d}\" internal OR staging OR \"dev.{d}\"", f"\"{d}\" Authorization: Bearer",
        f"\"{d}\" swagger OR openapi", f"\"{d}\" hooks.slack.com OR discord.com/api/webhooks",
        f"\"api.{d}\"", f"\"{root}\" language:shell curl -H", f"org:{a.github_org or root} (if org known) then scan all repos with trufflehog",
    ]:
        q(GH, s)
    q(GA, d)

    h("Shodan")
    for s in [
        f"ssl.cert.subject.cn:\"{d}\"", f"ssl:\"{d}\"", f"hostname:\"{d}\"", f"org:\"{org}\"",
        f"ssl.cert.subject.cn:\"{d}\" -http.title:\"Invalid URL\" 200",
        f"ssl:\"{d}\" http.title:\"index of\" | http.title:\"dashboard\" | http.title:\"login\"",
        f"ssl:\"{d}\" port:8080,8443,8000,8888,9000,9200,5601,3000,9090,15672",
        f"ssl:\"{d}\" product:\"Jenkins\" | product:\"Grafana\" | product:\"Kibana\" | product:\"Elastic\"",
        f"http.html:\"{d}\" -hostname:\"{d}\"  (third-party/origin hosts embedding target)",
    ] + ([f"http.favicon.hash:{a.favicon}"] if a.favicon else []) + ([f"http.html:\"{a.ga}\""] if a.ga else []):
        q(SH, s)

    h("Censys (platform)")
    for s in [
        f"host.services.cert.parsed.subject.common_name: \"{d}\"",
        f"cert.names: \"{d}\"",
        f"host.services.cert.names: \"*.{d}\" and not host.services.cert.names: \"www.{d}\"",
        f"host.autonomous_system.description: \"{org}\"",
    ]:
        q(CE, s)

    h("FOFA / ZoomEye / Netlas / Hunter.how / Criminal IP")
    for s in [
        f"FOFA: domain=\"{d}\"", f"FOFA: cert=\"{d}\"", f"FOFA: cert.subject.org=\"{org}\"", f"FOFA: title=\"{org}\" && country!=\"\"",
        f"FOFA: host=\"{d}\" && (port=\"8080\" || port=\"8443\" || port=\"9200\")",
    ] + ([f"FOFA: icon_hash=\"{a.favicon}\""] if a.favicon else []) + [
        f"ZoomEye: ssl:\"{d}\"", f"ZoomEye: hostname:\"{d}\"",
        f"Netlas: certificate.subject.common_name:*.{d}", f"Netlas: domain:*.{d}",
        f"Hunter.how: domain.suffix=\"{d}\"", f"Hunter.how: cert.subject.org=\"{org}\"",
        f"Criminal IP: ssl_subject_common_name: {d}",
    ]:
        q("", s)

    h("urlscan / archives / passive DNS")
    q(UR, f"page.domain:{d}")
    q(UR, f"domain:{d} AND NOT page.domain:{d}")
    for s in [
        f"https://web.archive.org/cdx/search/cdx?url=*.{d}/*&output=txt&fl=original&collapse=urlkey",
        f"https://crt.sh/?q=%25.{d}&output=json",
        f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/url_list?limit=500",
        f"http://index.commoncrawl.org/  →  <latest-index>?url=*.{d}&output=json",
        f"https://www.virustotal.com/vtapi/v2/domain/report?apikey=KEY&domain={d}",
        f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names",
    ]:
        L.append(f"- {s}")

    h("Org-level pivots (manual)")
    for s in [
        f"bgp.he.net search \"{org}\" → ASNs → `asnmap -a AS#### | mapcidr`",
        f"Reverse WHOIS on registrant org/email (whoxy.com, viewdns.info, whoisxmlapi) → sibling apexes",
        f"Crunchbase / Wikipedia / SEC 10-K 'subsidiaries' exhibit for \"{org}\" → acquisitions → re-scope check",
        f"builtwith.com/relationships/{d} → shared analytics/tag IDs → sibling sites",
        f"dig TXT {d} / _dmarc.{d} → SPF include: & verification tokens reveal SaaS vendors (Atlassian, Salesforce, Zendesk…)",
        f"Postman public network: search \"{d}\" and \"{org}\" → workspaces/collections often hold live tokens",
        f"Docker Hub / npm / PyPI: search \"{root}\" → images & packages with baked configs",
        f"Mobile: Play/App Store apps by \"{org}\" → apkleaks / BeVigil for hardcoded endpoints",
    ]:
        L.append(f"- {s}")

with open(a.out, "w") as fh:
    fh.write("\n".join(L) + "\n")
print(f"[dorks] wrote {a.out}")
