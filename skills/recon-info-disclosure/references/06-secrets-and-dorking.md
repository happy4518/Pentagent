# Secrets & Dorking Playbook

Finding credentials and sensitive data the org already leaked to third parties — code
hosts, search indexes, scanners, pastes, buckets, and document metadata. Most of this is
**passive** (great for scope-building and low-risk), but handle every secret you find as
radioactive: validate minimally, never pivot into real data, notify fast (`07`).

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. GitHub / GitLab dorking ★

Developers leak keys, internal hostnames, and configs in public repos, gists, issues, and
commit history. Search the org *and* the open internet for the org's unique strings.

**Web-search dorks** (GitHub search bar):
```
org:‹ORG› password          org:‹ORG› api_key          org:‹ORG› secret
"‹TARGET›.com" filename:.env            "‹TARGET›" DB_PASSWORD
"‹TARGET›.com" filename:config.json     "‹internal-api-host›"
extension:pem "PRIVATE KEY"             filename:.npmrc _authToken
filename:credentials aws_access_key_id  "‹TARGET›" jdbc:
```

**Automated history scan** — clone org repos (and employees' repos found via contributor
pivots) and scan full git history:
```bash
trufflehog github --org=‹ORG› --results=verified,unknown        # verifies live creds
gitleaks detect --source ./cloned-repo -v                        # per-repo history
```
[trufflehog](https://github.com/trufflesecurity/trufflehog) (verifies whether a secret is
live; clones to temp to guard against malicious `git config`) ·
[gitleaks](https://github.com/gitleaks/gitleaks) (repo + directory history). Context:
~4,500 of the top 1M sites leaked source-code secrets ([Truffle Security](https://trufflesecurity.com/blog/4500-of-the-top-1-million-websites-leaked-source-code-secrets)).

⚑ **Old commits.** A key removed in the current tree is still in history — always scan
`--all`/full history, not just HEAD.

⚑ Use **only public** data. Don't attempt to access private repos, and don't use found
GitHub tokens to read private code — report them.

---

## 2. Google / Bing search dorking ★

Operator-driven hunting for indexed sensitive files and panels.
```
site:‹TARGET›.com ext:sql | ext:dbf | ext:mdb | ext:log | ext:bak | ext:env | ext:yml
site:‹TARGET›.com intitle:"index of"                         (directory listings)
site:‹TARGET›.com inurl:admin | inurl:login | inurl:dashboard | inurl:phpmyadmin
site:‹TARGET›.com "api_key" | "apikey" | "client_secret" | "BEGIN RSA PRIVATE KEY"
site:‹TARGET›.com ext:json intext:password
site:pastebin.com "‹TARGET›"      site:trello.com "‹TARGET›"    site:*.s3.amazonaws.com ‹TARGET›
filetype:pdf site:‹TARGET›.com "confidential" | "internal use only"
```
Reference the Google Hacking Database (Exploit-DB GHDB) for category dorks. **Passive**;
respect the search engine's rate limits.

---

## 3. Internet-scanner dorking (Shodan / Censys / FOFA / ZoomEye) ★

Find exposed services, dev/staging instances, panels, and misconfig without scanning.
```bash
# Shodan
shodan search 'hostname:‹TARGET›.com'                       # all indexed services
shodan search 'ssl.cert.subject.CN:"‹TARGET›.com" http.title:"Dashboard"'
shodan search 'http.favicon.hash:‹HASH›'                     # favicon pivot (02 §9)
shodan search 'org:"‹Org Name›" product:MongoDB'            # exposed DBs
# Censys
services.tls.certificates.leaf_data.subject.common_name:‹TARGET›.com
services.http.response.html_title:"phpMyAdmin"
# FOFA
domain="‹TARGET›.com" && body="swagger"
# ZoomEye
hostname:"‹TARGET›.com" +app:"Jenkins"
```
★ Target the embarrassing stuff: exposed databases (`product:MongoDB/Elastic/Redis`),
Jenkins/GitLab/Grafana/Kibana panels, S3-style error pages, dev `http.title`.

---

## 4. Paste-site & breach-index search

Passive hunting for credentials and configs dumped publicly.
- Pastebin/Ghostbin/Gist search (`psbdmp.ws`, `intelx.io`) for the org's domain/emails.
- Have I Been Pwned / breach datasets for in-scope email domains (for understanding
  credential-stuffing exposure — never attempt stuffing without explicit authorization).
- Trello/Jira/Confluence public boards, public Notion pages, public S3 doc shares.

⚑ Breach data is for *awareness and reporting*, not for logging into accounts. Reusing
leaked creds against the target is active attack — only within explicit program rules.

---

## 5. Public cloud buckets & object stores ★

Enumerate (`02` §7), then inspect readable objects for secrets/PII/backups.
```bash
cloud_enum -k ‹TARGET› -k ‹brand›                            # discover across AWS/GCP/Azure
s3scanner scan -f buckets.txt                                 # check permissions
aws s3 ls s3://‹TARGET›-backups --no-sign-request             # anon list
aws s3 cp s3://‹TARGET›-backups/‹file› . --no-sign-request    # pull one file as PoC
# GCS: curl https://storage.googleapis.com/‹bucket›           Azure: ‹name›.blob.core.windows.net/‹container›?comp=list
```
Also search the indexed-bucket DB at [GrayHatWarfare](https://buckets.grayhatwarfare.com/).
[cloud_enum](https://github.com/initstring/cloud_enum) ·
[S3Scanner](https://github.com/sa7mon/S3Scanner). Check for **write** too — an anon-writable
bucket serving site assets/JS can be a stored-XSS/supply-chain vector (note it; don't
tamper with production assets).

**Severity:** readable backups/DB dumps/PII = high; writable asset bucket = high (supply
chain). Validate minimally, don't exfiltrate beyond a single PoC file.

---

## 6. Document & image metadata ★

Published files carry hidden metadata: author usernames (→ AD naming), software+versions,
internal file paths, printer/host names, GPS.
```bash
# harvest org documents via dorks (§2), then:
exiftool *.pdf *.docx *.xlsx *.pptx *.jpg *.png | grep -iE 'Author|Creator|Producer|Company|Software|Comment|Template|GPS|Hostname'
# bulk: FOCA-style — download all site docs then exiftool over the lot
```
★ Usernames in document authors frequently match the corporate SSO/AD username scheme —
feeds `../auth` (enumeration/spray, within rules). **Severity:** low→medium (OSINT/chain).

---

## 7. Code-search engines (beyond GitHub)

Find the org's secrets/hostnames leaked on third-party sites and in public code:
- `grep.app`, `publicwww.com` (search page source/JS across the web for a unique API host
  or key prefix), `searchcode.com`, SourceGraph public.
- Query for unique internal hostnames, API base URLs, or custom header names discovered
  in JS (`04` §6) — surfaces other properties and partners embedding the same secret.

---

## 8. Wayback / archive secret mining

Archived copies of pages/JS often contain secrets since removed from the live site.
```bash
gau ‹TARGET›.com | grep -iE '\.js($|\?)' | sort -u | while read u; do
  curl -s "https://web.archive.org/web/2id_/$u"; done | grep -Eo '(api[_-]?key|token|secret)["'\'' :=]+[A-Za-z0-9_-]{16,}'
waymore -i ‹TARGET›.com -mode U      # pull archived URLs + responses for offline grepping
```
★ "We rotated that key" is common — but the archived bundle still shows the pattern and
sometimes a still-live secret. Verify liveness per `07`.

---

## Common secret regex quick-reference

```
AWS access key      AKIA[0-9A-Z]{16}          AWS temp     ASIA[0-9A-Z]{16}
Google API key      AIza[0-9A-Za-z_-]{35}
Slack token         xox[baprs]-[0-9A-Za-z-]{10,}
GitHub PAT          ghp_[0-9A-Za-z]{36}       (also gho_/ghu_/ghs_/ghr_)
Stripe secret       sk_live_[0-9a-zA-Z]{24}   (sk_live = secret; pk_live = public)
Private key         -----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----
JWT                 eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+
Generic high-entropy  (api[_-]?key|secret|token|passwd|password)["'\s:=]{1,3}[A-Za-z0-9_\-/+]{16,}
```
⚑ Let `trufflehog`/`gitleaks` do verification where possible — they cut false positives
and tell you whether a key is *live* before you ever touch it. Distinguish **public**
front-end keys (Firebase config, Maps browser key, Stripe publishable) from privileged
ones; only the latter are real findings.

> Validation + responsible handling of any live secret is covered in
> `07-exploitation-and-impact.md`. Never store found secrets longer than needed for the
> report, and never use one to access data beyond a minimal proof.
