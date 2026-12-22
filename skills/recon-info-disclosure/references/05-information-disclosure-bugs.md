# Information-Disclosure Bug Classes

Every disclosure bug, how to detect it, what it leaks, and how reportable it is. This is
the "LEAK" branch of the recon→triage loop (`01`). For escalation/chaining see `07`;
for secret-specific hunting see `06`. Foundation: [PortSwigger — Information disclosure](https://portswigger.net/web-security/information-disclosure).

Legend: `‹…›` placeholder · `▸` class · `⚑` gotcha · `★` high-signal · severity notes are
*starting points* — context and the program's policy decide the final rating.

---

## 1. Verbose errors & stack traces ★

**What leaks:** framework + version, file paths, SQL queries, class/method names, config
values, sometimes secrets. A stack trace is a free blueprint of the backend.

**Induce it:** send inputs the happy path doesn't expect —
```bash
curl -s 'https://‹TARGET›/item?id=abc'          # string where int expected
curl -s 'https://‹TARGET›/item?id[]=1'          # array where scalar expected
curl -s -X PUT https://‹TARGET›/api/v1/x -d '{' # malformed body / wrong method
curl -s 'https://‹TARGET›/%ff%fe'               # bad encoding / path
```
Read the response for `Exception`, `at com.`, `Traceback`, `ORA-`, `SQLSTATE`,
`/var/www/`, stack frames. **Severity:** low→high depending on contents (a connection
string or a leaked path to chain = high; a generic 500 = informational).

---

## 2. Debug pages, trace modes & profilers ★

**What leaks:** environment variables, request/session data, routes, SQL logs, enabled
features, sometimes a console (→ RCE).

**Find it:** flip debug flags and probe debug routes —
```
?debug=true  ?debug=1  ?test=1  ?trace=1  ?verbose=1  X-Debug: true
/debug  /_profiler  /__debug__  /_debugbar  /phpinfo.php  /info.php  /server-status  /trace.axd
```
`TRACE`/`TRACK` methods can echo the request (XST). Django `DEBUG=True`, Laravel/Symfony
debug toolbars, Rails `/rails/info`, ASP.NET `trace.axd` are classic. **Severity:**
medium→critical (a Werkzeug/Flask debug console or exposed profiler with code-eval is RCE).

---

## 3. Version-control exposure (`.git`/`.svn`/`.hg`/`.bzr`) ★

**What leaks:** the entire source tree **and its history** — removed secrets live forever
in old commits.
```bash
curl -s https://‹TARGET›/.git/HEAD            # "ref: refs/heads/main" = exposed
curl -s https://‹TARGET›/.git/config          # 200 here = reliable confirm
git-dumper https://‹TARGET›/.git/ dump/ ; cd dump && git log --all -p | less
# SVN: /.svn/wc.db or /.svn/entries   Hg: /.hg/store   Bzr: /.bzr/
```
Then scan the dump for secrets (`06`). [git-dumper](https://github.com/arthaud/git-dumper)
works even with directory listing off (it walks objects). **Severity:** high→critical
(full source + historical creds). → `../lfi-path-traversal/references/07-interesting-files.md`.

---

## 4. `.env`, config & dotfile exposure ★

**What leaks:** DB creds, API keys, cloud keys, JWT/app secrets, SMTP creds.
```bash
for f in .env .env.local .env.bak .env.prod .env.save config.json settings.py app.yaml \
         appsettings.json web.config wp-config.php.bak database.yml .htpasswd .netrc .npmrc .dockercfg; do
  code=$(curl -s -o /dev/null -w '%{http_code}' https://‹TARGET›/$f); echo "$code $f"; done
```
⚑ `.htaccess`/`web.config` leak internal rewrite rules, paths, and sometimes auth config.
`.npmrc`/`.dockercfg`/`.netrc` leak registry/repo tokens. **Severity:** high→critical if
secrets are live (validate per `07`, then rotate-notify).

---

## 5. `.DS_Store` / directory-metadata leak

**What leaks:** filenames in a directory (macOS Finder metadata) → enumerate hidden files
you'd never guess.
```bash
curl -s https://‹TARGET›/.DS_Store -o DS_Store && python3 ds_store_parser.py DS_Store
```
Walk recursively: each discovered subdir may have its own `.DS_Store`. **Severity:** low
alone (a filename list), but a strong multiplier for finding the real leak.

---

## 6. Directory listing (autoindex)

**What leaks:** the full file tree of a directory — backups, archives, configs, uploads.
```bash
ffuf -w dirs.txt -u https://‹TARGET›/FUZZ/ -mr 'Index of /'
curl -s https://‹TARGET›/uploads/ | grep -i 'index of'
```
**Severity:** informational→high depending on what's listed. A listing exposing
`backup.zip`/`db.sql` is high; an empty `/img/` listing is informational.

---

## 7. Source-code & source-map disclosure ★

**What leaks:** server source served as text (misconfigured handler returns `.php`/`.jsp`
raw), or client source rebuilt from `.js.map`.
```bash
curl -s 'https://‹TARGET›/index.php.txt'            # handler misconfig → raw source
cat js.txt | sed 's/$/.map/' | httpx -silent -mc 200 # exposed source maps
unwebpack-sourcemap --detect https://‹TARGET›/app.js out/
```
(Mechanics in `04` §7.) **Severity:** medium→high — source reveals routes, logic,
secrets, and bug-worthy code to feed other skills.

---

## 8. Secrets / API keys / tokens in client code ★

**What leaks:** keys hardcoded in JS/HTML/mobile bundles. Scan with patterns:
```bash
grep -rEo '(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{24}|xox[baprs]-[0-9A-Za-z-]+|ghp_[0-9A-Za-z]{36}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)' ./js/
trufflehog filesystem ./js/ --results=verified,unknown
```
⚑ Many front-end "keys" are **public by design** (Google Maps browser key, Firebase
config, Stripe *publishable* key). Confirm the key is actually privileged before
reporting (`07` validation). **Severity:** depends entirely on the key's power.

---

## 9. PII / over-verbose API responses ★

**What leaks:** API returns more than the UI shows — emails, phone numbers, addresses,
internal IDs, roles, hashes, tokens for *other* users.
```bash
curl -s https://‹TARGET›/api/v1/users/‹id›  | jq 'keys'     # fields beyond UI?
curl -s https://‹TARGET›/api/v1/users?page=1 | jq '.[0]'    # bulk PII in a list endpoint
```
⚑ Overlaps with IDOR/BOLA — if you can read *another* user's record, that's access
control (`../access-control`), not just verbosity. **Severity:** medium→high (PII +
scale) and often regulated data.

---

## 10. Internal IP / hostname / absolute-path leaks

**What leaks:** RFC1918 IPs, internal hostnames, cloud-metadata hints, filesystem paths —
in headers, redirects, errors, and bodies.
```bash
curl -si https://‹TARGET› | grep -iE '10\.[0-9]|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|\.internal|\.local|/home/|/var/www/|C:\\\\'
```
Common sources: `Location` on an internal redirect, `X-*` proxy headers, SOAP/XML faults,
WordPress `xmlrpc`, load-balancer errors. **Severity:** low alone; valuable as SSRF
targets, origin-IP leads, or chain context.

---

## 11. Software / version fingerprinting ★

**What leaks:** exact product + version → direct CVE mapping and class selection.
```bash
curl -sI https://‹TARGET› | grep -iE 'server|x-powered-by|x-aspnet-version|x-generator|x-drupal|via'
whatweb -a 3 https://‹TARGET› ; httpx -u https://‹TARGET› -tech-detect -server
nuclei -u https://‹TARGET› -t http/technologies/ -t http/cves/
```
[WSTG fingerprint web server](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server).
**Severity:** informational unless tied to a known-vulnerable version (then it's the
precursor to the real finding — report the CVE, cite the banner as evidence).

---

## 12. Management & monitoring surface exposure ★

**Spring Boot Actuator** — `/actuator/{env,mappings,configprops,beans,httptrace,heapdump}`
leak config, routes, request history, and a full heap dump containing secrets/sessions.
```bash
curl -s https://‹TARGET›/actuator/ | jq
curl -s https://‹TARGET›/actuator/env | grep -i 'password\|secret\|key'
curl -s https://‹TARGET›/actuator/heapdump -o heap.hprof     # analyze for live tokens
```
Also: `/metrics`, `/prometheus`, `phpinfo()`, `/jolokia` (JMX → RCE), `.NET` trace,
Django admin docs, `/debug/pprof` (Go). → `../access-control` (exposed mgmt endpoints),
`../deserialization` (heap/JMX analysis). **Severity:** high→critical (heapdump/jolokia).

---

## 13. GraphQL introspection ★

**What leaks:** the entire schema — types, fields, queries, mutations, deprecated/hidden
operations.
```bash
curl -s https://‹TARGET›/graphql -H 'Content-Type: application/json' \
  -d '{"query":"query{__schema{queryType{name} types{name fields{name}}}}"}' | jq
```
Full detection/handling → `../graphql/references/02-discovery-and-introspection.md`.
**Severity:** usually medium (information) but it unlocks authz/data-access testing;
report alongside what the exposed mutations enable.

---

## 14. Verbose / informative headers

**What leaks:** `X-Powered-By`, `X-AspNet-Version`, `X-Debug-Token`, `X-Runtime`
(timing), cache internals, backend hostnames in `Via`/`X-Served-By`.
```bash
curl -sI https://‹TARGET› | sort
```
**Severity:** informational; bundle as supporting evidence, not a standalone report
(unless a header leaks a secret/internal host).

---

## 15. Username / email enumeration

**What leaks:** which accounts exist — via differential messages or timing on login,
password-reset, and registration.
- Login: `"Incorrect password"` vs `"No such user"`.
- Reset: `"Email sent"` vs `"Email not found"`; or a response-time delta (hashing happens
  only for real users).
- Register: `"Email already in use"`.

Confirm with a controlled A/B (known-good vs known-bad account) and timing samples.
**Severity:** low→medium; reportable when it enables credential-stuffing/targeting →
`../auth`.

---

## 16. Timestamp, metadata & comment leaks

**What leaks:** `Last-Modified`/`ETag` reveal deploy timing; `Date` skew hints at server
TZ/location; HTML/JS comments leak TODOs, internal URLs, credentials, old endpoints;
document/image metadata leaks authors, software, internal paths (`06` §F7).
```bash
curl -s https://‹TARGET› | grep -oE '<!--.*?-->'
exiftool ‹downloaded-doc›.pdf | grep -iE 'Author|Producer|Software|Comment'
```
**Severity:** usually informational; occasionally a comment holds a live credential or an
unlinked admin path — then it jumps tier.

---

## Triage summary

| Class | Typical starting severity | Jumps high when… |
|-------|---------------------------|------------------|
| `.git`/source/source-map | High | history/source holds live secrets or bug-worthy code |
| `.env`/config/dotfile | High | contains a live privileged credential |
| Actuator heapdump / jolokia | High–Critical | yields live tokens/sessions or RCE |
| Debug console / profiler | Medium–Critical | exposes code-eval (RCE) |
| PII / verbose API | Medium–High | scales to many users / other users' data |
| Stack trace / verbose error | Low–High | leaks creds, queries, or a chainable path |
| Directory listing | Info–High | lists backups/DB dumps/secrets |
| Secrets in JS | varies | key is actually privileged (not a public browser key) |
| Version banner / headers | Info | maps to an exploitable CVE |
| User/email enumeration | Low–Medium | enables targeted credential attacks |
| Internal IP/host/path | Info | usable as SSRF target / origin-IP / chain |
| Metafiles, comments, timestamps | Info | leak an unlinked sensitive path or secret |

⚑ Always answer "what can an attacker now do that they couldn't?" — and when the answer
is a chain, report the chain (`07`), not the lone leak.
