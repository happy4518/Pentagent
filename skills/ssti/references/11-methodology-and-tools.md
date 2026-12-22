# Methodology & Tooling

A repeatable end-to-end workflow for hunting SSTI, plus the tools that make each step
fast. Works for a single app or a wide bug-bounty scope. The spine is always
**detect → identify → exploit**; tooling accelerates it but **manual confirmation of the
engine and a benign eval is mandatory** before you report.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or ZAP/Caido). Browse logged-in and logged-out.
- Enumerate every input that could reach a renderer: query/body params, JSON/XML fields,
  headers (`Referer`, `User-Agent`, `X-Forwarded-*`), cookies, path segments, filenames,
  document metadata, and **stored** fields (name, bio, company, email subject).
- Flag **template-ish features** explicitly: email/report builders, "merge tags", custom
  themes/branding, Liquid/Handlebars/Twig config fields, PDF/invoice generators,
  notification templates. These are where the engine is *meant* to run.

### 2. Detect (both contexts)
- Inject the **polyglot probe** (`03` §A1) into every input; grep raw responses for `49`
  / `7777777` / engine error strings.
- For non-reflecting inputs, plant a **time/OOB** probe (`08`) and watch your collaborator.
- Re-test promising params in **code context** with a breakout (`‹v›}}{{7*7}}`) before
  marking them clean.

### 3. Identify the engine ★
- Narrow with `{{7*'7'}}` and the `${ }`/`<%= %>`/`#{ }`/`@( )` splits (`01` §5).
- Confirm with an engine-specific tell: `{{config}}`/`{{cycler}}` (Jinja2), `{{_self}}`
  (Twig), `<#assign>`/`#set` (Freemarker/Velocity), `[[${7*7}]]` (Thymeleaf),
  `{$smarty.version}` (Smarty), `{{.}}` (Go).
- **Fingerprint the version** where possible (error pages, `Server`/framework headers,
  dependency leaks) — it decides which sandbox CVE applies (`07`).

### 4. Exploit + escalate
- Jump to the engine deep-dive: `04` (Jinja2/Python), `05` (Java), `06` (PHP/Ruby/Node/Go/
  .NET). Fire the canonical gadget, then the catalog (`03`).
- Blocked? Climb the bypass ladder (`07`): filter vs sandbox, char-code/`|attr`/concat.
- Prove impact with a **benign** command, then escalate to file read / SSRF / RCE (`09`).
- No output? Time delay + OOB (`08`).

### 5. Document
- Minimal reproducible PoC (`{{7*7}}→49` + one escalation), raw request/response, engine +
  version, variant, highest demonstrated impact, remediation (`09` checklist).

---

## Tools

### Automated SSTI scanners
- **SSTImap** ([github.com/vladko312/SSTImap](https://github.com/vladko312/SSTImap)) — the
  maintained Python 3 successor to tplmap. Detects and exploits SSTI across many engines
  (Jinja2, Mako, Tornado, Twig, Smarty, Freemarker, Velocity, Pug, Nunjucks, Jade, ERB,
  Slim, Dust, …), with blind mode and an OS-command/shell stage. Good first automated pass:
  `sstimap -u 'https://‹target›/?name=*'` (the `*` marks the injection point).
- **tplmap** ([github.com/epinna/tplmap](https://github.com/epinna/tplmap)) — the original
  (Python 2, less maintained): `tplmap.py -u 'https://‹target›/?q=*' --os-shell`. Supports
  blind injection and sandbox-escape plugins.
- **Nuclei** — templated checks for known SSTI endpoints/CVEs; good at scale across a scope.
- **Burp scanner / active audit** — flags reflected template evaluation; verify manually.
- **Tinja / ssti-scanner / various `gf` patterns** — lightweight reflected-probe sprayers.

⚑ Scanners confirm *evaluation*, not the exact engine or the right gadget — and they can
fire noisy/intrusive payloads. In client/BB work, prefer running the detection probe
yourself and reserving `--os-shell` for a confirmed, in-scope target.

### Manual / proxy
- **Burp Suite** — Repeater (one-metachar-at-a-time context work), Intruder (spray the
  polyglot across params), **Collaborator** (blind/OOB), match/replace for header
  injection. **Caido**/**ZAP** are fine alternatives.
- **interactsh** (`interactsh-client`) — self-hostable OOB for DNS/HTTP callbacks when you
  don't want Collaborator.

### Recon / input discovery (wide scope)
- `katana`, `hakrawler`, `gospider` (crawl); `gau`, `waybackurls` (historical URLs);
  `paramspider`, `arjun`, `x8` (parameter discovery); `qsreplace`/`uro` (inject + dedupe).

### Payload / reference sources
- [PortSwigger Web Security Academy — SSTI](https://portswigger.net/web-security/server-side-template-injection)
  (labs + methodology) and [Kettle's research](https://portswigger.net/research/server-side-template-injection).
- [PayloadsAllTheThings — Server Side Template Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection).
- [HackTricks — SSTI](https://book.hacktricks.xyz/pentesting-web/ssti-server-side-template-injection).
- [YesWeHack — advanced SSTI / RCE everywhere (2025)](https://www.yeswehack.com/learn-bug-bounty/server-side-template-injection-exploitation),
  [Intigriti — SSTI guide](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-server-side-template-injection-ssti),
  [Check Point — 2024 SSTI survey](https://research.checkpoint.com/2024/server-side-template-injection-transforming-web-applications-from-assets-to-liabilities/).

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → extract params + find stored/template features
   → spray the polyglot {{7*7}}/${7*7}/<%=7*7%>/#{7*7} across all params (Intruder/qsreplace)
   → grep raw responses for 49 / 7777777 / engine errors
   → plant blind time+OOB probes in headers & stored fields everywhere; let it marinate
   → on any hit: identify the engine manually, then SSTImap/manual to confirm + escalate
```

Example glue (reflected sweep; verify each hit by hand):
```bash
gau ‹domain› | uro | grep '=' | qsreplace '{{7*7}}' \
  | while read u; do curl -sk "$u" | grep -q '49' && echo "EVAL? $u"; done
# then: isolate the delimiter, run {{7*'7'}}, identify the engine, confirm execution.
```

**Blind everywhere:** append a time/OOB probe (`08`) to `User-Agent`/`Referer`/
`X-Forwarded-For` and to free-text/stored fields across the whole scope.

> ⚑ An automated "evaluated" hit still needs manual engine identification and a benign
> execution proof before you report it. Keep all activity within the authorized scope,
> respect rate limits and out-of-scope lists, and reserve `--os-shell`/reverse shells for
> targets where that is explicitly permitted.
