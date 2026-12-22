# Methodology & tooling

A repeatable workflow for finding and confirming EL/OGNL/SpEL/MVEL injection, plus the
tools that make each step fast. Works for a single app or a wide bug-bounty scope. Legend:
`‹…›` placeholder · `⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Fingerprint the stack first
EL injection is framework-specific — knowing the stack narrows the engine before you send a
payload.
- **Is it Struts2?** Tells: `.action`/`.do` extensions, `struts.xml`, `org.apache.struts`
  in errors, `DWR`/`s:` tag markup, `Struts Problem Report` error page, the
  `struts.token`/`__checkbox` params. → OGNL.
- **Is it Spring?** Tells: `Whitelabel Error Page`, `X-Application-Context`,
  `/actuator/*` endpoints, `JSESSIONID` + `org.springframework` in stack traces,
  `spring-boot` favicon. → SpEL candidate (Cloud Function/Gateway/AI, Data, Security).
- **Plain JSP/JSF?** Tells: `.jsp`/`.jsf`/`.faces`/`.xhtml`, `javax.faces`/`jakarta.faces`,
  `ViewState`. → JSP/Jakarta EL.
- **Rule/personalization engine?** Unomi `/context.json`, Drools, OpenHAB, anything with a
  "rule"/"condition"/"script" field → MVEL candidate.
- Fingerprint the **version** (jar hashes, error banners, `pom`/`MANIFEST` leaks, favicon,
  known CVE probes) — it dictates the sandbox bypass (`06`).

### 2. Map every expression sink
- Proxy everything through **Burp** (or ZAP/Caido). Browse logged-in and out.
- Enumerate inputs: query/body params, **headers** (`Content-Type` is a first-class Struts
  sink), cookies, URL **path segments** (S2-057), JSON fields, multipart filenames, stored
  fields re-rendered through `%{}`/`${}` tags, Spring Data query params, rule-engine
  condition/action fields, annotation-driven authorization values.
- Pull and review JS/templates/JSPs for `%{...}`, `${...}`, `#{...}`, `@Query`,
  `parseExpression`, `MVEL.eval`, `@PreAuthorize`.

### 3. Detect — fire the eval probes ★
- Spray the polyglot set (`01`/`08` §0) into every input; read the **raw** response for
  `49`/`12321`, a changed behaviour, or an engine-specific **error class**.
- For Struts, test the **header** (`Content-Type: %{7*7}`) and **path** (`/${(111*111)}/`)
  channels explicitly — they're missed by body-only fuzzing and body-only WAFs.
- ⚑ A grep match for `49` is a lead, not a confirmation — verify it isn't a coincidental
  substring and that it round-trips only with the expression form.

### 4. Identify the engine + sandbox
- Disambiguate `${}`/`#{}` with `T(...)` (SpEL), `#context` (OGNL), `${pageContext}`
  (JSP-EL), `script::` (MVEL) — `01` matrix.
- Probe the sandbox: a plain `Runtime` call, `T(java.lang.Math).random()` (SpEL),
  `#_memberAccess` (OGNL). Note what's blocked.

### 5. Escape the sandbox → prove execution
- Pick the version-matched member-access reset / context escape (`06`), layer WAF evasion
  only on a *working* chain (`06` Part 4).
- Prove with a **safe** primitive first: a `sleep` delay, an OOB DNS hit, or `id` output —
  before anything heavier.

### 6. Escalate + document
- Climb the impact ladder to the realistic ceiling (`07`), then write it up with the
  reporting checklist (`07`).

---

## Tooling

### Struts-specific
- **struts-pwn** (`mazen160/struts-pwn` for S2-045; `struts-pwn_CVE-2018-11776` for S2-057)
  — fire-and-read CLI PoCs. Use only on authorized/lab targets.
- **struts-scan** — older multi-CVE Struts scanner (S2-005/009/013/016/019/032/045/046/048).
- **Metasploit** — `exploit/multi/http/struts2_content_type_ognl` (S2-045),
  `struts2_namespace_ognl` (S2-057), `struts2_rest_xstream` (S2-052), Gateway/Cloud modules.
- **hook-s3c CVE-2018-11776-Python-PoC** — minimal S2-057 PoC.

### Spring-specific
- **Nuclei** templates — `CVE-2022-22963` (Cloud Function), `CVE-2022-22947` (Gateway),
  `spring-boot-actuator` exposure, and newer SpEL CVEs as they land.
- **spring-boot actuator checks** — enumerate `/actuator/gateway/routes`, `/env`,
  `/mappings` to find the Gateway/Function/Data sinks.
- Manual SpEL PoC scripts (`curl` the routing-expression header / actuator route).

### Generic
- **Burp Suite** — Repeater for the header/path channels, Intruder for the probe set,
  **Collaborator** for blind DNS/HTTP confirmation, match/replace to inject the
  `Content-Type` payload across a crawl. A Burp MCP (if available in-environment) can drive
  Repeater/Intruder programmatically.
- **Nuclei** — templated detection for all the OGNL/SpEL CVEs above and generic EL probes.
- **interactsh / oast** — OOB callback host for blind confirmation (`07`).
- **ysoserial** — only for the S2-052 XStream/deserialization branch (`../deserialization`).

### Payload / reference sources
- Apache Struts **S2-xxx** advisories (`struts.apache.org/docs/s2-0xx.html`) — authoritative
  affected ranges and mechanics.
- Spring **security advisories** (`spring.io/security/CVE-…`) — per-CVE context and fix.
- PayloadsAllTheThings (`Server Side Template Injection` / `OGNL` sections), HackTricks
  (OGNL/SpEL pages), GitHub Security Lab OGNL writeups.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → fingerprint (Struts? Spring? JSF? rule engine?)
   → for Struts hosts: Content-Type %{7*7} + /${(111*111)}/ path probe across endpoints
   → for Spring hosts: actuator enumeration + routing-expression header probe
   → bucket by engine, confirm eval, then version-match the sandbox bypass
   → blind everywhere: Collaborator in Content-Type / custom headers / rule fields
   → manual escalation on confirmed eval only
```

**Blind everywhere:** append an OOB callout EL to the `Content-Type` and custom headers and
to rule/condition/query fields across the scope; let it marinate and watch the collaborator.

> ⚑ A scanner "vulnerable" verdict and a `49` reflection still need manual engine
> classification, a sandbox check, and a safe execution proof before you report. Keep all
> activity within authorized scope, respect rate limits and out-of-scope lists, and never
> run destructive commands or drop a live shell to "prove" it.
