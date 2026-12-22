# Methodology & Tooling

A repeatable, **safety-first** workflow for hunting desync at scale, plus the tools that
make each step fast and byte-exact. Request smuggling is the one web class where the *probe*
can cause harm — the workflow is built around timing-first confirmation and
single-connection control.

---

## End-to-end workflow

### 1. Map the edge topology
- Identify the **front-end**: `Server`, `Via`, `X-Cache`, `CF-RAY`, `X-Amz-Cf-*`,
  `X-Served-By` headers; TLS fingerprint; error-page style. CDN/LB/WAF/reverse-proxy?
- Identify the **back-end**: a different `Server`/error style behind it (`01` §6).
- Determine **protocol**: does the edge speak **HTTP/2** to you? Does it **downgrade** to
  h1 upstream? (`04`.) Is upstream **keep-alive** (connection reuse) on?
- Note any **cache** in front (poisoning collateral) and whether routing is **first-request**
  scoped (`05` §8).

### 2. Timing-based detection (SAFE — always first)
- Run the **CL.TE** and **TE.CL** timing probes plus a control (`02`, `08`). A reproducible
  hang on one permutation and not the control = discrepancy.
- Let HTTP Request Smuggler's **Smuggle probe** sweep the permutation matrix automatically.
- Repeat each positive several times interleaved with a control to kill false positives
  (`02` §6).

### 3. Differential confirmation on a connection you own
- Prove you control the *next* request's parsing with a self-absorbed differential (`02`
  §2): attack request + your own follow-up on a **single connection**. The proof must be a
  response to *you* for a path *you* chose.

### 4. Classify + obfuscate
- Name the class (`03` §A). If both servers are TE-aware, work the **obfuscation matrix**
  (`07`) one variable at a time until exactly one flips (V-H or H-V).
- WAF blocking TE? Pivot to **CL.0 / 0.CL / Expect** (no TE). Edge speaks h2? Move to
  **H2.* / downgrade / CRLF / splitting** (`04`).

### 5. Weaponize toward a goal (safely)
- Pick the objective (`06`): control bypass → request capture → RQP → cache poisoning →
  ATO. Demonstrate the **highest** rung you can prove **against your own accounts/infra**.
- Keep the follow-up request yours; **never** poison a shared cache or run RQP against real
  users on a live target.

### 6. Document
- Byte-exact raw requests, the client used, timing evidence, self-absorbed differential,
  highest safe-demonstrated impact, blast radius, remediation (`06` checklist).

---

## Tools

### HTTP Request Smuggler (Burp extension) — the primary tool
PortSwigger's open-source extension, **v3.0** (2025). Install from the BApp Store.
- **Smuggle probe / Smuggle attack** — right-click a request → automated CL.TE/TE.CL timing
  + differential probes.
- **Permutation / parser-discrepancy engine** — mutates `Transfer-Encoding` (and other
  headers) through the full obfuscation matrix; reports **V-H** and **H-V** discrepancies.
- **Connection-state probe** — finds first-request routing / first-request validation
  (`05` §8).
- **HTTP/2 probes** — H2.CL, H2.TE, CRLF injection, request splitting (`04`).
- **High-risk parsing flags** — bare-LF header termination and similar RFC-permitted-but-
  dangerous behaviors.
- Bundles **Turbo Intruder** helper scripts (`0cl-find-offset.py`) and a **patched HTTP
  client** that sends bare-LF/Expect correctly (Burp Repeater may normalize them).

### Burp Suite (manual)
- **Repeater → "Send group in sequence (single connection)"** — the core safe-PoC control:
  attack + your follow-up on one socket. Use the **HTTP/2 tab** + Inspector to add raw h2
  headers (including CRLF in values).
- **Disable "Update Content-Length"** (Repeater options) for byte-exact bodies.
- **Collaborator** — OAST for blind confirmation (e.g. a smuggled request that calls back).

### Turbo Intruder
- Scriptable single-connection / pipelined engine (`08` skeleton). Set
  `concurrentConnections=1`, `requestsPerConnection=N`, `pipeline=False` to keep the smuggle
  on a socket you own. Essential for pause-based desync, 0.CL offset finding, and high
  request-count attacks (GitLab RQP took ~27k requests).

### h2csmuggler
- `h2csmuggler.py -x https://‹TARGET›/ ‹path›` — detects and exploits h2c upgrade tunnelling
  past a proxy (`04` §8). Request-tunnelling only; bypasses FE access controls.

### smuggler.py (defparam)
- Standalone Python CL.TE/TE.CL/TE.TE scanner for quick triage across many hosts outside
  Burp. Feed a request file; it runs the mutation set and reports likely discrepancies.
  Treat its hits as leads → confirm with timing + differential in Burp.

### Supporting recon
- `httpx` / `httprobe` (live hosts, protocol, `Server`), `katana`/`gau` (paths for CL.0
  gadgets and cache keys), `nuclei` (templated known-CVE desync checks).

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts (httpx: note Server + h2 support + via/cdn)
  → bucket by edge stack (CDN/LB/WAF) — same stack ⇒ same likely class
  → smuggler.py / HTTP Request Smuggler timing sweep (SAFE) across the scope
  → for each timing hit: single-connection differential confirm in Burp
  → classify + obfuscate (07) per stack
  → weaponize the strongest (control bypass / capture) on YOUR accounts
  → one clean, byte-exact, single-connection PoC per finding
```

- **Group by edge stack:** a desync in one AWS-ALB/Akamai/Cloudflare-fronted host often
  generalizes to others on the same stack — but **confirm each** (configs differ; GCP LB
  TE.0 depended on being set to HTTP/1.1).
- **Prefer CL.0/0.CL/Expect sweeps** where WAFs block TE — highest hit rate on modern edges.
- **Keep a stack→CVE map:** AWS ALB (H2.TE bypass of Desync Guardian), Akamai
  (CVE-2025-32094 obfuscated Expect→CL.0), Apache (CVE-2022-22720), Cisco ASA
  (CVE-2022-20713), Cloudflare/Pingora (H2.0, patched 2025).

---

## Safety & ethics controls (non-negotiable on live targets)

- **Timing-only on anything you can't fully control.** A timing hang harms no one.
- **Single connection you own** for every disruptive proof; never leave a poisoned socket
  for a stranger.
- **No shared-cache poisoning, no RQP against real users.** Demonstrate in a lab, on a
  self-keyed path, or in a program-approved window. The *capability* + a safe scoped demo
  is the report.
- **Respect rate limits & scope.** High-request attacks (RQP, char-walking) can look like a
  DoS — coordinate.
- **Prefer end-to-end HTTP/2 as the remediation headline** — it removes the ambiguity class
  entirely.

> ⚑ A scanner "discrepancy" is a lead, not a finding. Only a reproducible timing delta plus
> a self-absorbed differential response (and, for impact, a safe scoped demo) belongs in a
> report. Keep all activity inside the authorized scope.

---

## Key references

- [HTTP Desync Attacks: Request Smuggling Reborn](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn) — Kettle, 2019 (CL.TE/TE.CL/TE.TE)
- [HTTP/2: The Sequel is Always Worse](https://portswigger.net/research/http2) — Kettle, 2021 (H2.*, downgrade, RQP, tunnelling)
- [Browser-Powered Desync Attacks](https://portswigger.net/research/browser-powered-desync-attacks) — Kettle, 2022 (client-side desync, CL.0, pause-based, connection-state)
- [Unveiling TE.0 HTTP Request Smuggling](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/) — Bugcrowd, 2024 (TE.0, GCP LB)
- [HTTP/1.1 Must Die: The Desync Endgame](https://portswigger.net/research/http1-must-die) — Kettle, 2025 (0.CL, double-desync, Expect, V-H/H-V, CVE-2025-32094)
- [Conquering the 0.CL Challenge](https://portswigger.net/blog/http-1-1-must-die-conquering-the-0-cl-challenge) — 0.CL deep-dive
- [Web Security Academy: Request smuggling](https://portswigger.net/web-security/request-smuggling) — labs + topic
- [Bishop Fox: h2c smuggling](https://bishopfox.com/blog/h2c-smuggling-request) · [Assetnote: h2c in the wild](https://assetnote.io/resources/research/h2c-smuggling-in-the-wild)
- [HackTricks: HTTP Request Smuggling](https://book.hacktricks.xyz/pentesting-web/http-request-smuggling) · [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
