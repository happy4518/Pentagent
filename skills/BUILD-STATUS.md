# Build Status — Web Vulnerability Skills Library

Autonomous overnight build. Each skill = `SKILL.md` + `references/` to the XSS
gold-standard depth (all types, every context, 50+ enumerated techniques, WAF/filter
bypass, exploitation & impact, methodology & tools, payload library).

Legend: ✅ done · 🚧 building (agent running) · ⬜ queued

| # | Skill | Status |
|---|-------|--------|
| 1 | xss | ✅ (80-technique catalog, 11 refs) |
| 2 | sqli | ✅ (70-technique catalog, 10 refs) |
| 3 | ssrf | ✅ (72-technique catalog, 11 refs) |
| 4 | idor | ✅ (74-technique catalog, 9 refs) |
| 5 | ssti | ✅ (71-technique catalog, 12 refs) |
| 6 | xxe | ✅ (72-technique catalog, 10 refs) |
| 7 | csrf | ✅ (72-technique catalog, 11 refs) |
| 8 | lfi-path-traversal | ✅ (66-technique catalog) |
| 9 | command-injection | ✅ (76-technique catalog) |
| 10 | auth | ✅ (92-technique catalog) |
| 11 | access-control | ✅ (98-technique catalog) |
| 12 | file-upload | ✅ (84-technique catalog) |
| 13 | deserialization | ✅ (66-technique catalog) |
| 14 | request-smuggling | ✅ (56-technique catalog) |
| 15 | cors | ✅ (52-technique catalog) |
| 16 | oauth-saml | ✅ (78-technique catalog) |
| 17 | jwt | ✅ (54-technique catalog) |
| 18 | graphql | ✅ (62-technique catalog) |
| 19 | prototype-pollution | ✅ (68-technique catalog) |
| 20 | open-redirect | ✅ (65-technique catalog) |
| 21 | race-conditions | ✅ (57-technique catalog) |
| 22 | web-cache | ✅ (57-technique catalog) |
| 23 | nosqli | ✅ (64-technique catalog) |
| 24 | clickjacking | ✅ (58-technique catalog) |
| 25 | business-logic | ✅ (61-technique catalog) |
| 26 | recon-info-disclosure | ✅ (65-technique catalog) |

## ✅ Phase 1 COMPLETE — 26 core skills built

- **1,790 enumerated `▸` techniques** across 26 catalogs (every catalog ≥ 50; range 52–98).
- **262 markdown files** total: 26 `SKILL.md` + 236 reference files.
- Each skill: all types/variants · every injection context/entry point · a 50+
  enumerated technique catalog · WAF/filter/defense bypass · exploitation & impact
  escalation · methodology & tooling · copy-paste payload library.
- PortSwigger foundation + advanced research (HackTricks, PayloadsAllTheThings, CVEs
  2024–2026, conference/vendor writeups) with inline markdown-link citations.
- Verified objectively: per-catalog `▸` counts match each count-check line (grep).

Counts by skill: xss 80 · sqli 70 · ssrf 72 · idor 74 · ssti 71 · xxe 72 · csrf 72 ·
lfi-path-traversal 66 · command-injection 76 · auth 92 · access-control 98 ·
file-upload 84 · deserialization 66 · request-smuggling 56 · cors 52 · oauth-saml 78 ·
jwt 54 · graphql 62 · prototype-pollution 68 · open-redirect 65 · race-conditions 57 ·
web-cache 57 · nosqli 64 · clickjacking 58 · business-logic 61 · recon-info-disclosure 65.

_Use any skill by reading its `SKILL.md`, or drop/symlink a folder into
`~/.claude/skills/` to load it by name._

---

## Phase 2 — extended vuln classes (second tier)

Same depth standard (target 50+ per catalog; honest maximum with no padding where a
class is genuinely smaller). Policy exclusions: no offensive DoS or supply-chain
*attack* skills; `redos` is detection/defense-framed.

Legend: ✅ done · 🚧 building · ⬜ queued

| # | Skill | Class | Status |
|---|-------|-------|--------|
| 27 | ldap-injection | LDAP Injection | ✅ (61-technique catalog) |
| 28 | xpath-injection | XPath / XQuery Injection | ✅ (65-technique catalog) |
| 29 | el-ognl-injection | Expression Language / OGNL (Struts, SpEL, JSP-EL) | ✅ (64-technique catalog) |
| 30 | ssi-esi-injection | Server-Side / Edge-Side Includes | ✅ (56-technique catalog) |
| 31 | xslt-injection | XSLT Injection | ✅ (63-technique catalog) |
| 32 | crlf-injection | CRLF / HTTP Response Splitting / header & log injection | ✅ (61-technique catalog) |
| 33 | host-header-attacks | Host Header Injection | ✅ (60-technique catalog) |
| 34 | email-header-injection | Email / SMTP / IMAP Header Injection | ✅ (70-technique catalog) |
| 35 | csv-formula-injection | CSV / Spreadsheet Formula Injection | ✅ (70-technique catalog) |
| 36 | websocket-security | WebSocket Security / CSWSH | ✅ (66-technique catalog) |
| 37 | client-side-misc | HTML/CSS injection, content spoofing, tabnabbing, postMessage, client-side path traversal | ✅ (55-technique catalog) |
| 38 | subdomain-takeover | Subdomain / Dangling-DNS / cloud takeover | ✅ (57-technique catalog) |
| 39 | crypto-attacks | Applied crypto (padding oracle, ECB, length-ext, nonce/IV reuse, weak PRNG) | ✅ (65-technique catalog) |
| 40 | redos | ReDoS & algorithmic-complexity (detection) | ✅ (64-technique catalog) |
| 41 | mass-assignment | Mass Assignment / Autobinding | ✅ (65-technique catalog) |
| 42 | http-parameter-pollution | HTTP Parameter Pollution | ✅ (56-technique catalog) |
| 43 | api-security | REST API Security (OWASP API Top 10) | ✅ (62-technique catalog) |
| 44 | prompt-injection-llm | LLM / GenAI App Security (prompt injection) | ✅ (68-technique catalog) |

## ✅ Phase 2 COMPLETE — 18 extended skills built

- **1,128 enumerated `▸` techniques** across 18 catalogs (every catalog ≥ 50; range 55–70).
- **168 markdown files** (18 `SKILL.md` + 150 reference files).
- Verified objectively: per-catalog `▸` counts match each count-check line and each agent's report (grep).

Counts by skill: ldap-injection 61 · xpath-injection 65 · el-ognl-injection 64 ·
ssi-esi-injection 56 · xslt-injection 63 · crlf-injection 61 · host-header-attacks 60 ·
email-header-injection 70 · csv-formula-injection 70 · websocket-security 66 ·
client-side-misc 55 · subdomain-takeover 57 · crypto-attacks 65 · redos 64 ·
mass-assignment 65 · http-parameter-pollution 56 · api-security 62 · prompt-injection-llm 68.

---

## 🏁 LIBRARY COMPLETE — 44 skills

- **44 vulnerability-class skills** (26 Phase 1 + 18 Phase 2).
- **2,918 enumerated `▸` techniques** total; every per-skill catalog ≥ 50 (range 52–98).
- **430 markdown files** (44 `SKILL.md` + 384 reference files + this file + README).
- Policy: `redos` is detection/defense-framed; no offensive DoS/supply-chain *attack* skills.
  Destructive/RCE/live-mail PoCs are marked lab/authorized-only; all callbacks use own-infra placeholders.

---

## 🛰️ Phase 3 — Recon system (2026-12-05)

6 skills: `recon` (hub) + `recon-rapid`, `recon-quick`, `recon-full-passive`, `recon-fast-active`, `recon-full-active`.
- Owner policy: **no port scanning** in any mode (naabu stage removed; probing = 80/443 only).
- Research: 4 parallel research agents → 39 hunter methodologies + 33 frameworks/standards (72) and
  77 researcher-attributed techniques + 2024–2026 tooling/syntax/surface survey.
- References (8, ~6.9k lines): 01 compendium (72) · 02 researcher catalog (91) · 03 passive (79) ·
  04 active (84) · 05 JS (43) · 06 modern surface 2026 (45) · 07 tooling/config · 08 triage (46).
- Scripts: `recon.sh` (5 modes incl. `rapid` pure-passive, 23 active stages, scope-gated, resumable, dry-run, time-boxed fast mode,
  version-aware amass/arjun), `scope.py`, `triage.py`, `dorks.py`, `jackpot_filter.py` + 79 jackpot paths.
- Verified: bash -n; dry-run of all 4 modes; unit tests of scope gate, triage, jackpot filter, SNI regex,
  parent-zone recursion, secret regex. Live-validated: `-m rapid` and `-m quick --no-probe` on example.com (3rd-party + DNS only). **Active modes not yet run against a live target** (env gates active probing).
