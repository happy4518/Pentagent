# BlackArc as a bug-hunting machine

BlackArc is set up as a red-team / bug-hunting platform: a lead agent that plans an engagement and delegates to a
squad of specialists, each backed by a deep skills arsenal and a full set of offensive tools. This page explains
how those pieces fit and how to run an engagement.

> **Authorized testing only.** Everything here is for assessing targets you own or are explicitly allowed to test
> (your own apps, a bug-bounty program's in-scope assets, a lab such as PortSwigger's `ginandjuice.shop`). Every
> agent is told that scope is law and to refuse out-of-scope or third-party hosts. Keep it that way.

## Two crews

- **Blackpearl Crew** (imported, recommended) — a tuned bug-bounty crew: **Blackpearl Master** leads **Recon, Access
  Control Hunter, Injection Hunter, Auth Hunter, API Hunter, Client-side Hunter**, and a **Validator** that
  reproduces every finding and kills false positives. Imported from the blackpearl install with their full prompts,
  on Claude Opus 4.8. Run it from Tasks → Multi → **Blackpearl Crew**.
- **Red Team** (seeded) — the built-in squad below. Simpler; a good fallback or starting point.

Both use the same tools and skills. If you only want one, keep the Blackpearl Crew.

## The hunt tools

Beyond the toolkit's web/recon/offense tools, the crew has a dedicated **Hunting** tool group (`hunt_tools.py`):
`scope_check`, `subdomains_passive` (crt.sh + HackerTarget), `wayback_urls`, `js_analyze` (endpoints + secrets in
JS), `tech_fingerprint`, `cve_lookup` (NVD), `authz_compare` (the IDOR/BOLA A/B/anonymous check), `cvss_score`,
`recon_tools`, and the Validator's `list_findings` / `set_finding_status` (findings carry a status —
new/confirmed/false_positive/needs_info/duplicate — plus a CVSS vector and the validator's note).

## The squad

Seeded on first start as the team **Red Team** (lead + 7 specialists, Cross mode on so they share findings and
hand off what they cannot crack). They run on **Claude Opus 4.8** (Anthropic) when a key is set up, otherwise the
NVIDIA model as a fallback. Change the model per agent on the Agents page.

> **Cost.** Opus is powerful but expensive, and a security run is token-heavy (a single recon pass ran to hundreds
> of thousands of input tokens). A full squad engagement on Opus can use a large share of a small credit balance.
> To stretch credit, keep recon/discovery on a cheaper model (NVIDIA, Haiku) and reserve Opus for the specialists
> that need deep reasoning.

| Agent | Owns | Skills it loads |
|---|---|---|
| **Red Lead** | Plans the engagement, delegates by surface, verifies, writes the report | — (orchestrates) |
| **Recon specialist** | Attack-surface mapping, subdomains, endpoints, tech, info disclosure | recon, recon-info-disclosure |
| **Auth specialist** | Login, session, password reset, OTP/2FA/MFA, OAuth/SAML, JWT | auth, jwt, oauth-saml |
| **Injection specialist** | SQLi, NoSQLi, command injection, SSTI, XXE, LDAP/XPath, EL/OGNL, SSI/ESI, XSLT, deserialization | the 11 injection skills |
| **Client-side specialist** | XSS, CSRF, CORS, clickjacking, open redirect, prototype pollution, client-side, CSV/email-header injection | the 9 client-side skills |
| **Access & logic specialist** | IDOR, access control, privilege escalation, mass assignment, business logic, race conditions, HPP | the 6 access/logic skills |
| **Server-side specialist** | SSRF, request smuggling, host-header attacks, file upload, LFI/traversal, web cache, CRLF, ReDoS, subdomain takeover | the 8 server-side skills + subdomain-takeover |
| **API & crypto specialist** | REST/GraphQL/WebSocket API flaws, weak crypto, prompt injection | api-security, graphql, websocket-security, crypto-attacks, prompt-injection-llm |

The lead decides which specialist a lead belongs to and hands it over with the endpoints/parameters to test and
the skill(s) to load. The specialist clusters cover the 45 vulnerability-class skills; the 5 recon-pipeline
variants (`recon-quick`, `recon-rapid`, `recon-fast-active`, `recon-full-active`, `recon-full-passive`) are also in
the arsenal and loadable on demand by any agent.

## The skills arsenal

The 50 web-security skills live at **`/home/ram/skills`** (one folder per class: recon, auth, sqli, xss, ssrf, idor,
ssti, xxe, graphql, …), each a `SKILL.md` plus reference files with techniques, surfaces and payloads.

That folder is wired in as the engine's *bundled skills source* (`config.ARSENAL` sets `HERMES_BUNDLED_SKILLS`),
so on start the skill sync installs it into `data/home/skills`, the Skills page lists it, and any agent with the
`skills` toolset can load any skill by name. To point at a different arsenal, set `BLACKARC_ARSENAL`.

An agent **loads** a skill with its skills tool before testing — it is a living reference the agent re-reads, not
a fixed prompt. This is how "the Master decides which agent, and each specialist fetches its skill from the
arsenal" works in practice.

## The tools

Specialists get the `terminal`, `toolkit`, `web`, `file`, `code_execution`, `skills`, `todo` and `memory` toolsets.

- **Installed CLIs** (via `terminal`): nmap, nuclei, httpx, subfinder, amass, ffuf, gobuster, sqlmap, nikto,
  whatweb, dnsx, naabu, katana, gau, waybackurls, dalfox. The agent runs these in its own per-chat working folder.
- **Built-in toolkit** (on the Tools page, each with a Try-it form and an on/off switch):
  - Web: `http_request`, `security_headers`, `page_links`, `url_parse`
  - Network: `dns_lookup`, `tls_certificate`
  - **Recon**: `content_discovery` (sensitive-path sweep), `dns_bruteforce` (subdomain discovery), `port_scan`
  - **Offense**: `reflect_probe` (parameter-reflection / XSS signal), `cors_check` (exploitable-CORS check)
  - Encoding: `encode_decode`, `hash_text`, `jwt_decode`
  - Data: `json_query`, `regex_extract`, `text_diff`, `calculator`, `random_generate`, `time_convert`
  - Reporting: `report_finding` (records a finding for the Findings list)

The toolkit tools are bounded (timeouts, capped request counts) and never crash a run; they are for assessment,
not flooding.

## Running an engagement

**A full squad run (recommended):** Tasks → New task → Multi → team **Red Team**. Describe the target and the
scope precisely, e.g.:

> In scope: `app.example.com` and `api.example.com` only. Do a full web assessment: map the surface, then test
> auth, access control, injection, client-side and server-side classes. Report confirmed findings with
> reproduction and fixes. Out of scope: everything else.

The lead runs recon first, delegates by surface, lets findings flow between specialists, verifies, and writes a
report. Watch it live; results and findings land under the task's Running / Results / Findings tabs.

**One specialist:** Tasks → New task → Single → pick the specialist (e.g. Recon specialist). Good for a focused
pass or to re-test one class.

**In chat:** open a chat with any specialist or the Red Lead to drive it interactively; the same tools and skills
are available. Use the Cross switch or "Cross-check this" to get multi-model reasoning on a tricky result.

## Scope and safety

- Name the in-scope hosts explicitly in every task. The agents refuse out-of-scope targets, but you set the scope.
- These are active tools. Only point them at targets you are authorized to test.
- Keep runs bounded — the tools and prompts avoid flooding; do not rewrite them into a stress test.
- A good authorized lab to try the setup end to end is PortSwigger's `https://ginandjuice.shop`.
