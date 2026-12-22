---
name: ssti
description: >-
  Deep reference for finding and exploiting Server-Side Template Injection
  (SSTI) in web apps and APIs during authorized testing. Covers both variants
  (plaintext vs code context), the SSTI↔CSTI boundary, the polyglot detection
  probe and the full engine-fingerprint decision tree, and every major engine's
  injection + breakout + RCE: Python (Jinja2, Mako, Tornado, Django-limited,
  Jinjava), PHP (Twig/Symfony, Smarty, Blade), Java (Freemarker, Velocity,
  Thymeleaf + SpringEL, Groovy), Ruby (ERB, Slim, Haml), JS/Node (Handlebars,
  Pug/Jade, EJS, Nunjucks, doT), Go (text/template & html/template), .NET
  (Razor). Includes a catalog of 65+ enumerated techniques, sandbox/WAF/filter
  bypass (|attr, keyword/dot/underscore filters, chr/char-code string building,
  SandboxedEnvironment & SecureFilter escapes), blind & OOB detection, and
  impact escalation (RCE, arbitrary file read/write, SSRF, secret theft, reverse
  shells) with a reporting checklist, copy-paste payload libraries, and tooling
  (tplmap, SSTImap, Burp). Use for SSTI hunting, engine fingerprinting, sandbox
  escape, payload crafting, triage, and writeups on in-scope / lab / CTF targets.
---

# Server-Side Template Injection (SSTI)

SSTI is the evaluation of attacker-controlled input as a **template expression** by a
server-side template engine. The bug is always the same shape: **untrusted input is
concatenated into a template string that the engine then compiles and executes**,
instead of being passed as a *data value* to a pre-compiled template. Because template
engines are mini-languages with access to the host language's objects, SSTI usually
escalates from "my math evaluated" to **remote code execution** on the server.
Mastering it is 20% payloads and 80% *identifying which engine parses your input and
what objects that engine lets you reach.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). SSTI is typically pre-auth RCE — scope it tightly, never run
> destructive commands to "prove" it (use `id`/`whoami`/`hostname` or a `sleep`), and
> use your own OOB/callback host for blind confirmation.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- decide whether a reflection is **SSTI, plain XSS, or client-side template injection (CSTI)**,
- **fingerprint the engine** from one `{{7*'7'}}`-style probe,
- turn `{{7*7}}→49` into **RCE / file read / SSRF / secret theft**,
- escape a **sandbox** (`SandboxedEnvironment`, Twig sandbox, Velocity SecureUberspector) or a **keyword/character filter** (no `_`, no `.`, no quotes, no `{{`),
- confirm **blind** SSTI with a time delay or an **OOB** callback when nothing reflects,
- write it up with a minimal, safe PoC and the correct remediation.

## The one mental model — detect → identify → exploit

```
INPUT → [transport: URL / body / header / cookie / JSON / stored field / filename]
      → [does the app render it THROUGH a template, or just echo it?]
      → TEMPLATE ENGINE  (Jinja2 | Twig | Freemarker | Velocity | ERB | Handlebars | Go | Razor | …)
      → EXPRESSION EVALUATION  (math, object traversal, builtins, plugins)
      → HOST LANGUAGE OBJECTS  (os / Runtime / child_process / System.Diagnostics …)
      → IMPACT  (RCE | file read/write | SSRF | config/secret dump)
```

Three questions, in order: **(1) Detect** — does a template construct evaluate at all?
**(2) Identify** — *which* engine (the exploit is 100% engine-specific)? **(3) Exploit** —
reach a host-language object and escalate. Skipping identification wastes requests and
fires payloads that can never work (a Jinja2 `__class__` chain does nothing in Twig).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-detection-and-identification.md` | The polyglot probe, plaintext vs code context, the full **engine-fingerprint decision tree**, SSTI vs XSS vs CSTI |
| `references/02-engines-overview.md` | Every engine by language: syntax, sandbox posture, how to detect each |
| `references/03-techniques-catalog.md` | **The enumerated 65+ technique catalog** — the core of this skill |
| `references/04-jinja2-python.md` | Jinja2 deep dive: `__class__`/`__mro__`/`__subclasses__`, cycler/lipsum/request/config gadgets, `\|attr` & subscript bypasses, `{% %}` without `{{ }}` |
| `references/05-java-engines.md` | Freemarker, Velocity, Thymeleaf + SpringEL, Groovy — injection, breakout, RCE, sandbox escape |
| `references/06-other-engines.md` | Twig, Smarty, Blade, ERB/Slim/Haml, Handlebars, Pug/EJS/Nunjucks/doT, Mako, Tornado, Razor, Go template |
| `references/07-waf-sandbox-bypass.md` | Sandbox escapes + keyword/dot/underscore/quote filters, char-code string building, encoding |
| `references/08-blind-and-oob.md` | Time-based and out-of-band detection/exfiltration when there is no output |
| `references/09-exploitation-and-impact.md` | RCE, file read/write, SSRF, env/secret theft, reverse shells, reporting checklist |
| `references/10-payloads-and-cheatsheet.md` | Copy-paste payload library per engine and per goal |
| `references/11-methodology-and-tools.md` | End-to-end workflow + tplmap, SSTImap, Burp, manual confirmation |

## Detection / identification decision tree (the classic fingerprint)

Send the **polyglot probe** first, in every parameter, then narrow with the tree:

```
PROBE:  ${7*7}{{7*7}}<%=7*7%>#{7*7}*{7*7}${{7*7}}@(7*7)#{7*7}~{}  (plus a canary, e.g. aXb{{7*7}}cYd)

Did ANYTHING evaluate (a 49 / 7777777 / 64 appears, or an error leaks an engine name)?
│
├─ NO  → not SSTI (or output-encoded). Re-test in code context: break the statement
│        with a trailing }} %> } and inject a tag; check for CSTI (client-side) instead.
│
└─ YES → which marker rendered? → send  {{7*7}}  and  ${7*7}  separately, then:

   {{7*7}} → 49 ?                         ${7*7} → 49 ?                 <%= 7*7 %> → 49 ?
   │                                      │                            │
   ├ send {{7*'7'}}                       ├ send ${7*7} + ${"z".join()} ├ Ruby ERB  → <%= `id` %>
   │   ├ 49         → TWIG (PHP)          ├ a{*c*}b strips?  → SMARTY   │  (also Slim #{}/Haml)
   │   │   confirm {{_self}}              ├ ${7*7}=49 & ${"foo".toUpper}  └ .NET? try @(7*7)=49 → RAZOR
   │   ├ 7777777    → JINJA2 (Python)     │     → FREEMARKER / VELOCITY
   │   │   confirm {{config}} / {{cycler}}│     distinguish:  <#assign>=FREEMARKER,
   │   ├ error only → NUNJUCKS (JS) or    │                   #set($x)=VELOCITY
   │   │   JINJAVA (Java) — test          └ ${7*7}=49 in Java web → maybe THYMELEAF/SpringEL:
   │   │   {{range.constructor(...)}} (JS)      try  __${7*7}__::.x  and  [[${7*7}]]
   │   └ nothing / literal {{7*7}}
   │       → HANDLEBARS / Go / Django (no math): see §below
   │
   └ {{7*7}} literal (no math) →
        {{.}} dumps a struct?        → GO text/template (confirm {{printf "%d" 1337}})
        {{7*7}} unchanged, {{this}}? → HANDLEBARS (JS)  (no math; needs constructor chain)
        Django? {{7|add:7}}→14 but {{7*7}} fails, {{settings}} blocked → DJANGO (sandboxed, info-disc only)
```

★ Key disambiguators to memorize:
- `{{7*'7'}}` → **7777777** = Jinja2; → **49** = Twig. (From PortSwigger's original research.)
- `${7*7}` evaluating (not `{{ }}`) ⇒ Freemarker / Velocity / Mako / Thymeleaf / Smarty.
- `<%= 7*7 %>` ⇒ ERB (Ruby) or EJS (Node); `#{7*7}` ⇒ Pug/Slim/Haml; `@(7*7)` ⇒ Razor (.NET).
- No math at all but construct is consumed ⇒ Handlebars, Go, or Django (info-disclosure-first).

Full branch logic, error-string fingerprints, and per-engine confirmers are in
`references/01-detection-and-identification.md` and `references/02-engines-overview.md`.

## Variants at a glance

- **Plaintext context** — your input is the whole value the template renders
  (`render("Hello " + name)`). Send `${7*7}`/`{{7*7}}` directly; a math result confirms.
- **Code context** — your input is already *inside* an expression
  (`render("{{'" + name + "'}}")`). You must **break out** of the quote/statement first:
  `name}}{{7*7}}` or `name"}}{{7*7}}`. Easy to miss — a non-evaluating `{{7*7}}` does not
  rule out SSTI.
- **SSTI vs CSTI** — if evaluation happens in the **browser** (AngularJS `{{ }}`, Vue),
  it is *client-side* template injection → treat as XSS (see the `xss` skill `08`). SSTI
  is server-side and aims at RCE. The probe is the same; *where* it evaluates differs.

## Impact ladder (what to aim for in a report)

```
{{7*7}} → 49  (evaluation proven)
 → read engine/config objects (Flask {{config}}, leak SECRET_KEY / env / DB creds)
 → arbitrary FILE READ (/etc/passwd, source, cloud creds) and SSRF via engine HTTP/include
 → arbitrary FILE WRITE (web-shell, cron, SSH key)
 → OS COMMAND EXECUTION (id / whoami)  → REMOTE CODE EXECUTION
 → reverse shell / internal pivot; if on an app server, often root-adjacent
```

Always report the **highest demonstrated** rung with a minimal, non-destructive PoC
(`id`, `cat /etc/hostname`, a `sleep`, or a read of a benign file).

## Core principles that save requests

- **Identify before you exploit.** One `{{7*'7'}}` tells you Jinja2 vs Twig; the whole
  exploit diverges from there. Guessing burns requests and trips WAFs.
- **Read the raw reflection,** not the rendered page — `49` can be hidden by surrounding markup.
- **Plaintext failing ≠ safe.** Re-test in code context with a breakout (`}}`, `%>`, `*/`).
- **Sandboxes leak.** `SandboxedEnvironment`, Twig's sandbox, Velocity's SecureUberspector
  all have documented escapes and fresh CVEs (`07`). Fingerprint the **version** first.
- **No quotes / no underscores / no `{{` is not a dead end** — char-code string building
  (`chr`, `(char)`, `lower_abc`), `|attr`, subscripts, and `{% %}`-only payloads exist (`07`).
- **Blind ≠ unexploitable.** Route to a `sleep` oracle or your own OOB host (`08`).

## Safety note

Keep PoCs scoped and reversible. Prefer `id`/`whoami`/`hostname`, a short `sleep` for
blind, and reading a single benign file over anything that writes, deletes, or touches
other tenants' data. Use own-infrastructure callbacks (`‹YOUR-OOB-HOST›`) for blind/OOB,
and never drop a persistent web-shell on a client system beyond what a single safe PoC
needs. Primary foundation: [PortSwigger Web Security Academy — SSTI](https://portswigger.net/web-security/server-side-template-injection)
and [James Kettle's original research](https://portswigger.net/research/server-side-template-injection).
