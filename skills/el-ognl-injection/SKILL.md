---
name: el-ognl-injection
description: >-
  Deep reference for finding and exploiting Java Expression Language injection in
  web apps and APIs during authorized testing — OGNL, SpEL (Spring Expression
  Language), JSP/JSTL EL, and MVEL specifically (distinct from the template-engine
  classes in the ssti skill). Covers all four EL variants and exactly where each
  appears (Struts2 actions/params/tag attributes, Spring @Value / Spring Data
  @Query / Spring Security annotations / SpEL evaluators, JSP ${} and implicit
  objects, MVEL rule engines), every injection context and breakout, the detection
  probes ${7*7} / %{7*7} / #{7*7} / #{7*7} and how to tell EL from SSTI, a catalog
  of 60+ enumerated techniques, the full Struts2 OGNL CVE arc (S2-001, S2-013/016,
  CVE-2017-5638 S2-045/046 Content-Type, S2-048, S2-052 REST, CVE-2018-11776
  S2-057 namespace, CVE-2020-17530 S2-061 / CVE-2021-31805 S2-062, CVE-2023-50164
  S2-066 / CVE-2024-53677 S2-067 upload), SpEL CVEs (Spring Cloud Function
  CVE-2022-22963, Spring Data MongoDB CVE-2024-38807, Spring AI CVE-2026-22738,
  Spring Cloud Gateway CVE-2025-41253, Spring Security CVE-2026-59273), OGNL
  member-access / sandbox escapes across Struts versions, WAF / keyword / char
  evasion, copy-paste payload libraries incl. CVE-specific, impact escalation
  (RCE, file read/write, SSRF, secret theft) with a reporting checklist, and
  tooling (struts-pwn, nuclei, Burp). Use for OGNL/SpEL/EL/MVEL hunting, Struts /
  Spring exploitation, sandbox escape, payload crafting, triage, and writeups on
  in-scope / lab / CTF targets.
---

# Java Expression Language Injection (OGNL / SpEL / JSP-EL / MVEL)

EL injection is the evaluation of attacker-controlled input as a **Java expression
language** by a server-side evaluator. The bug is always the same shape: **untrusted
input is passed to an expression engine (OGNL / SpEL / JSP-EL / MVEL) as *code* rather
than as a *data value*.** Because these languages can reach arbitrary Java objects
(`java.lang.Runtime`, `ProcessBuilder`, reflection, the servlet context), EL injection
normally escalates from "my math evaluated" straight to **remote code execution** on
the server. Mastering it is 20% payloads and 80% *identifying which evaluator parses
your input and what the engine's sandbox lets you reach.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). OGNL/SpEL injection is typically **pre-auth RCE** — scope it
> tightly, never run destructive commands to "prove" it (use `id`/`whoami`/`hostname`
> or a `sleep`), mark RCE PoCs lab-only, and use your own OOB/callback host for blind
> confirmation.

## Boundary with the `ssti` skill (read this first)

This skill is the **Java expression-language** family. The `../ssti` skill owns the
**template engines** (Freemarker, Velocity, Thymeleaf, Groovy templates, Jinja2, Twig,
ERB, Handlebars, Razor, Go templates…). They overlap at two seams:

- **Thymeleaf / Spring MVC view names** evaluate SpEL inside `__${...}__` preprocessing
  and `th:*` attributes → that is in `../ssti` (`05-java-engines.md`), but the SpEL
  *payload* mechanics are here (`04-spring-spel.md`).
- **Freemarker / Velocity** can reach `freemarker.template.utility.Execute` and
  `Runtime` — the engine lives in `../ssti`, but when a Struts OGNL chain *instantiates*
  `freemarker.template.utility.Execute` (as S2-061 does) that payload is here.
- **Gadget overlap with `../deserialization`:** S2-052 (CVE-2017-9805) is an XStream
  deserialization bug in the Struts REST plugin, not OGNL — the XML gadget is in
  `../deserialization` (`03-java.md`); it appears here only as a signpost in the CVE arc.

Rule of thumb: **if the sink is a `.getValue()` / `.eval()` on an `OgnlUtil`,
`SpelExpressionParser`, `MVEL.eval`, or a JSP `${}`/`#{}` evaluation — it belongs here.
If the sink is `template.process()` / `render()` on a template string — it's `../ssti`.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- decide whether a reflection is **OGNL/SpEL/EL injection, plain SSTI, or just XSS**,
- **identify which EL engine** parses your input from one `${7*7}`/`%{7*7}`/`#{7*7}` probe,
- turn `7*7 → 49` into **RCE / arbitrary file read-write / SSRF / secret theft**,
- fire a **Struts2 CVE** payload (S2-045 Content-Type, S2-057 namespace, S2-061, upload CVEs),
- inject **SpEL** via `@Value`, Spring Data `@Query`, Spring Security annotations, or a
  framework that evals a header/param (Spring Cloud Function, Gateway, AI),
- escape an **OGNL member-access sandbox** (`_memberAccess`, excluded packages/classes)
  or a SpEL `SimpleEvaluationContext`,
- beat a **keyword/char filter or WAF** (no quotes, no `@`, no `new`, keyword blacklist),
- confirm **blind** EL injection with a time delay or an **OOB** callback,
- write it up with a minimal, safe PoC and the correct remediation.

## The one mental model — detect → identify → escape → execute

```
INPUT → [transport: URL path/param · body · Content-Type/header · cookie · JSON · stored field]
      → [is the value passed to an EL EVALUATOR, or just echoed/templated?]
      → ENGINE  (OGNL · SpEL · JSP-EL/JSTL · MVEL)
      → EXPRESSION EVALUATION  (math, property traversal, method calls, static refs)
      → SANDBOX  (OGNL _memberAccess + excluded pkgs/classes · SpEL EvaluationContext · EL ImportHandler)
      → HOST OBJECTS  (java.lang.Runtime · ProcessBuilder · reflection · ServletContext)
      → IMPACT  (RCE · file read/write · SSRF · config/secret dump)
```

Four questions, in order: **(1) Detect** — does an expression evaluate at all?
**(2) Identify** — *which* engine (payloads are engine-specific)? **(3) Escape** — is
there a sandbox between me and `Runtime`, and which bypass clears it? **(4) Execute** —
the engine-specific RCE/file/SSRF primitive.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | EL vs SpEL vs OGNL vs MVEL; where each appears; the `${7*7}`/`%{7*7}`/`#{7*7}` detection matrix; distinguishing EL injection from SSTI/XSS |
| `references/02-ognl-struts.md` | OGNL context, `%{}`/`${}` syntax, `#_memberAccess`/`#context` manipulation, the full Struts2 CVE arc with working payload shapes + version-dependent sandbox notes |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-spring-spel.md` | SpEL injection: `T(...)`/`new ProcessBuilder`, every Spring context (@Value, Spring Data, Spring Security, Cloud Function/Gateway/AI), CVE payloads |
| `references/05-jsp-el-and-mvel.md` | JSP/JSTL EL `${}`, implicit-object info leak & RCE paths, double-evaluation, and MVEL injection |
| `references/06-waf-and-sandbox-bypass.md` | OGNL member-access escapes across Struts versions, SpEL/EL sandbox escapes, string construction, char/encoding, keyword evasion |
| `references/07-exploitation-and-impact.md` | RCE, file read/write, SSRF, secret theft, blind/OOB, reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste Struts/SpEL/EL/MVEL library incl. CVE-specific |
| `references/09-methodology-and-tools.md` | Detection workflow + tooling (struts-pwn, struts-scan, nuclei, Burp, manual) |

## Fast triage decision tree

1. **Does a probe evaluate?** Spray the polyglot set and read the *raw* response:
   - `${7*7}` → **JSP/JSTL EL** or **SpEL** (both use `${}`); `49` means server-side eval.
   - `%{7*7}` → **OGNL / Struts2** (`%{}` is OGNL's forced-eval wrapper).
   - `#{7*7}` → **SpEL** (template `#{}`) or **JSF/Jakarta EL**; also a JSP *deferred* EL.
   - `${7*7}` returns `49` but `${7*'7'}` errors (not `7777777`) → Java EL, **not** Jinja/Twig.
   - Nothing reflects → go blind (`09`, `07`): time-delay / OOB probe.
2. **Which engine?** Use the fingerprint matrix in `01-fundamentals.md` (`#{}` vs `%{}`
   vs `${}`, error strings like `ognl.`, `SpelEvaluationException`, `ELException`,
   `org.mvel2`). The exploit is 100% engine-specific.
3. **Is there a sandbox?** Try a plain `Runtime` call; if it's blocked (OGNL
   `_memberAccess`, SpEL `SimpleEvaluationContext`), jump to `06-waf-and-sandbox-bypass.md`.
4. **Pick the minimal escape → prove execution → then weaponize + escalate** (`07`).

## Core principles that save requests

- **Probe with `7*7`, not `Runtime`.** A math probe is benign and tells you eval happens;
  a `Runtime` probe may trip a WAF and burn the finding before you've confirmed the engine.
- **Read the raw response**, never the rendered page, and watch for the *error class name*
  — it names the engine faster than any payload (`ognl.MethodFailedException`,
  `org.springframework.expression.spel.SpelEvaluationException`, `javax.el.ELException`,
  `org.mvel2.CompileException`).
- **Member access is the whole game in modern Struts/SpEL.** `7*7` almost always works;
  `Runtime` almost never does until you clear `_memberAccess` / excluded lists (`06`).
- **Version dictates the bypass.** The OGNL sandbox was tightened S2-003 → S2-020 →
  2.3.20 → 2.5.x; the working member-access reset differs per range (`02`, `06`).
- **Blind ≠ unexploitable.** Route to a collaborator with `URL`/`UTL_HTTP`-style callouts
  or a conditional `sleep` (`07`).

## Impact ladder (what to aim for in a report)

`7*7 → 49` (eval proof) → read a server property / class (`@java.lang.System@getProperty`) →
**OS command exec** (`id`/`whoami`, lab-only) → arbitrary **file read/write** (web-root
webshell drop) → **SSRF** / internal callout → dump framework secrets / tokens →
**full RCE** / reverse shell (lab-only) → pivot. Always state the *highest demonstrated*
impact with a safe, minimal PoC.

> Keep payloads scoped to the engagement. Use benign probes (`7*7`, `id`, `whoami`,
> `hostname`, `sleep`), your own collaborator host for OOB, and never run destructive
> commands or drop a live webshell on a shared target to "prove" RCE — a `whoami`
> capture or a scoped file read is proof enough for triage.
