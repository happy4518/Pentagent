# Engines Overview — syntax, sandbox posture, detection

A map of the template engines you will meet, grouped by host language. For each:
**delimiters**, **sandbox posture** (does it even try to stop RCE?), and the **fastest
detect/confirm**. Deep exploitation lives in `04` (Jinja2), `05` (Java), `06` (everything
else). Sources: [PortSwigger research](https://portswigger.net/research/server-side-template-injection),
[HackTricks SSTI](https://book.hacktricks.xyz/pentesting-web/ssti-server-side-template-injection),
[PayloadsAllTheThings — SSTI](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection),
[Check Point 2024 SSTI survey](https://research.checkpoint.com/2024/server-side-template-injection-transforming-web-applications-from-assets-to-liabilities/).

Legend: **Sandbox posture** — ⛔ none (expr = RCE) · 🧱 opt-in sandbox (often escapable) ·
🔒 sandboxed by design (info-disc first).

---

## Python

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **Jinja2** (Flask) | `{{ }}` expr, `{% %}` stmt | 🧱 only if `SandboxedEnvironment`; Flask default = ⛔ | `{{7*7}}`→49, `{{7*'7'}}`→7777777, `{{config}}`, `{{cycler}}` |
| **Mako** (Pyramid) | `${ }`, `<% %>`, `<%! %>` | ⛔ runs arbitrary Python | `${7*7}`→49, `<%import os%>` runs |
| **Tornado** | `{{ }}`, `{% %}` | ⛔ allows `{% import %}` | `{{7*7}}`→49, `{% import os %}{{os.getpid()}}` |
| **Django DTL** | `{{ }}`, `{% %}` | 🔒 no arithmetic, no arbitrary attr | `{{7*7}}` fails, `{{7|add:7}}`→14, `{{settings}}` blocked |
| **Jinjava** (HubSpot, Java!) | `{{ }}`, `{% %}` | 🧱 allowlist; CVEs break it | Jinja-ish but Java stack on error; `{{7*'7'}}` errors |

- Jinja2 is the SSTI you will see most. Flask's `render_template_string` uses the **non**-
  sandboxed environment by default ⇒ `{{7*7}}` almost always means RCE is reachable.
- Django is sandbox-by-design: expect **information disclosure** (`{{request}}`, settings
  via a misused tag) rather than direct RCE.
- Jinjava looks like Jinja2 but runs on the JVM; gadgets differ (see CVE note in `07`).

## PHP

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **Twig** (Symfony) | `{{ }}` expr, `{% %}` tag | 🧱 sandbox extension opt-in; often off | `{{7*7}}`→49, `{{7*'7'}}`→49, `{{_self}}` |
| **Smarty** | `{ }` (bare braces!) | 🧱 `{php}` historically; `Security` policy | `{$smarty.version}`, `{math equation="7*7"}`, `a{*c*}b`→`ab` |
| **Blade** (Laravel) | `{{ }}` (escaped), `{!! !!}`, `@php` | ⛔ compiles to PHP if you control the template | `{{7*7}}` HTML-escaped; `@php system('id') @endphp` when `Blade::render($input)` |

- Twig unsandboxed ⇒ RCE via `_self.env` (≤1.x) or `filter`/`map`/`sort`/`reduce` (2.x/3.x).
- Smarty uses **single braces**, so it collides with CSS/JS — confirm with `{$smarty.version}`
  or the comment strip `a{*c*}b`→`ab`.
- Blade templates are normally files; real Blade SSTI needs `Blade::render()`/`compileString()`
  on user input (see CVE-2024-12583-style Twig-in-plugin cases too).

## Java / JVM

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **Freemarker** | `${ }`, `<#...>`, `[#...]` | 🧱 `?new()` restricted by `TemplateClassResolver`/`new_builtin_class_resolver` | `${7*7}`→49, `<#assign>` works, `${"z".toUpperCase()}`→Z |
| **Velocity** | `$var`, `#set`, `#foreach` | 🧱 SecureUberspector optional | `#set($x=7*7)$x`→49, `$class` present |
| **Thymeleaf** (Spring) | `${ }` `*{ }` `#{ }` `@{ }`, `[[ ]]`, `__${}__` | 🧱 expression-restricted; preprocessing bypasses | `[[${7*7}]]`→49, `__${7*7}__::.x` preprocesses |
| **SpringEL** (raw) | `#{ }` / `${ }` in Spring | ⛔ `T(...)` reaches any class | `#{7*7}`→49, `T(java.lang.Runtime)` |
| **Groovy** (templates/GString) | `${ }`, `<% %>` | ⛔ full Groovy | `${7*7}`→49, `${"id".execute().text}` |
| **JSP / EL** | `${ }`, `#{ }` | 🧱 limited EL; feature-dependent | `${7*7}`→49, `${pageContext}` |

- Freemarker and Velocity ship `Execute`/`ClassTool` gadgets that give RCE unless the host
  explicitly locks the class resolver.
- Thymeleaf RCE rides on **SpringEL** inside expression preprocessing (`__${...}__`) or
  inline `[[${...}]]`; fragment-expression tricks also apply.

## Ruby

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **ERB** | `<%= %>`, `<% %>` | ⛔ arbitrary Ruby | `<%= 7*7 %>`→49, `<%= \`id\` %>` |
| **Erubi/Erubis** | `<%= %>` | ⛔ | same as ERB |
| **Slim** | `#{ }`, `- code`, `= code` | ⛔ | `#{7*7}`→49, `#{\`id\`}` |
| **Haml** | `#{ }`, `= code` | ⛔ | `#{7*7}`→49, `= \`id\`` |

- All Ruby engines are effectively ⛔: Ruby has backticks (`` `id` ``), `%x()`, `system`,
  `IO.popen`, `Kernel.open("|cmd")` — any of them is RCE.

## JavaScript / Node

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **Handlebars** | `{{ }}`, `{{{ }}}`, `{{#...}}` | 🧱 no math; prototype access off ≥4.6 | `{{this}}` works, math does not; constructor/`lookup` chain |
| **Pug/Jade** | `#{ }`, `= code`, `- code` | ⛔ compiles to JS | `#{7*7}`→49, `#{global.process...}` |
| **EJS** | `<%= %>`, `<% %>`, `<%- %>` | ⛔ JS; options injection RCE (CVE-2022-29078) | `<%= 7*7 %>`→49, `settings` pollution |
| **Nunjucks** | `{{ }}`, `{% %}` | 🧱 but `.constructor` reachable | `{{7*7}}`→49, `{{range.constructor(...)()}}` |
| **doT** | `{{= }}` interp, `{{ }}` eval | ⛔ compiles JS | `{{=7*7}}`→49, `{{=process...}}` |
| **Lodash `_.template`** | `<%= %>`, `<% %>` | ⛔ | `<%= 7*7 %>`→49 |

- Node engines reach RCE through the JS object graph: `constructor.constructor` →
  `Function`, then `process.mainModule.require('child_process').execSync`.
- Handlebars is the odd one: no arithmetic, and modern versions block prototype access by
  default — RCE needs the right prerequisites (see `06` + the 2026 advisory note in `07`).

## Go

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **text/template** | `{{ }}`, `{{- -}}` | 🔒 only exported fields/methods of passed data; no arbitrary classes | `{{.}}` dumps struct, `{{printf "%d" 1337}}`→1337 |
| **html/template** | `{{ }}` | 🔒 + context-aware HTML auto-escaping | same, but output HTML-escaped (blocks reflected XSS) |

- Go SSTI is **gadget-limited**: you can only reach the methods/fields the developer
  passed in. Impact = field/secret leakage, or RCE **only** if a reachable method runs a
  command. See [Payatu — SSTI in Go](https://payatu.com/blog/ssti-in-golang/) and
  [Oligo — Go SSTI](https://www.oligo.security/blog/safe-by-default-or-vulnerable-by-design-golang-server-side-template-injection).

## .NET

| Engine | Delimiters | Sandbox | Detect / confirm |
|---|---|---|---|
| **Razor** (ASP.NET) | `@( )`, `@{ }`, `@expr` | ⛔ full C# when you control the `.cshtml`/`RazorEngine` string | `@(7*7)`→49, `@{ ... }` runs C# |
| **RazorEngine / RazorLight** | `@Model...`, `@{ }` | ⛔ (RazorEngine sandbox weak/escapable) | `@(7*7)`→49 |

- Razor SSTI typically needs `RazorEngine.Razor.Parse`/`RazorLight` compiling
  user-controlled template text; then it is arbitrary C# ⇒ `System.Diagnostics.Process`.

---

## Quick "is RCE realistic?" read

- ⛔ engines (Mako, Tornado, ERB/Slim/Haml, Pug, EJS, doT, Groovy, SpringEL, Razor,
  Freemarker/Velocity unlocked): a confirmed math eval is **effectively RCE** — go
  straight to the engine's deep dive.
- 🧱 engines (Jinja2+Sandbox, Twig+sandbox, Smarty Security, Handlebars, Thymeleaf):
  confirm eval, then attack the sandbox (`07`) and check the **version** against CVEs.
- 🔒 engines (Django, Go text/template): expect **info-disclosure / gadget-dependent RCE**;
  dump the data object first and hunt for a command-running method.
