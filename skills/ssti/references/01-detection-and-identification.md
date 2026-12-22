# Detection & Engine Identification

SSTI exploitation is **100% engine-specific** — a Jinja2 `__class__` chain is inert in
Twig, a Freemarker `?new()` is meaningless in Velocity. So the workflow is strictly
**detect → identify → exploit**, and most of your discipline goes into the first two
steps. Foundation: [PortSwigger — SSTI](https://portswigger.net/web-security/server-side-template-injection)
and [James Kettle, "Server-Side Template Injection"](https://portswigger.net/research/server-side-template-injection).

Symbols: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. Where SSTI lives

Any value the app feeds into a template string, not just the obvious `?name=`:
- query/body params rendered into a page, an email, a PDF/report, an invoice, an SMS;
- **profile/display fields** (name, bio, company, signature) rendered later server-side;
- **subject/body of notifications**, password-reset / welcome emails (templated);
- admin-configurable templates: email templates, "custom branding", **report builders**,
  CMS theme fields, "liquid/handlebars" merge-tag features, label printers;
- filenames, headers, and markdown that reach a server-side renderer;
- anything a low-code / marketing tool calls a "merge field", "variable", or "token".

⚑ The most valuable SSTI is in **template-editing features** the app deliberately exposes
to users (email builders, custom themes) — there the engine is intended to run, so the
only question is whether the sandbox holds.

## 2. The polyglot detection probe

Fire one value that triggers *every* common delimiter at once, wrapped in canaries so you
can spot partial evaluation in noisy output:

```
aaa${7*7}bbb{{7*7}}ccc<%=7*7%>ddd#{7*7}eee*{7*7}fff${{7*7}}ggg@(7*7)hhh~{}iii
```

Read the **raw** response and look for `49` (most engines), `7777777` (Jinja2 on
`{{7*'7'}}`), `64` (some `**`/`^` quirks), or a **leaked error string** naming an engine.
Any of these = template evaluation. Then immediately **isolate** which delimiter fired by
sending `{{7*7}}` and `${7*7}` and `<%=7*7%>` and `#{7*7}` separately — the polyglot only
tells you *something* evaluated, not which engine.

⚑ Use a non-trivial product like `7*7`→`49` rather than `1+1`→`2`; `2` collides with real
data far more often. For WAF-sensitive targets, `{{7*7}}` is enough to start.

## 3. Plaintext context vs code context

**Plaintext context** — your input is rendered as a standalone value:
```python
render_template_string("Hello " + request.args["name"])   # name = ${7*7}/{{7*7}}
```
Send the probe directly; a math result confirms SSTI.

**Code context** — your input is already embedded *inside* a template expression/string:
```python
render_template_string("{% set x='" + name + "' %}...")    # or  "{{ '"+name+"' }}"
```
A bare `{{7*7}}` renders **literally** here (it is inside a string). You must **break
out** of the surrounding quote/statement first:

```
▸ Code-context breakout, Jinja/Twig-ish:   name}}{{7*7}}        name'}}{{7*7}}        name"}}{{7*7}}
▸ Code-context breakout, ERB/EJS:          name%><%=7*7%>
▸ Code-context breakout, Freemarker:       name}${7*7}          name"]}${7*7}
▸ Statement/tag probe (engine-agnostic):   name<tag>  then  name}}<tag>  — a rendered/mangled <tag> hints at template handling
```

★ **Plaintext failing does not rule out SSTI.** Always retry with a breakout before
declaring a parameter clean. James Kettle's methodology explicitly tests both.

## 4. SSTI vs XSS vs CSTI

| | Evaluates where | Aim | Tell |
|---|---|---|---|
| **XSS** | browser (as HTML/JS) | script in victim origin | `<svg onload>` fires; `{{7*7}}` stays literal |
| **CSTI** (client-side TI) | browser (AngularJS/Vue template) | usually → XSS | `{{7*7}}`→`49` *in the browser*, no server round-trip needed; often `ng-app` present |
| **SSTI** | server (template engine) | RCE / file / SSRF | `{{7*7}}`→`49` already present in the **raw HTTP response** before JS runs |

⚑ Decide with the **raw response**: if `49` is already in the server's bytes, it is SSTI.
If it only appears after client JS evaluates it, it is CSTI (handle as XSS — see the `xss`
skill `08-framework-specific.md`). The same `{{7*7}}` probe serves both; *where* it
resolves is the whole distinction.

## 5. The engine-fingerprint decision tree (expanded)

```
Step A — which delimiter evaluated?
  {{ }}  → Jinja2, Twig, Nunjucks, Jinjava, Handlebars(no-math), Django(no-math), Go(no-math)
  ${ }   → Freemarker, Velocity(as $var/#set), Mako, Thymeleaf, Smarty, JSP-EL, Groovy GString
  <%= %> → ERB (Ruby), EJS (Node)
  #{ }   → Pug/Jade, Slim, Haml (Ruby), Thymeleaf(preprocessing __${}__)
  @( ) / @{ } → Razor (.NET)
  *{ } ~{ } #{ } @{ } → Thymeleaf dialect variants (Spring)

Step B — for {{ }} engines, send  {{7*'7'}} :
  7777777 → JINJA2 (Python)     — Python repeats the string
  49      → TWIG (PHP)          — PHP coerces '7' to int
  error   → NUNJUCKS / JINJAVA  — strict about str*int; go to Step C
  literal → HANDLEBARS / GO / DJANGO (no arithmetic at all)

Step C — confirm the {{ }} engine:
  Jinja2   : {{config}} or {{cycler}} or {{self}} renders a Flask/obj repr; {{[].__class__}} works
  Twig     : {{_self}} renders a Twig\Template object; {{dump(app)}} in dev
  Nunjucks : {{range}} exists; {{range.constructor}} is a Function  (Node)
  Jinjava  : Java-style; {{7*'7'}} errors; HubSpot/Jinjava stack in errors
  Handlebars: {{this}}/{{#each}} work, math does not; needs constructor/prototype chain
  Go       : {{.}} prints the data struct; {{printf "%d" 1337}} → 1337; {{len "ab"}} → 2
  Django   : {{7|add:7}} → 14 but {{7*7}} fails; {{settings}} blocked (sandboxed → info-disc)

Step D — for ${ } engines, distinguish:
  Freemarker: <#assign x=1>${x} works; ${"z".toUpperCase()} → Z; ${7*7} → 49
  Velocity  : #set($x=7*7)$x → 49; #set() / #foreach / $class present
  Mako      : ${7*7} → 49 AND <% %> runs Python; ${"".join(...)} Pythonic
  Thymeleaf : ${7*7} in Spring view; __${7*7}__::.x preprocesses; [[${7*7}]] inline
  Smarty    : {$smarty.version} leaks version; {math equation="7*7"}; a{*c*}b → ab (comment stripped)
  JSP/EL    : ${7*7} → 49 in a .jsp; ${pageContext} present
```

### Math-coercion fingerprints (one request each)

```
▸ {{7*'7'}}      → 7777777 Jinja2 | 49 Twig
▸ {{7*7}}        → 49 Jinja2/Twig/Nunjucks | literal Handlebars/Go/Django
▸ ${7*7}         → 49 Freemarker/Velocity/Mako/Smarty/Thymeleaf/JSP
▸ ${7*'7'}       → 49 Freemarker (coerces) ; error in strict engines
▸ <%= 7*7 %>     → 49 ERB/EJS
▸ #{7*7}         → 49 Pug/Slim/Haml
▸ @(7*7)         → 49 Razor
▸ {7*7}          → 49 Smarty(bare braces) ; nothing in most others
▸ {{7*7}}{{7*'7'}} combined on one line disambiguates Jinja2 (49 then 7777777) vs Twig (49 then 49)
```

## 6. Error-message fingerprinting

When math is blocked or the context is code, a deliberately broken expression often leaks
the engine via a stack trace or error string. Send an unbalanced/invalid token and read
the error:

```
▸ {{ or ${ or <%  (unterminated)            → "unexpected end of template", engine class in trace
▸ {{7/0}} / ${1/0}                           → ZeroDivisionError (Python), DivideByZero (.NET/Java)
▸ {{foobar}}                                 → "foobar is undefined" (Jinja2) vs "Variable foobar..." (others)
▸ {{''.__class__}}                           → works only in Jinja2-like Python engines
```

⚑ Error-based fingerprinting is unreliable when the app suppresses errors (prod) — fall
back to the math-coercion probes, which need no error output.

## 7. Confirming it is *server*-side and exploitable

1. Math result present in the **raw response** (not post-JS) → server-side.
2. Object access works: `{{config}}` / `{{_self}}` / `${7*7}` plus a method call like
   `${"x".toUpperCase()}` → the engine exposes host objects → likely RCE-able.
3. If only math works but object/attribute access is blocked → you may be in a **sandbox**
   (Django, Twig sandbox, `SandboxedEnvironment`) → go to `07-waf-sandbox-bypass.md` and
   check the engine **version** against the CVE list there.
4. No output at all but timing/behaviour changes → **blind** → `08-blind-and-oob.md`.

Next: pick your engine's deep-dive (`04`/`05`/`06`) and the catalog (`03`).
