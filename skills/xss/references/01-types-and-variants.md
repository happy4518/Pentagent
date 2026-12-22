# XSS Types & Variants

Every XSS is "input → sink → browser execution", but *where the input is stored* and
*who processes it* changes detection and exploitation. Know which variant you have —
it dictates your whole approach.

---

## 1. Reflected XSS (non-persistent)

Input in the request is echoed back in the **immediate** response and executed.
Classic vector: a search box, error message, or any parameter mirrored into HTML.

- **Transport:** usually a GET parameter (shareable link), but POST, headers
  (`Referer`, `User-Agent`), and cookies can all reflect.
- **Delivery:** victim must open an attacker-crafted request. For POST-only reflects,
  host an auto-submitting form; for header reflects you often need the victim's
  browser to send that header (or chain with another bug).
- **Detect:** send a unique canary, grep the raw response.
- ⚑ "Reflected but not exploitable" is usually a context/encoding problem, not a dead
  end — see `02-contexts-and-breakouts.md`.

## 2. Stored / Persistent XSS

Input is saved server-side and served to anyone who views the resource later —
comments, profile fields, filenames, support tickets, log viewers, admin dashboards.

- **Highest impact** because it hits other users (often privileged ones) with no
  social engineering.
- **Detect:** plant a canary, then browse every surface that might render it
  (public page, other user's view, moderation queue, admin panel, exported PDF,
  email notification).
- **Second-order:** input stored in one place, rendered unsafely in a *different*
  place with different encoding. Always check where stored data resurfaces.
- ⚑ Length limits, encoding-on-input vs encoding-on-output, and different renderers
  for the same field (web vs mobile vs email) create stored-only or
  one-surface-only XSS.

## 3. DOM-based XSS

The vulnerability is entirely in **client-side JavaScript**: a *source*
(`location`, `document.referrer`, `postMessage`, `window.name`, storage) flows to a
dangerous *sink* (`innerHTML`, `document.write`, `eval`, `setTimeout`, jQuery
`.html()`) without sanitization. The server may never see the payload (e.g. it's in
the URL `#fragment`, which browsers don't send).

- **Detect:** you cannot rely on HTTP responses. Review JS, use Burp **DOM Invader**,
  set DevTools breakpoints on sinks, trace tainted data.
- **Signature:** payload in `#fragment` or a client-only param, no server reflection,
  yet execution occurs.
- Full treatment: `references/06-dom-xss.md`.

## 4. Blind XSS

A stored XSS where **you never see the vulnerable page** — it renders in an internal
tool: admin panel, log viewer, CRM, SIEM, support agent console, analytics backend,
PDF/report generator, exception tracker.

- **Detect:** plant payloads that *call home* in every field that an internal user
  might read (name, address, User-Agent, Referer, form fields, file metadata).
- **Infra:** XSS Hunter–style callback host / Burp Collaborator / interactsh — capture
  the firing URL, DOM, cookies, origin, user-agent. See `10-exploitation-and-impact.md`.
- ★ Often the most valuable XSS because it lands in a high-privilege console.

## 5. Self-XSS

Payload only executes in the attacker's *own* session (e.g. a field only the user
themself ever renders). Not directly a vuln — **but a lead**:
- Chain with **CSRF** (set the malicious value in the victim's account).
- Chain with **login/session CSRF** (log the victim into *your* account to trigger it,
  then pivot).
- Chain with **clickjacking** to get the victim to paste/trigger it.
- Chain with **cache poisoning** to serve the self-XSS to others.
See `10-exploitation-and-impact.md` §Self-XSS escalation.

## 6. Mutation XSS (mXSS)

Markup that is *inert when parsed once* becomes dangerous when the browser
**re-serializes and re-parses** it (e.g. `innerHTML` roundtrip, or a sanitizer that
cleans a string the DOM later mutates). This is how most **sanitizer bypasses** work.

- Namespace confusion (`<svg>`/`<math>`/`foreignObject`), implicit tag
  closing/reopening, attribute re-interpretation on reparse.
- The engine behind DOMPurify bypasses — full detail in
  `references/07-mxss-and-sanitizer-bypass.md`.

## 7. Universal XSS (UXSS)

A flaw in the **browser or an extension** that defeats the Same-Origin Policy,
letting script run in *any* origin. Not an app bug — a browser/engine bug
(SOP bypass, PDF viewer, extension content-script injection). Out of scope for most
web programs but relevant for browser/extension bounties and CTF.

## 8. Client-Side Template Injection (CSTI)

Injection into a **client-side template engine** (AngularJS `{{ }}`, Vue mustache,
Handlebars, etc.). The engine *evaluates* the expression, so even a site that HTML-
encodes `< > "` can be popped via template syntax. Closely related to SSTI but runs
in the browser. See `references/08-framework-specific.md`.

## 9. Related / adjacent vectors (know the boundary)

- **Scriptless / CSS injection:** no JS executes, but CSS attribute selectors +
  dangling markup exfiltrate CSRF tokens, text, and attribute values. Useful when CSP
  blocks script. (`03` §F, `05-csp-bypass.md`.)
- **Content-Type / MIME sniffing XSS:** a `text/plain` or `application/json`
  response rendered as HTML because `X-Content-Type-Options: nosniff` is missing and
  the browser sniffs it. (`03` §G.)
- **Reflected File Download / HTML injection without JS:** markup injection that
  isn't full XSS but still phishes or defaces — note it, scope it honestly.
- **PostMessage XSS:** cross-origin `message` handler with no origin check writing to
  a sink (`06-dom-xss.md`).

---

## Quick comparison

| Variant | Where input lives | Who it hits | How you detect it |
|---|---|---|---|
| Reflected | request → immediate response | whoever opens the link | grep raw response |
| Stored | server DB/file | later viewers (often privileged) | plant canary, browse all surfaces |
| DOM | client JS only | current user (or via shared URL) | DOM Invader / JS review / breakpoints |
| Blind | server, internal UI | internal/admin user | out-of-band callback |
| Self | only attacker's session | nobody (until chained) | you see it, others don't |
| mXSS | sanitized string reparsed | viewers of "sanitized" content | reparse testing against the sanitizer |
| UXSS | browser/extension | any origin | engine/extension testing |
| CSTI | client template engine | template viewers | `{{expr}}` evaluation test |
