# Referer & Origin Bypass

Some apps defend CSRF by checking where the request *came from* — the `Referer` or
`Origin` header. Both are **browser-set and not forgeable by a cross-site page**, so
when correctly enforced they're a decent defense. But they fail in two classic ways:
the check is **skipped when the header is absent**, or the **allowlist match is
sloppy**. ([PortSwigger: bypassing Referer-based defenses](https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses))

`Origin` is the stronger of the two (scheme+host+port, sent on cross-origin writes,
no path/query). `Referer` is richer (full URL) but privacy features strip it, which
is exactly what makes "skip if absent" dangerous.

---

## §1 — Validation only runs when the header is present

The server checks `Referer`/`Origin` **only if it exists**, and treats a missing
header as trusted. Strip the header and the check is skipped. ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses))

**Suppress `Referer`:**
- Meta referrer policy on the exploit page:
  ```html
  <meta name="referrer" content="no-referrer">
  ```
- Response header when you control the server:
  ```
  Referrer-Policy: no-referrer
  ```
- Per-link/area: `rel="noreferrer"`, or load via an anchor with
  `referrerpolicy="no-referrer"`.
- From a `data:`/`blob:` document (no Referer, and `Origin: null`).

**Suppress `Origin`:** harder — browsers send `Origin` on all cross-origin POSTs.
But you get `Origin: null` from a **sandboxed iframe**, a `data:` URL, or across
certain redirects (§5). If the server trusts `null`, that's the bypass.

## §2 — Allowlist **prefix** / `startsWith` flaw

The server accepts the Referer if it *starts with* the expected domain. Register a
domain that **begins with** the target name as a subdomain of yours:
([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses))
```
http://‹target›.com.attacker.test/csrf.html
            └── Referer starts with "http://‹target›.com" → passes
```

## §3 — Allowlist **substring** / `contains` flaw

The server accepts the Referer if it *contains* the target domain. Put the target in
your **query string** (or path): ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses))
```
http://attacker.test/csrf.html?‹target›.com
```
⚑ Browsers **trim the query string from `Referer` by default**, which breaks this in
a real browser even though it passes in Burp. Send the **full** URL by serving the
exploit with:
```
Referrer-Policy: unsafe-url
```
(Then the query — with the target domain — is included in `Referer`.)

## §4 — Allowlist **suffix** / `endsWith` flaw

The server accepts if the Referer *ends with* `target.com`. Options:
- Register a look-alike apex: `https://eviltarget.com/` (ends with `target.com` only
  if the check forgets the dot — test `nottarget.com` too).
- Place the string at the end via fragment/path tricks depending on how the app
  parses: `https://attacker.test/x#.target.com` or a path segment, when the check
  runs against an unparsed string.
- ⚑ The robust fix the app *should* use is a parsed-host exact/suffix-with-dot match;
  naive `endsWith("target.com")` also matches `eviltarget.com`.

## §5 — `Origin: null` acceptance

Several contexts emit `Origin: null`:
- **Sandboxed iframe:** `<iframe sandbox="allow-forms allow-scripts" src="...">` —
  requests from inside carry `Origin: null`.
- **`data:` / `blob:` document.**
- **Redirect-laundered requests** (e.g. after a cross-origin 307, `06` §6).
- **`file:` origins** and some privacy modes.

If the server's allowlist contains `null` (a common dev mistake copied from CORS
configs), fire the PoC from a sandboxed iframe:
```html
<iframe sandbox="allow-forms allow-scripts allow-same-origin" srcdoc='
  <form action="https://‹target›/action" method="POST">
    <input name="x" value="1"></form>
  <script>document.forms[0].submit()<\/script>'></iframe>
```
⚑ `allow-same-origin` + `allow-scripts` together re-grant a real origin; drop
`allow-same-origin` to keep `Origin: null`.

## §6 — Origin/Referer check on the wrong requests

The app checks the header on some routes but not the state-changing one, or only on
`POST` not `GET`/override (`04` §1). Map which endpoints enforce it; route the action
through an unchecked verb/path. Overlaps with method-override (`03` §B10, §C3).

## §7 — Leaking the Referer to steal secrets (bonus)

Flip side: if the app puts a **token in the URL**, the `Referer` of any resource the
page loads **leaks** it to third parties. Host an image/CSS on the token-bearing
page's flow and read the token from your logs, then replay it (`04` §9). Also check
`Referrer-Policy`-less pages that leak tokens to analytics/CDNs.

---

## Testing checklist

1. Does removing `Referer` (meta `no-referrer`) still succeed? → §1.
2. Does removing/`null`-ing `Origin` (sandboxed iframe) still succeed? → §1/§5.
3. Does `…‹target›.com.attacker.test` pass? → §2 (prefix).
4. Does `…attacker.test/?‹target›.com` pass (with `unsafe-url`)? → §3 (substring).
5. Does `eviltarget.com` / `attacker#.target.com` pass? → §4 (suffix).
6. Is the check enforced on **every** sensitive verb/route, or skippable? → §6.
7. Is a token exposed in a URL that leaks via Referer? → §7 (`04` §9).

> `Origin`/`Referer` checks are **defense in depth**, not a primary control. Report a
> bypass as the finding, and note the real fix: a session-bound token **plus** a
> parsed, exact Origin allowlist (reject absent/`null`), **plus** `Sec-Fetch-Site`
> enforcement.
