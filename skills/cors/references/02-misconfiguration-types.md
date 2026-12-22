# CORS Misconfiguration Types

Every way a CORS policy goes wrong, how to recognize it from the response, whether it is
*actually* exploitable, and the impact ceiling. Classify first (this file), then pick a
technique (`03`) and a bypass/PoC (`04`/`06`). Legend: `‹…›` placeholder · `▸` · `⚑`
gotcha · `★` high-signal.

---

## 1. ★ Arbitrary origin reflection + `ACAC:true`

The server copies the request's `Origin` straight into `ACAO` and sends `ACAC:true`.

```http
Origin: https://evil.example   →   Access-Control-Allow-Origin: https://evil.example
                                    Access-Control-Allow-Credentials: true
```
- **Why it exists:** browsers forbid `ACAO:*` with credentials, so developers "fix" it
  by echoing the caller's origin — accepting *every* origin in the process.
- **Exploitable?** Yes, fully. Any attacker page reads the victim's authenticated
  responses. This is the flagship bug and the PortSwigger "basic origin reflection" lab.
- **Impact:** API-key/PII/token theft → account takeover.

---

## 2. Origin reflection **without** credentials

ACAO reflects the origin (or is `*`) but there is **no** `ACAC:true`.
- **Exploitable?** Not for *authenticated* data — the browser won't expose a credentialed
  response. But it **is** exploitable to read anything the endpoint serves *without* a
  session: public-but-sensitive data, pre-auth responses, and especially
  **internal/intranet** services reachable from the victim's network (§8, `05` §4).
- ⚑ Don't report this as account takeover. Report it as what it reads.

---

## 3. Trusted `null` origin

The server's allowlist literally contains `null` and emits `ACAO: null` (+ often
`ACAC:true`).

```http
Origin: null   →   Access-Control-Allow-Origin: null
                   Access-Control-Allow-Credentials: true
```
- **Why it exists:** developers see `Origin: null` during local `file://` testing or SDK
  flows and allowlist it to "make it work."
- **Exploitable?** Always — a `null` origin is trivially forgeable from a sandboxed
  iframe, `data:` URL, cross-origin redirect, etc. (`04` §N). Equivalent to reflection.
- **Impact:** same as §1 when `ACAC:true`.

---

## 4. Wildcard `ACAO:*` — pitfalls both ways

- `ACAO: *` **with** `ACAC: true` → ⚑ **false positive.** Browsers block the credentialed
  read; no authenticated data leaks. Common misreport. Impact = §2 only.
- `ACAO: *` with **no** credentials on **sensitive/unauthenticated** data (internal
  dashboards, pre-auth config, API docs with secrets, intranet) → real finding (§8).
- `ACAO: *` on genuinely public, non-sensitive data (CDN, public API) → intended, not a
  bug.
- ⚑ `*` is a **literal** value; it is not "reflect anything." Reflection (§1) is the
  dangerous cousin because it *can* carry credentials.

---

## 5. Broken origin-allowlist validation (the parser bugs)

The server *tries* to validate the origin against an allowlist but does it with a
flawed string/regex check, so a look-alike attacker origin passes. All of these are
enumerated with concrete payloads in `04-origin-validation-bypass.md`:

- **Suffix/`endsWith` check** → `https://evil-target.com`, `https://nottarget.com`
  (ends with `target.com`).
- **Prefix/`startsWith` check** → `https://target.com.evil.com`.
- **Substring/`includes` check** → `https://target.com.evil.com` *and*
  `https://eviltarget.com` *and* `https://evil.com/?x=target.com`-style.
- **Unanchored regex** (no `^`/`$`) → both ends open.
- **Unescaped dot** in regex (`target.com` matches `targetXcom`) → register a
  sibling like `https://apiXtarget.com`.
- **Trailing dot** → `https://target.com.` (valid FQDN, often slips the check).
- **Port/scheme confusion**, **userinfo `@`**, **browser-tolerated special-char hosts**
  (`_ - { } ` | ^ % @` …).
- **Exploitable?** Yes, exactly like §1 once an accepted origin is found (usually with
  `ACAC:true`). Real CVEs: Sanic-CORS unanchored `re.match` (CVE-2026-37737), Litestar
  unescaped-dot allowlist regex (CVE-2026-25478), Go `strings.HasSuffix` advisories.

---

## 6. ★ Trusted subdomain + XSS on it (trust-relationship abuse)

The allowlist is *correct* — it trusts only `*.target.com` (or a specific subdomain),
reflecting those origins with `ACAC:true`. There is no parser bug.

- **The lever:** find an **XSS on any trusted subdomain** (even an out-of-scope, forgotten,
  or low-value one). Script running on `sub.target.com` *is* a trusted origin, so it can
  make the credentialed CORS call to the sensitive API and read the response.
- Delivery: `https://sub.target.com/?q=<script>‹cors-read›</script>`.
- **Exploitable?** Yes — this is how "properly configured" subdomain-trust CORS still
  becomes ATO. The CORS policy is sound; the subdomain is the weak link.
- **Impact:** same as §1, laundered through the XSS.

---

## 7. ★ Trusted **subdomain takeover** → attacker-controlled trusted origin

Same correct `*.target.com` trust, but one subdomain has a **dangling DNS record**
(CNAME to a deprovisioned cloud bucket/SaaS). Claim it, and `takenover.target.com`
becomes an origin *you* control and the API *trusts*.
- Host the credentialed CORS PoC there and read the victim's data.
- **Exploitable?** Yes; a subdomain takeover that would be medium severity alone becomes
  a full ATO primitive via the CORS trust.

---

## 8. Wildcard/loose CORS on **internal / intranet** services

An internal service (or `localhost`/private-IP dev tool) returns `ACAO:*` (or reflects).
Even with **no credentials**, an external attacker page opened by a user *inside* the
network uses the victim's browser as a proxy to read the internal response.
- Escalated with **DNS rebinding** when the service checks `Host`/`Origin` (`05` §4).
- **Exploitable?** Yes for internal data disclosure / admin-panel reads; no cookies
  needed because the service often trusts network position.

---

## 9. ★ Trusted **insecure (http)** origin → breaks TLS

The allowlist trusts a **plaintext** origin, e.g.
`http://trusted-sub.target.com`, reflecting it with `ACAC:true`.
- A network/MITM attacker (same WiFi, rogue AP, ARP) redirects the victim's *any* HTTP
  request to `http://trusted-sub.target.com`, injects a page there (no TLS to stop
  them), and that page makes the credentialed CORS call to the **HTTPS** API.
- **Exploitable?** Yes — defeats HTTPS on the main app even if the app itself is HTTPS-
  only with Secure cookies, because the *trusted http origin* is the entry point.
- **Impact:** network-local attacker → read HTTPS app data / ATO.

---

## 10. Partner / third-party origin trust

The allowlist trusts a third-party platform the attacker can also publish on:
`https://‹user›.github.io`, `*.codepen.io`, `*.stackblitz.com`, `*.jsfiddle.net`,
`*.vercel.app`, `*.ngrok-free.app`, a shared staging domain, or a *partner* company's
domain that itself has XSS/open hosting.
- **Exploitable?** Yes — host the PoC on the trusted platform. Often overlooked because
  the origin "looks internal/trusted."

---

## 11. Over-broad / missing `Vary: Origin` (cache poisoning primitive)

A reflected ACAO served through a cache **without** `Vary: Origin` (and with the response
cacheable). The cache stores the response *keyed only by URL*, so:
- An attacker primes the cache with `Origin: https://evil.example`; subsequent victims
  receive the cached `ACAO: https://evil.example` — but this reads nothing for them.
  The *useful* direction: poison a response that a **victim-origin** request will reuse,
  or poison `ACAO:*`/attacker-origin onto a page so your own later cross-origin read
  succeeds, or combine with a reflected-XSS/header in the same cached response. See
  `05` §5 for the realistic variants.
- **Exploitable?** Situational; depends on cache keying. Always flag a reflected ACAO
  that lacks `Vary: Origin` behind a CDN.

---

## 12. Over-permissive `ACAM`/`ACAH`/`Expose-Headers`

- `Access-Control-Allow-Methods: *` or a broad list lets more verbs through preflight →
  wider reach for state-changing CORS calls.
- `Access-Control-Allow-Headers` echoing `Access-Control-Request-Headers` → accepts any
  custom header, enabling header-gated endpoints.
- `Access-Control-Expose-Headers` over-broad → script reads response headers that may
  carry tokens/secrets (e.g. a reset token in a custom header).
- **Exploitable?** As an amplifier of §1/§5, or standalone when a secret lives in a
  header.

---

## Quick classification table

| ACAO value | ACAC | Verdict |
|------------|------|---------|
| reflects attacker origin | `true` | ★ full credentialed theft (§1) |
| reflects attacker origin | absent | unauth read only (§2) |
| `null` | `true` | ★ forge null → theft (§3) |
| `*` | `true` | ⚑ browser-blocked false positive (§4) |
| `*` | absent | finding only if data sensitive/internal (§4/§8) |
| fixed trusted origin | `true` | probe allowlist bypass (§5) / chain XSS-takeover (§6/§7) |
| `http://trusted` | `true` | §9 TLS break (network attacker) |

---

### Sources
- [PortSwigger — CORS](https://portswigger.net/web-security/cors) (reflection, null, XSS-via-CORS, breaking TLS, intranet)
- [Intigriti — Exploiting CORS misconfiguration vulnerabilities](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-cors-misconfiguration-vulnerabilities)
- [OWASP — CORS Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html)
- [PentesterLab — CORS Vulnerabilities in Go (`strings.HasSuffix`)](https://pentesterlab.com/blog/golang-cors-vulnerabilities)
- [CVE-2026-37737 — sanic-cors unanchored `try_match()` regex](https://nvd.nist.gov/vuln/detail/CVE-2026-37737)
