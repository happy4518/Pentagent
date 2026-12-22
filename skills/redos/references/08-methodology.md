# Methodology & Wide-Scope Hygiene

A repeatable workflow for hunting ReDoS and the algorithmic-complexity family —
source-review first where you can, careful black-box where you can't — with the
scope discipline that keeps a detection exercise from becoming a volumetric
attack. Legend: `‹…›` placeholder · `▸` step · `⚑` gotcha · `★` high-signal.

---

## A. Source-review workflow (white/grey-box — the high-yield path)

ReDoS is overwhelmingly a *read-the-code* bug. If you have source (or can fetch
client JS / open-source dependencies), lead here.

1. **Inventory dependencies first ★.** Scan the lockfile: `npm audit`,
   `osv-scanner`, `pip-audit`, `snyk test`; grep for `ReDoS`/`CWE-1333`. Most real
   findings are a known-vulnerable library at a bad version (`02` §B). The
   advisory hands you the function and often the PoC input.
2. **Locate every regex on input** (`04` §1a): grep construction/use sites and the
   structural tell `)[+*]` / `)\{`.
3. **Confirm the engine** (`01`). RE2/Go `regexp`/Rust `regex` → drop it, linear.
   JS/Java/.NET/Python/PCRE/Ruby → keep.
4. **Run an analyzer** on candidates (regexploit/recheck; CodeQL/Semgrep for
   data-flow) → get the complexity class and a killer input (`04` §1b, `07` §2).
5. **Prove reachability** (`04` §2): trace a user source → the regex, and check
   for a length cap / allow-list in between. No sufficient cap = candidate.
6. **Prove the blow-up locally** (`07` §3 harness): length-vs-time curve, offline.
7. **Confirm on the target with ONE request** if in scope (`04` §4), then **stop**.
8. **Write it up** with the ranked fix (`06`).

Also review the broader family while in the code: untrusted collections into hash
maps (HashDoS), XML parsers with DTDs (billion-laughs → `../xxe`), extractors
without ratio caps (zip bombs → `../file-upload`), `ORDER BY <input>` / deep
`OFFSET`, YAML aliases, declared-size allocations (`05`).

---

## B. Black-box workflow (no source)

1. **Map validated inputs ★.** Browse the app and note every field that is
   *checked for a format*: email, URL, phone, postal code, username, slug,
   coupon/promo, password policy, color, date, search, filters. These are where
   regex lives. Also every header the backend parses (`User-Agent`, `Referer`,
   `X-Forwarded-*`) and any file-name/metadata parsing.
2. **Fingerprint the stack** to guess the engine/libraries (framework headers,
   JS bundles — grep shipped JS for lodash/moment/marked/validator and their
   versions; client-side regexes are directly readable).
3. **Baseline latency** per candidate field with a benign value (one request).
4. **Probe with a generic evil input** matched to the likely class, ONE request:
   `'a'*40 + '!'` for format validators; a long whitespace/near-valid string for
   trim/number/email paths. Measure the delta.
5. **Ramp the length** (a handful of single requests) to get the curve (`04` §4c).
6. **Attribute and de-noise** — vary one field, repeat 3×, rule out slow
   backends (`04` §5).
7. **Stop at confirmation**; report.

⚑ Black-box ReDoS is noisier (you can't see the pattern), so the **length-ramp
curve is mandatory** — a single slow response proves nothing.

---

## C. Wide-scope hygiene (bug bounty)

```
targets → identify format-validated params & parsed headers across hosts
   → fingerprint libraries/versions (client JS + response headers)
   → for each candidate: ONE baseline + ONE crafted request + short length-ramp
   → bucket by super-linear vs flat
   → local-harness the suspected pattern to confirm engine + complexity
   → report confirmed buckets with the fix
```

- **Read the program's DoS policy FIRST ★.** Many programs list DoS /
  resource-exhaustion as **out of scope**. If so, do source/dependency review and
  a **local-harness** PoC, and report as a code-quality/potential-DoS observation
  — do **not** fire crafted inputs at prod. Where DoS is in scope, a single
  measured request is still the ceiling of what you send.
- **One request per data point.** Never script concurrent or sustained load. The
  per-request cost + concurrency model is the evidence (`06` §3).
- **Respect rate limits and shared infra.** A format validator may sit behind a
  shared API gateway/WAF; a careless ramp can trip protections or affect other
  tenants. Keep n minimal and stop early.
- **Mind the self-DoS case.** A vulnerable regex in *client* JS hangs the user's
  own browser — report it, but severity is lower (no server impact).
- **Prefer the smallest honest claim.** "One 36-byte request froze the Node.js
  event loop for 9 s (curve attached)" beats a vague "the app can be DoSed".

---

## D. Checklist before you send anything at a target

- [ ] DoS is **in scope** for this program/engagement (or you're only reporting
      from source + local harness).
- [ ] You confirmed the **engine backtracks** (not RE2/Go/Rust).
- [ ] You proved the **blow-up in the local harness** first.
- [ ] Your plan is **≤ a handful of single requests** for the length-ramp — no
      concurrency, no sustained load.
- [ ] You know the **length cap** on the field (so you know polynomial is even
      reachable).
- [ ] You will **stop at confirmation** and write the report + fix.

> The entire method is **find → confirm with one measured request → report →
> fix.** If you ever feel the need to send traffic in bulk to "really take it
> down", you have left detection-and-defense and entered an attack that this
> skill does not cover and that is almost certainly out of scope.

Sources:
[OWASP ReDoS](https://community.owasp.org/attacks/Regular_expression_Denial_of_Service_-_ReDoS) ·
[OWASP ASVS V1.2.9 (regex metacharacter escaping)](https://owasp.org/www-project-application-security-verification-standard/) ·
[ReDoS SoK (arXiv 2406.11618)](https://arxiv.org/pdf/2406.11618) ·
`../xxe`, `../file-upload` (algorithmic-complexity cousins).
