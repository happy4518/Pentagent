# Impact, Severity & Reporting

A hang in a local harness is a code smell; a **single request that stalls a
production worker** is a finding. Severity is driven by *how little it takes* to
cause *how much* unavailability — and by honesty about where volumetric testing
(out of scope) would be needed. Legend: `‹…›` placeholder · `▸` item · `⚑`
gotcha · `★` high-signal.

---

## 1. Honest severity framing

ReDoS severity is a function of three things:

1. **Blow-up class & threshold.** Exponential (hangs at n≈30) ≫ polynomial
   (needs n≈50k and an accommodating length cap). A quadratic bug behind a
   64-char cap is often *informational*.
2. **Runtime concurrency model.** Single-threaded (Node.js event loop, single
   async worker) → one request freezes **everything** = HIGH. Thread/worker pool
   → one request pins one worker; a handful exhaust the pool = still low request
   volume. Per-request CPU timeout present → impact capped to CPU burn.
3. **Request volume to cause outage.** The crux for scope. If **one** crafted
   request causes seconds of unavailability (single-thread) or a few do
   (small pool), that is a legitimate, in-scope DoS with low volume. If it only
   matters under **sustained flooding**, that is volumetric — usually out of
   scope — and you say so.

```
Impact ladder (report the lowest-volume rung you demonstrated):

slow regex, rarely-hit field, behind a cap        → INFORMATIONAL / code quality
polynomial, large field, one big request burns a CPU for seconds → LOW–MEDIUM
exponential, one small request stalls a worker thread            → MEDIUM–HIGH
single request freezes a single-threaded runtime (Node.js)       → HIGH
a few concurrent crafted requests exhaust the whole worker pool  → HIGH
```

> ★ The single most important severity sentence in your report: **"A single HTTP
> request of ‹N› bytes caused ‹T› seconds of unavailability of ‹this worker / the
> entire process›."** That one measured fact, with the length-vs-time curve,
> settles the severity debate.

⚑ **Don't inflate.** A 200 ms delay, or a bug that needs 10k RPS, is not a
high-severity DoS. Overstating ReDoS is a fast way to lose triage trust.

⚑ **CVSS reality.** ReDoS typically maps to CVSS **Availability: High,
Confidentiality/Integrity: None** — so even a clean single-request wedge usually
tops out in the medium–high band, not critical. Programs that exclude DoS score
it N/A regardless; respect that.

---

## 2. Thread / worker / event-loop exhaustion (the real-world story)

- **Node.js / single-thread async.** The regex runs on the one event-loop
  thread; while it backtracks, **no other request, timer, or I/O callback runs**.
  One crafted request = whole-service stall. Highest-value ReDoS; always name the
  runtime.
- **Thread/worker pools (Tomcat, .NET Kestrel threadpool, PHP-FPM, Gunicorn
  workers).** Each crafted request pins one worker for the duration. With *k*
  workers, ~*k* simultaneous (not flooded) stalls = full saturation. Report *k*
  if you can infer it.
- **Serverless / per-request CPU cap.** A platform that kills a function after N
  seconds converts the hang into a billed-CPU + 5xx condition — degraded, not
  wedged. Note the cap; it lowers severity and is itself worth reporting
  (the regex is still wrong).

---

## 3. When it needs volume (and why you stop)

If your length-ramp shows only a sub-second delay even at the field's max length,
a real outage would require **many concurrent requests** — i.e. flooding. That is:
- **Out of scope** for this skill and for most programs' DoS policies.
- **Not something you demonstrate live.** Report the per-request cost you
  measured and the extrapolation ("~X requests/second would saturate Y workers"),
  explicitly labeled as analysis, not a performed attack.

Never run the flood to "prove" it. The measured single-request cost plus the
concurrency model is sufficient evidence for the report.

---

## 4. Remediation (give the fix, ranked)

Lead with the definitive fix, then defense-in-depth. (Full detail in `03` §H.)

1. **Linear-time engine for untrusted input** ★ — RE2 (`node-re2`,
   `google-re2`), Go `regexp`, Rust `regex`. Eliminates ReDoS by construction.
   Cost: no backrefs/lookaround. Cloudflare's post-2019 fix.
2. **Rewrite the pattern** to remove ambiguity — collapse nested quantifiers
   (`(a+)+`→`a+`), de-overlap alternations (`(a|aa)`→`aa?`), avoid `.*X.*X`.
3. **Atomic groups `(?>…)` / possessive quantifiers `a++`** — stop backtracking
   into matched sections (Java/.NET/PCRE/Ruby; not stock JS).
4. **Anchor + bound quantifiers** — `^…{1,64}…$` caps the fan-out.
5. **Length cap *before* the regex** ⚑ — necessary but **not sufficient** (the
   `ms` CVE: a 10k cap was still exploitable). Set it below where the term bites.
6. **Regex timeout / interruptible match** — .NET `TimeSpan`, worker-thread kill
   timer, signal alarm. Microsoft: **not a security boundary** — defense-in-depth.
7. **Never compile user-supplied patterns**; if unavoidable, escape metacharacters
   (OWASP ASVS V1.2.9).
8. **CI gate** — regexploit / recheck / CodeQL `js/redos` / Semgrep to block new
   evil patterns.
For the broader family (`05`): seeded hashing (HashDoS), disable DTDs
(billion-laughs → `../xxe`), cap decompression ratio (zip bombs →
`../file-upload`), keyset pagination, depth/size caps.

---

## 5. Reporting checklist (what makes triage accept it)

- **Vulnerable regex (verbatim) + file/location**, or the library + **confirmed
  vulnerable version** and the function (CVE id if applicable).
- **Engine** (backtracking — name it) and **why the pattern is evil** (which of
  the three ingredients, `01` §4).
- **Input path / reachability** — exact param/header/field, the request, and that
  there is **no sufficient length cap** before the regex.
- **The crafted input** (minimal) and the **length-vs-time curve** from
  single requests — the proof of super-linear growth, not one slow sample.
- **Measured impact** — "one ‹N›-byte request → ‹T› s", the **runtime concurrency
  model**, and whether a per-request timeout caps it.
- **Severity rationale** — lowest request volume demonstrated; single- vs
  multi-threaded; explicitly flag if full outage would need (out-of-scope) volume.
- **Remediation** — ranked (RE2 first), with the rewritten/atomic pattern and a
  length cap, plus a CI gate.
- **Scope compliance** — confirm DoS is in scope for the program; if not, present
  it as a source-review observation with a local-harness PoC, not a live hit.

> Keep every demonstration to a **single measured request** (or the local
> harness). Produce the curve, state the fix, and stop. Do not sustain load, do
> not run concurrent floods, and do not touch anything outside the authorized
> scope.
