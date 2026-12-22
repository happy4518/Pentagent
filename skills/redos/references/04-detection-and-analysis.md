# Detection & Analysis

Finding the vulnerable regex (static), constructing the catastrophic input, and
confirming it with ONE measured request (dynamic) — plus the discipline to not
cry wolf. Legend: `‹…›` placeholder · `▸` step · `⚑` gotcha · `★` high-signal.

---

## 1. Static: find the regex and judge the engine

### 1a. Locate every regex that touches input
Grep broadly, then narrow:
```bash
# construction / use sites
grep -rnE 'new RegExp|re\.compile|Pattern\.compile|\.matches\(|preg_match|preg_replace|=~ *\/|regexp\.MustCompile' \
  --include=*.{js,ts,jsx,tsx,py,java,rb,go,php,cs} .
# literal regexes with the structural tell (stacked/nested quantifiers)
grep -rnE '\)[*+]|\)\{[0-9]|\]\+\)[*+]' --include=*.{js,ts,py,java,rb,php,cs} .
```
⚑ Go `regexp.MustCompile` and Rust `regex::new` are **linear** — a hit there is
informational, not a finding (`01`). Confirm the engine before spending effort.

### 1b. Run a real analyzer on the candidates
Pattern-eyeballing misses subtle polynomial cases; use a tool (`07` for usage):
- **regexploit** (Doyensec) ★ — parses JS/TS/Py/C#/YAML/JSON, flags super-linear
  patterns, and *prints a sample malicious input* + complexity. Low FP/FN rate.
- **recheck** — hybrid automaton + fuzz; returns attack string + complexity;
  ESLint integration.
- **safe-regex** / **eslint-plugin-security `detect-unsafe-regex`** — fast
  boolean gate, but high false-positive rate (star-height heuristic). Coarse
  filter only.
- **redos-detector**, **rxxr2**, **vuln-regex-detector** — second opinions.
- **CodeQL `js/redos` + `js/polynomial-redos`** (and Py/Java/Ruby/Go variants) ★
  — data-flow from a user *source* to the regex, so it proves **reachability**,
  not just pattern shape → far fewer false positives.
- **Semgrep** `p/redos` rulepack — CI-friendly.

> ★ Accuracy note from the ReDoS SoK (arXiv 2406.11618): regexploit achieved low
> FP/FN; safe-regex and redos-detector had significantly higher FP rates. Treat
> boolean linters as "look here", confirm with regexploit/recheck/CodeQL.

### 1c. Dependency-first (no source? lockfile is enough)
Most real ReDoS is in dependencies. Scan the lockfile:
```bash
npm audit                      osv-scanner --lockfile=package-lock.json
pip-audit                      snyk test
```
Grep the output for `ReDoS` / `CWE-1333`; the advisory names the function and
often ships the PoC input (`02` §B). Then map that function to a reachable input.

---

## 2. Judge reachability (the step that separates FP from finding)

A vulnerable pattern is only a bug if **attacker-controlled input reaches it with
no sufficient cap in between.** Trace:

1. **Source** — which request element feeds it (param, body field, JSON value,
   header, UA, cookie, filename)? Is it fully attacker-controlled?
2. **Transforms** — is there a length cap, allow-list, or sanitizer before the
   regex? (A `maxLength=64` upstream can neutralize a polynomial bug.)
3. **Sink** — is it a backtracking engine (`01`)? Is the pattern evil (`02`/`03`
   §A)?
4. **Multiplicity** — does the regex run once per request, or once per line /
   per field / per array element (which lets one request carry many sub-inputs)?

⚑ Client-side regexes (in shipped JS) are reachable too, but the victim is the
*user's own browser* — a self/stored DoS, lower severity. Note the distinction.

---

## 3. Construct the catastrophic input

### 3a. Let the tool derive it (preferred) ★
```bash
echo '([a-zA-Z]+)*$' | regexploit     # → prints worst-case input + complexity
npx recheck check '([a-zA-Z]+)*$' ''  # → vulnerable + attack string
```

### 3b. Hand-build it (when you can't run a tool)
The universal recipe (`03` §B1): **repeat the char the inner quantifier eats,
then append one char the tail rejects.**
```
pattern  (a+)+$              input  'a'*40 + '!'
pattern  ([a-z0-9]+)*$       input  'a'*40 + '!'
pattern  (\d+)*$             input  '1'*40 + '!'
pattern  (\s+)+$             input  ' '*40 + '!'
pattern  (a|aa)+$            input  'a'*40 + 'b'
pattern  .*a.*a$   (poly)    input  'a'*60000   (no failing tail; size is the weapon)
pattern  (\w+,)*\w+$         input  'a,'*20000 + '!'
```
Rules: the run must be *inside* the group's class; the suffix must break the
**anchor/tail**, not merely the alternation. Start n≈30 for exponential, grow by
small steps; go to the field max for polynomial.

---

## 4. Dynamic: confirm with ONE measured request

### 4a. Local harness first ★
Copy the exact regex + crafted input into the local timing harness (`07`) and
prove the blow-up offline. This (a) confirms the engine behaves as you think and
(b) means you touch the target only once, for reachability.

### 4b. The single-request delta
```
t_base  = latency(ONE request, benign input   e.g. 'aaaa')
t_evil  = latency(ONE request, crafted input  e.g. 'a'*40 + '!')
confirmed  ⇔  t_evil  ≫  t_base   (seconds vs milliseconds), reproducible 3×
```

### 4c. The length-ramp curve (the actual evidence) ★
A single hang could be a slow backend. Super-linear *growth* is the proof. Fire
one request per n and record:
```
n:    20    24    28    32    36    40
t:  0.01  0.04  0.6   9.8   160   ⟂     ← doubling-per-step ⇒ exponential (confirmed)
```
A handful of requests produces the curve. **No flooding is needed or wanted.**

### 4d. Read the threshold for severity
- Crosses ~1 s at **n≈30** → **exponential**, trivially exploitable.
- Needs **n≈50k** → **polynomial**, exploitable only if the field accepts that
  length (check the cap!).

### 4e. Watch for a kill/timeout
If the response is a fixed-time 500/504 rather than an open hang, a per-request
CPU/time cap exists (`03` §E7, `03` §G5 for PCRE). The pattern is still vulnerable
but impact is capped — this *changes the severity* and belongs in the report.

---

## 5. Confirmation discipline & false positives

- **Super-linear growth, not a single slow sample.** One slow response ≠ ReDoS.
  Always produce the length-vs-time curve.
- **Attribute to one input and one regex.** Vary a single field; keep everything
  else benign; repeat to beat jitter. A slow DB query or a cold cache mimics a
  hang.
- **Confirm the engine.** Re-check: is this really a backtracker? RE2/Go/Rust kill
  the finding.
- **Confirm reachability + the cap.** A polynomial pattern behind a 64-char cap is
  not exploitable via that field.
- **Stop at confirmation.** The moment the curve is super-linear you are done —
  do **not** escalate to concurrent/sustained requests to "prove the outage".
  That crosses into volumetric territory, risks real harm, and is usually out of
  scope anyway.
- **Respect the program.** Many bug-bounty policies list DoS as out of scope.
  Read the policy *before* sending the crafted request; if DoS is excluded,
  report it as a *code-quality / potential-DoS* observation from source review,
  with the local-harness proof, and don't fire it at prod.

Sources:
[OWASP ReDoS](https://community.owasp.org/attacks/Regular_expression_Denial_of_Service_-_ReDoS) ·
[regexploit (PyPI)](https://pypi.org/project/regexploit/) ·
[ReDoS SoK (arXiv 2406.11618)](https://arxiv.org/pdf/2406.11618) ·
[CodeQL js/redos](https://codeql.github.com/codeql-query-help/javascript/js-redos/).
