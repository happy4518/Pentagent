---
name: redos
description: >-
  Deep reference for finding, responsibly confirming, and FIXING Regular
  Expression Denial of Service (ReDoS) and the broader algorithmic-complexity
  DoS family during authorized testing. Detection-and-defense framed: every
  demonstration is ONE crafted input against your own / in-scope / local-harness
  target, measured and reported — never volumetric flooding, amplification, or
  anything built to knock a third party offline. Covers how backtracking NFA
  engines blow up (polynomial vs exponential), evil-regex shapes ((a+)+,
  (a|aa)*, overlapping alternation, nested quantifiers), real CVE patterns
  (lodash, moment, marked, ms, validator.js), where regex runs on user input
  (validators, WAF rules, search, UA/log parsing, email/URL), static + dynamic
  detection (regexploit, recheck, safe-regex, redos-detector, CodeQL,
  eslint-plugin-security), a 60+ technique catalog, HashDoS / billion-laughs /
  decompression-bomb / quadratic-blowup cousins, honest severity + reporting,
  remediation (RE2, atomic groups, possessive quantifiers, anchoring, length
  caps, regex timeouts, CI gates), and a local timing harness. Use for ReDoS
  source review, pattern analysis, single-request confirmation, triage, and
  writeups on in-scope / lab / CTF targets.
---

# Regular Expression Denial of Service (ReDoS) & Algorithmic-Complexity DoS

> **This skill is DETECTION-and-DEFENSE, not a DoS weapon.** It teaches you to
> *find* algorithmic-complexity bugs, *confirm* them with a **single crafted
> request** against a target you own or are explicitly authorized to test (or a
> local harness), measure the delay, and **fix** them. It deliberately contains
> **no** volumetric/flooding tooling, no botnet/amplification content, and
> nothing whose purpose is to knock a third party offline. The whole method is
> **one request → measure → report → remediate.** Volumetric confirmation is out
> of scope; if a bug only matters under sustained flooding, you say so in the
> report and stop.

ReDoS is a bug of *complexity*, not of memory corruption: attacker-controlled
input forces a **backtracking regex engine** (or another super-linear algorithm)
to do exponentially or polynomially more work than the input size suggests, so a
single small request pins a CPU core / worker thread for seconds to minutes. The
bug is always the same shape: **untrusted input reaches a regex (or parser, hash,
decompressor, sort) whose worst-case time is super-linear, with no length cap,
no timeout, and no linear-time engine.** Mastering it is 20% evil patterns and
80% understanding *where regex runs on user input and how the engine backtracks*.

Catalogued as **CWE-1333** (Inefficient Regular Expression Complexity) and
**CAPEC-492**. See
[OWASP ReDoS](https://community.owasp.org/attacks/Regular_expression_Denial_of_Service_-_ReDoS).

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find a **vulnerable regex** (evil pattern) in source or by black-box probing,
- identify **where user input reaches** that regex / parser / hash / decompressor,
- **construct the catastrophic input** for a given pattern shape,
- **confirm** the bug with ONE authorized, measured request (polynomial vs
  exponential; thread-level vs needs-volume),
- decide the **honest severity** (single-request core exhaustion is real; "needs
  10k RPS" is usually out of scope),
- **remediate** (RE2/linear engine, atomic groups, possessive quantifiers,
  anchoring, length caps, timeouts, CI gates) and write it up.

## The one mental model

```
INPUT  →  [transport: URL / body / header / cookie / JSON field / filename / UA]
       →  [reaches a super-linear routine]
       →  SINK  (backtracking regex | hash insert | XML/zip/JSON parse | O(n²) sort)
       →  ENGINE  (NFA backtracking? → blows up · DFA/RE2/Go/Rust? → linear, safe)
```

Your job at each stage: *does one unit of input cause more than one unit of
work, and is there any cap (length, timeout, ratio) between the attacker and the
blow-up?* A regex that is instant on `aaaa` can hang for minutes on `aaaa…!`
because the engine explores **2ⁿ** backtracking paths. **The engine and the
anchor are everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | How backtracking NFA engines work, catastrophic backtracking, polynomial vs exponential blow-up, which engines backtrack (JS/PCRE/Java/.NET/Python) vs linear (RE2/Go/Rust), and where regex runs on user input |
| `references/02-vulnerable-patterns.md` | The evil-regex shapes (nested quantifier, overlapping alternation, quantified-group-plus-trailing) and catalogued CVE patterns (lodash/moment/marked/ms/validator.js) with the exact vulnerable regex |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-detection-and-analysis.md` | Finding regexes in source, static analyzers, constructing the killer input, measuring the delta with ONE request, confirmation discipline / false positives |
| `references/05-algorithmic-complexity-dos.md` | Beyond regex: HashDoS, billion-laughs (→`../xxe`), decompression/zip bombs (→`../file-upload`), quadratic blow-up, pagination/sort, JSON/parse amplification — each detect+defend, single-request only |
| `references/06-impact-and-reporting.md` | Honest severity framing, thread/worker exhaustion vs needs-volume, remediation, reporting checklist |
| `references/07-patterns-and-tooling.md` | Evil-pattern + crafted-input library, regexploit/recheck usage, and a LOCAL node/python timing harness |
| `references/08-methodology.md` | Source-review + black-box workflow and wide-scope hygiene |

## Fast triage decision tree

1. **Is there a regex (or parser) on this input at all?** Grep source for regex
   literals / `new RegExp` / `.matches()` / `Pattern.compile` / `re.compile`;
   black-box, look for inputs that are *validated* (email, URL, phone, slug,
   coupon, password-policy, color, search). (`04`.)
2. **Does the engine backtrack?** JS, Java, .NET, Python `re`, PCRE/PHP, Ruby =
   **yes** (vulnerable). RE2, Go `regexp`, Rust `regex` = **no** (linear; ReDoS
   is off the table there). (`01`.)
3. **Is the pattern *evil*?** Grouping-with-repetition that contains repetition
   or **overlapping alternation**, especially unanchored or with a trailing
   requirement that can fail — `(a+)+`, `(a|aa)+`, `([a-z]+)*`, `(.*,)*`. (`02`.)
4. **Can you reach it with no length cap?** Find the max accepted input length.
   No cap + evil pattern + backtracking engine = exploitable.
5. **Confirm with ONE request.** Send one benign-baseline and one crafted input;
   measure the response-time delta. Escalate the input length by small steps and
   watch the delta grow super-linearly — then **stop and report**. (`04`/`06`.)

## Core principles that keep you safe and accurate

- **One request confirms it.** A true ReDoS shows a multi-second delta from a
  *single* small input. If you need many requests to show impact, that's
  volumetric — out of scope; note it and move on.
- **Measure, don't flood.** Compare `crafted` vs `baseline` latency; graph
  length-vs-time to prove exponential/polynomial growth without hammering.
- **Prefer a local harness.** Copy the suspected regex into the local harness
  (`07`) and prove the blow-up offline before ever touching the target.
- **Read the engine first.** Finding an "evil" pattern on an RE2/Go/Rust service
  is a non-finding — those engines are linear-time by construction.
- **Anchoring and trailing context decide exploitability.** `(a+)+$` is lethal
  because the `$` forces the engine to backtrack through every partition when the
  trailing char fails; the same group without the failing tail may be benign.
- **Honest severity.** Single-request worker/event-loop exhaustion (esp.
  single-threaded Node.js) is genuinely high; a pattern that only degrades under
  volume is usually informational.

## Impact ladder (what to aim for in a report)

```
slow regex on a rarely-hit field (needs volume)        ← often informational
 → single crafted request stalls one worker thread for seconds
 → single-threaded runtime (Node.js event loop) frozen by one request  ← HIGH
 → a few concurrent crafted requests exhaust the whole worker pool / core count
 → full application unavailability from low-bandwidth, low-request input
```

Always report the **lowest request volume** that demonstrates impact and whether
the runtime is single- or multi-threaded — that is what sets severity. See
`06-impact-and-reporting.md`.

> Keep every demonstration to a **single measured request** against your own
> test instance, a local harness, or an explicitly in-scope target, and respect
> program rules (many bug-bounty programs treat DoS as out of scope — read the
> policy *before* you send anything). Report the vector and remediation; do not
> sustain load.
