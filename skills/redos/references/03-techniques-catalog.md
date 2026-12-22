# ReDoS & Algorithmic-Complexity Technique Catalog (60+)

The core of this skill. Each entry (`▸`) is a distinct technique — an evil-pattern
family, a crafted-input construction, a detection step, a single-request
confirmation step, or a defense — with *when to use it*. Grouped §A–§H. Foundation
is OWASP ReDoS + CWE-1333; advanced entries draw on the ReDoS SoK, Doyensec
(regexploit), Snyk/CVE writeups, and engine docs. **Every demonstration is ONE
authorized, measured request or a local harness run** — never volumetric.

> **Count check:** §A 10 · §B 8 · §C 8 · §D 8 · §E 8 · §F 8 · §G 6 · §H 8 =
> **64** distinct techniques. Pick by where you are: shape-spotting (§A), building
> the input (§B), CVE reuse (§C), static (§D), dynamic confirm (§E), the broader
> family (§F), engine quirks (§G), fixing it (§H).

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal ·
⚡ exponential · ⏱ polynomial.

---

## §A — Evil-pattern recognition (what to flag in source)

**▸ A1. Nested quantifier `(X+)+` ⚡ ★.** Quantifier over an already-quantified
group of the same class. The archetypal exponential blow-up.
```
(a+)+$     (\d+)*$     ([a-z]+)+$     (a*)*$
```
Use when reading any regex: a `)` followed by `+`/`*`/`{n,}` where the group
contains `+`/`*` is an immediate red flag.

**▸ A2. Starred quantified character-class group `([class]+)*` ⚡ ★.** The
validator-world disguise of A1 — reads like "one or more letters, repeated".
```
([a-zA-Z]+)*$     (\w+)*$     ([a-z0-9]+)*$
```
Use when auditing email/username/slug/password validators.

**▸ A3. Overlapping alternation under repetition `(a|a)*` / `(a|aa)+` ⚡ ★.**
Branches match the same text; OWASP's canonical evil regexes.
```
(a|a)*$     (a|aa)+$     (a|a?)+$     (ab|a|b)+$
```
Use when you see `(...|...)` inside a `*`/`+` and the branches share a prefix.

**▸ A4. Optional-token-inside-repetition `(a?)+` ⚡.** The `?` multiplies the ways
a run can be split.
```
(a?)+$     (\s?)+$     (a?a?)+$
```

**▸ A5. Sequential overlapping quantifiers (polynomial) `.*a.*a` ⏱.** Two `.*`/
`\S*` that can both consume the same chars → O(n²); a third → O(n³). This is the
Cloudflare-2019 WAF shape `.*.*=.*`.
```
.*a.*a$     \s*\S*\s*$     ^.*.*=.*$
```
Use for WAF/IDS rules and "contains X and Y" matchers.

**▸ A6. Quantified group ending in an overlap-prone separator `(\w+,)*` ⏱.**
List/CSV/path validators; the split between group and separator is ambiguous.
```
(\w+,)*\w+$     ([^,]*,)*$     (\/\w+)*\/?$
```

**▸ A7. `)` + quantifier on a group with a trailing-overlapping token ⏱→⚡.**
```
(\.\w+)*\.\w+$     \d+\d+$     [a-z]+[a-z]+$
```
Use when a group's class overlaps the token immediately after it.

**▸ A8. Catastrophic lookaround / backreference `^(?=(a+)+$)` ⚡.** Nested
quantifier inside a lookahead, or a backreference forcing re-scan. Bonus: these
*cannot* be ported to RE2, so finding one also flags the fix.
```
^(?=(a+)+$)     (\w+)\s+\1     (a+)+(?!b)
```

**▸ A9. Whitespace/newline-class nesting `(\s+)+` / `([\s\S]*?)*` ⏱.** Header,
HTML, and log parsers wrapping `\s`/`\S`/`[\s\S]` in nested repetition.
```
(\s+)+$     (\s*\S\s*)+$     ([\s\S]*?)*x
```

**▸ A10. Unanchored evil pattern with a failing required tail ⚡.** No `$` needed —
any later literal/boundary/lookahead that can fail supplies the blow-up trigger.
```
(a+)+b     foo(a+)+bar     (a+)+\b!
```
Use to avoid dismissing a pattern just because it lacks `$`.

---

## §B — Crafting the catastrophic input

**▸ B1. Prefix-run + failing suffix (the universal recipe) ★.** Repeat the char
the inner quantifier eats, then append one char the *tail* rejects.
```
'a'*40 + '!'          for (a+)+$ , ([a-z]+)*$ , (a|aa)+$
```
Use for almost every exponential pattern. Start ~30, grow by 2–5.

**▸ B2. Match the run to the group's character class ⚑.** The run must be chars
the inner group accepts; the suffix must be one it rejects *and* that breaks the
tail.
```
'1'*40 + '!'   for (\d+)*$        ' '*40 + '!'   for (\s+)+$
```

**▸ B3. Overlap-aware suffix for alternation `(a|aa)+$`.** The suffix must fail
the *anchor*, not the alternation — a trailing `b` or `!` after a run of `a`.
```
'a'*40 + 'b'
```

**▸ B4. Polynomial payloads: long near-match, no failing tail needed ⏱.** For
O(n²) shapes, size is the weapon; go to the field's max length.
```
' '*50000 + 'a'        for lodash-trim-style whitespace patterns
'a'*50000 + '@'        for isEmail-style (group+)* before @
```

**▸ B5. Length-ramp construction (prove the curve) ★.** Generate inputs at
n = 20,24,28,… and record time per n — a doubling-per-step curve proves
exponential; a squaring curve proves quadratic. This *is* the evidence, not just
the hang.
```
for n in 20 24 28 32 36: test('a'*n + '!')
```

**▸ B6. Separator-pumped list input ⏱.** For `(\w+,)*` shapes, pump the separator
and break the final anchor.
```
('a,'*20000) + '!'
```

**▸ B7. Regex-injection self-service input ⚡.** When the app accepts a
user-supplied *pattern*, supply both the evil regex and its killer input (the
worst case — you don't need to find a vulnerable built-in pattern).
```
pattern = ^(([a-z])+.)+[A-Z]([a-z])+$     subject = 'a'*35 + '!'
```

**▸ B8. Tool-generated input (don't hand-craft) ★.** Let `regexploit`/`recheck`
derive the killer string and the blow-up class from the pattern — faster and more
accurate than eyeballing. (`07`.)
```
echo '(a+)+$' | regexploit      # prints a worst-case example + complexity
```

---

## §C — Real CVE / library reproduction

**▸ C1. lodash `trim`/`toNumber` whitespace blow-up ⏱.** Vulnerable <4.17.21.
```
_.trim(' '.repeat(50000) + 'a')     // local harness or in-scope endpoint
```

**▸ C2. moment `preprocessRFC2822` ⏱.** Vulnerable <2.29.4; 10k+ char pseudo-date.
```
moment('x'.repeat(12000))
```

**▸ C3. marked inline-grammar backtrack.** Vulnerable ranges <0.3.18 / <0.7.0 /
<4.0.10; long runs of an unclosed overlapping delimiter (backticks/brackets).
```
marked('`'.repeat(50000))
```

**▸ C4. validator.js `isEmail`/`isHSL` ⏱.** Vulnerable <13.6.0; long near-valid.
```
validator.isEmail('a'.repeat(50000) + '@')
```

**▸ C5. UA-parser header blow-up ★.** UA libraries apply big regex sets to the
fully controlled `User-Agent`. Send one crafted UA; measure.
```
User-Agent: <crafted run matching a known-vulnerable UA sub-pattern>
```

**▸ C6. Framework validator (Django/Rails/Spring) email/URL regex.** Check the
version against the relevant CVE, then one near-valid long input into the
validated field.

**▸ C7. Dependency-driven discovery (SCA-first) ★.** Run `npm audit` / `osv-scanner`
/ Snyk against the target's lockfile (when you have source) — ReDoS CVEs list the
function and often the PoC. Map the function to a reachable input path.
```
osv-scanner --lockfile=package-lock.json | grep -i redos
```

**▸ C8. Version-confirm before claiming ⚑.** A CVE on a library you *see* isn't a
finding until you confirm the **vulnerable version** *and* that **your input
reaches the vulnerable function**. Patched minor versions are common.

---

## §D — Static detection (source / pattern analysis)

**▸ D1. Grep for the structural tell `)[+*]` / `)\{` ★.** Fast first pass over any
codebase to surface nested/stacked quantifiers.
```
grep -rnE '\)[*+]|\)\{[0-9]' --include=*.{js,ts,py,java,rb,go,php} .
```

**▸ D2. Grep for regex construction sites.** Find where regexes are built from or
run on input.
```
grep -rnE 'new RegExp|re\.compile|Pattern\.compile|\.matches\(|preg_match|=~ *\/' .
```

**▸ D3. `regexploit` (Doyensec) ★.** Best-in-class; parses JS/TS/Py/C#/YAML/JSON,
flags super-linear patterns, and **prints a sample malicious input** + complexity.
Low false-positive/negative rate in the ReDoS SoK.
```
regexploit-py yourfile.py        regexploit < patterns.txt
```

**▸ D4. `recheck` (hybrid automaton + fuzz).** Node/TS; returns vulnerable + an
attack string + complexity class. Good accuracy; integrates as an ESLint rule.
```
npx recheck check '(a+)+$' ''
```

**▸ D5. `safe-regex` (fast boolean) ⚑.** npm; quick CI gate but **high
false-positive rate** (star-height heuristic) and stale — use as a coarse filter,
confirm hits with regexploit/recheck.
```
node -e "console.log(require('safe-regex')('(a+)+$'))"   // false = flagged
```

**▸ D6. `redos-detector` / `rxxr2` / `rescue` / `vuln-regex-detector`.** Other
analyzers; `rxxr2` (static, academic) and `redos-detector` (npm) give second
opinions. The SoK notes several have high FP rates — cross-check.

**▸ D7. `eslint-plugin-security` (`detect-unsafe-regex`).** Lints JS/TS for unsafe
regexes in-editor/CI; wraps the safe-regex heuristic, so same FP caveat.
```
// .eslintrc: "plugin:security/recommended" → warns on detect-unsafe-regex
```

**▸ D8. CodeQL / Semgrep polynomial-ReDoS queries ★.** CodeQL ships
`js/polynomial-redos` & `js/redos` (and Python/Java/Ruby/Go equivalents) that do
*data-flow* from a user source to a vulnerable regex — fewer FPs than pure
pattern linters because it proves reachability. Semgrep has ReDoS rulepacks for
CI gating.
```
codeql database analyze db --format=sarif-latest js/redos js/polynomial-redos
semgrep --config p/redos .
```

---

## §E — Dynamic confirmation (ONE authorized request, measured)

**▸ E1. Baseline-vs-crafted latency delta ★.** Send one benign input and one
crafted input; a multi-second delta on the *single* crafted request confirms it.
```
t_base = time(POST field='aaaa')        t_evil = time(POST field='a'*40+'!')
# t_evil >> t_base  → ReDoS
```

**▸ E2. Length-ramp timing curve (the proof) ★.** Fire single requests at growing
n and plot time(n). Super-linear growth = confirmed; linear = not ReDoS. This
proof needs only a handful of requests, not a flood.
```
for n in 20 25 30 35 40: time(POST field='a'*n+'!')   # watch it explode
```

**▸ E3. Local-harness-first confirmation ★.** Copy the suspected regex into the
local timing harness (`07`) and prove the blow-up offline. Only then send ONE
request to the authorized target to confirm reachability.

**▸ E4. Binary-search the threshold.** Find the smallest n that crosses a chosen
delay (e.g. 1 s). A small threshold (n≈30) = exponential; a large one (n≈50k) =
polynomial. The threshold *is* the severity signal.

**▸ E5. Isolate the field/engine ⚑.** Vary one input at a time and keep the rest
benign, so the delay is attributable to one parameter and one regex — not to
network jitter or an unrelated slow query. Repeat 3× to rule out noise.

**▸ E6. Header/UA single-shot.** For UA/Referer/log-parser ReDoS, put the crafted
value in the header of one request and measure. The surface is fully controlled
and often unbounded.

**▸ E7. Timeout/kill detection ⚑.** If the platform returns a 500/504 after a
fixed N seconds instead of hanging, it has a per-request CPU/time cap. Note it —
the regex is still vulnerable but the *impact* is capped (CPU burn, not a wedge).
Microsoft is explicit that a regex timeout is **not** a security boundary.

**▸ E8. Stop-at-confirmation discipline ★.** Once the curve proves super-linear,
**stop** — do not keep sending larger inputs or concurrent requests "to see it
fall over". You have the finding; the rest is remediation and the report.

---

## §F — The broader algorithmic-complexity family (detect + defend)

Full detail in `05-algorithmic-complexity-dos.md`. Each is single-request-demo
only.

**▸ F1. HashDoS (hash-collision) ⏱→O(n²).** Many keys that collide in a hash
table (JSON object, form body, HTTP headers, query params) degrade O(1) lookups
to O(n), amortizing to O(n²) for n inserts. Detect: does the app parse untrusted
key/value collections into a hash map with a known/weak hash and no cap? Defend:
randomized-seed hashing (SipHash), cap collection size. (Crosby-Wallach 2003.)

**▸ F2. Billion laughs / XML entity expansion ⚡.** Nested entity definitions
expand to gigabytes from a tiny document → **see `../xxe`** (`03` §H, `07`
exploitation). Detect: XML parser with DTD/entity expansion enabled. Defend:
disable DTDs / cap entity expansion.

**▸ F3. Decompression / zip bombs ⏱.** Tiny archive/zlib stream expands to
gigabytes → **see `../file-upload`** (`08` exploitation, `06` path/overwrite).
Detect: extractor with no ratio/size cap. Defend: cap decompressed size + ratio,
stream with limits.

**▸ F4. Quadratic string building / parsing ⏱.** Repeated concatenation in a loop,
`O(n²)` CSV/line parsing, or an accidental nested scan over attacker input.
Detect: profile parse time vs input size. Defend: use linear parsers, buffers,
`StringBuilder`/`bytes.Buffer`.

**▸ F5. Inefficient sort / pagination ⏱.** User-controlled sort key hitting an
O(n²) comparator, or deep `OFFSET`/large `limit` forcing full scans. Detect: time
vs page-depth / row-count. Defend: cap page size, keyset pagination, bounded sort.

**▸ F6. JSON/YAML/parse amplification ⚡.** Deeply nested or alias-expanded
documents (YAML anchors `&a *a`, deeply nested JSON) blow up parse/serialize.
Detect: nesting depth / alias use. Defend: depth caps, disable YAML aliases,
`safe_load`.

**▸ F7. Memory-amplification single request ⏱.** One field declaring a huge
`count`/`length`/`repeat` that the server pre-allocates (e.g. image dimensions →
pixel flood, `../file-upload` `08`). Detect: does a small declared number cause a
large allocation? Defend: cap declared sizes before allocating.

**▸ F8. Protocol/parser state blow-up ⚡.** Multipart with thousands of parts,
HTTP/2 HPACK/CONTINUATION abuse, QUIC hash flooding (NCC/Black Hat 2025) — a
single connection/request forcing super-linear server work. Detect: part/field
counts, header counts. Defend: cap counts per request. *Frame as detect+defend
only; do not fuzz third parties.*

---

## §G — Engine behaviors & quirks

**▸ G1. Confirm the engine before anything ★.** JS(V8)/Java/.NET/Python `re`/PCRE
(PHP)/Ruby = backtracking (vulnerable). RE2/Go `regexp`/Rust `regex` = linear
(immune). An evil pattern on a linear engine is a non-finding.

**▸ G2. Node.js single-thread multiplier ★.** On Node, one ReDoS request freezes
the *entire event loop* → all users affected by a single request. Highest
severity; call it out explicitly.

**▸ G3. .NET backtracking default + opt-in fix ⚑.** `System.Text.RegularExpressions`
backtracks by default; `RegexOptions.NonBacktracking` (.NET 7+) makes it linear
but is opt-in. A constructor `TimeSpan` timeout caps one match (not a real fix).

**▸ G4. Java deep-recursion / StackOverflow ⚑.** `java.util.regex` recurses on
backtracking and can throw `StackOverflowError` (another DoS variant) before a
timeout. No built-in timeout — wrap matching in an interruptible task.

**▸ G5. PCRE backtracking limits ⚑.** PCRE has `pcre.backtrack_limit` /
`match_limit` (PHP `pcre.backtrack_limit` default 1,000,000). Hitting it returns
*failure/`PREG_BACKTRACK_LIMIT_ERROR`*, not a correct result — DoS becomes a
correctness/bypass bug. Check whether the app notices the error.

**▸ G6. V8 experimental linear engine (partial) ⚑.** V8 can run some regexes on a
linear "experimental" engine, but only for patterns without backrefs/lookbehind
and only when enabled — do not assume Node is safe. Test empirically (`07`).

---

## §H — Remediation & defense

**▸ H1. Switch to a linear-time engine (RE2) ★.** The definitive fix for
untrusted input: `re2` (Node `node-re2`, Python `google-re2`, C++), Go `regexp`,
Rust `regex`. Linear by construction — ReDoS becomes impossible. Cost: no
backrefs/lookaround (usually fine for validators). Cloudflare did exactly this
after 2019.

**▸ H2. Rewrite the pattern to remove ambiguity ★.** Eliminate one of the three
evil ingredients (`01` §4): collapse nested quantifiers (`(a+)+` → `a+`), make
alternations non-overlapping (`(a|aa)` → `aa?`), replace `.*X.*X` with a
non-ambiguous form.

**▸ H3. Atomic groups `(?>...)`.** Disable backtracking into a matched section.
`(?>a+)+` can't catastrophically backtrack. Supported in Java/.NET/PCRE/Ruby;
**not** in classic JS (ES2018+ has no atomic groups — use a possessive/workaround
or RE2). Note: cannot fix *every* case (regular-expressions.info).

**▸ H4. Possessive quantifiers `a++`/`a*+`.** Same effect as atomic grouping,
terser: once matched, never give back. Java/PCRE/Ruby/.NET(`a*+` via atomic);
not in stock JS. `(\d++)` for the win on numeric runs.

**▸ H5. Anchor and bound every quantifier ★.** Replace open `+`/`*` with bounded
`{1,64}` where the domain allows, and anchor with `^…$`. A cap on repetitions
caps the backtracking fan-out.

**▸ H6. Input length cap *before* the regex ⚑.** Reject oversized input first
(`if len(x) > 254: reject` for email). Caps the polynomial term. But **a cap is a
mitigation, not a fix** — the `ms` CVE shows a 10k cap was still exploitable;
pick a cap below where the term bites, and prefer H1/H2 too.

**▸ H7. Regex timeout / interruptible match.** .NET `new Regex(p, opts, TimeSpan)`,
Java run-in-cancelable-task, Node worker-thread with a kill timer, Python
signal-based alarm. Caps one match's CPU. Microsoft: **not a security boundary** —
defense-in-depth only.

**▸ H8. CI/CD gate + no user-supplied patterns ★.** Add `regexploit`/`recheck`/
CodeQL `js/redos`/Semgrep to CI to block new evil patterns; **never** compile a
regex from user input (OWASP ASVS V1.2.9 / escape metacharacters if you must).
For the broader family: cap collection sizes (HashDoS), disable DTDs
(billion-laughs), cap decompression ratio (zip bombs).

---

## Choosing fast

- Reading source? → §A to spot the shape, §D to confirm statically.
- Have a suspected pattern? → §B/§D3–4 to get the killer input + complexity.
- Known library at a bad version? → §C.
- Need to confirm on the target? → §E (ONE request, measured, then stop).
- Not a regex? → §F and `05`.
- Writing the fix / the report? → §H and `06`.
