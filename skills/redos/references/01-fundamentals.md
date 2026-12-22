# Fundamentals — How Backtracking Engines Blow Up

ReDoS is not a parsing trick you memorize; it falls out of *how a particular
regex engine is implemented*. Understand the engine and the blow-up predicts
itself. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. Two kinds of regex engine

A regular language can be matched two ways:

- **DFA / NFA-simulation (linear-time).** Builds (or simulates) a finite
  automaton and advances through the input **once**, tracking all live states in
  parallel. Worst case is **O(n·m)** (input length × pattern size) — no input
  can make it super-linear. Engines: **RE2** (Google), **Go `regexp`**, **Rust
  `regex` crate**, most `grep` builds (`grep` default / `grep -E`), `awk`.
  *These engines are immune to ReDoS by construction.* They pay for it by **not
  supporting backreferences or lookaround** (features that aren't regular).

- **Backtracking (recursive, super-linear).** Tries one path; on failure it
  *backtracks* and tries the next alternative/quantifier partition. This gives
  backreferences and lookaround but makes worst-case time **exponential** on
  adversarial input. Engines: **PCRE** (PHP `preg_*`, many C apps), **JavaScript**
  (V8/`Irregexp` — though V8 can fall back to a linear "experimental" engine for
  some patterns), **Java `java.util.regex`**, **.NET `System.Text.RegularExpressions`**
  (non-atomic by default), **Python `re`**, **Ruby `Onigmo`**, **Perl**.

> ★ **The first question in every ReDoS triage: which engine?** An "evil" pattern
> running under RE2/Go/Rust is a non-finding. The same pattern under JS/PCRE/
> Java/.NET/Python/Ruby is where the money is.

⚑ Python 3.11+ `re` got some optimizations but is still a backtracker. Java's
engine historically recursed and could even `StackOverflowError` on deep
backtracking. .NET added a non-backtracking option (`RegexOptions.NonBacktracking`,
.NET 7+) — but it is **opt-in**; default is still backtracking. Node.js inherits
V8's behavior and runs on a **single event-loop thread**, which makes ReDoS
especially severe there (one request freezes *everything*).

---

## 2. Backtracking, concretely

Consider `^(a+)+$` against `aaaaaaaaaaaaaaaaX` (sixteen `a`s then a non-`a`).

- The inner `a+` and the outer `(...)+` can **partition** the run of `a`s in many
  ways: `a|a|a…`, `aa|a…`, `aaa|…`, etc. Each partition is a distinct path the
  engine can take to match the leading `a`s.
- As long as the final `$` succeeds, the engine stops at the first partition. But
  the trailing `X` makes `$` **fail**, so the engine dutifully backtracks and
  tries **every** partition before concluding "no match".
- The number of partitions of *n* identical characters between two nested
  quantifiers grows as **2ⁿ**. Per OWASP's own figures for `^(a+)+$`: 4 `a`s →
  **16** paths; 16 `a`s → **65,536** paths; and it **doubles with every extra
  character**. Thirty-ish `a`s and the match takes seconds; forty and it's
  effectively forever.

This is **catastrophic (exponential) backtracking**. The input is tiny; the work
is 2ⁿ.

---

## 3. Exponential vs polynomial blow-up

Not all ReDoS is exponential. The dangerous classes:

- **Exponential — O(2ⁿ).** *Nested* quantifiers over the same character class,
  where an inner repetition sits inside an outer repetition: `(a+)+`, `(a*)*`,
  `([a-z]+)*`, `(\d+)*`. A single failing tail triggers 2ⁿ partition attempts.
  Lethal from ~30 characters.

- **Polynomial — O(n²), O(n³)…** *Sequential* ambiguity: two (or k)
  quantifiers that can both consume the same characters, usually separated by
  other tokens. `.*a.*a`, `\s*\S*\s*`, `(.*,){n}`, or a quantified sub-pattern
  followed by another that overlaps it. Each extra overlapping quantifier adds a
  power. O(n²) needs longer input (tens of thousands of chars) to bite but is
  still a single-request DoS when no length cap exists. The lodash `trim`/
  `toNumber` and moment `preprocessRFC2822` CVEs are **polynomial**, which is why
  their PoCs use 10k–50k-character strings.

> ⚑ Severity hinges on the exponent *and* the length cap. Exponential needs ~30
> chars → almost always exploitable. Quadratic needs ~50k chars → exploitable
> only if the field accepts strings that long. **Always find the length cap.**

---

## 4. The three ingredients of an evil regex

Per OWASP, a regex is **"evil"** if it has **grouping with repetition**, and
inside the repeated group there is **either another repetition or an alternation
with overlapping branches**. Concretely you need all three:

1. **A repetition quantifier** (`+`, `*`, `{n,}`) …
2. **…over a sub-expression that is itself ambiguous** — either a nested
   quantifier (`(a+)+`) or an alternation whose branches can match the same text
   (`(a|a)*`, `(a|aa)*`, `(a|ab)*`) …
3. **…followed by something that can fail** — an anchor (`$`), a literal, or end
   of a longer required tail. The failing tail is what forces the engine to
   explore every path. (Unanchored patterns can still blow up when the surrounding
   match must ultimately fail, but the classic PoCs append a non-matching `!`.)

Remove any one ingredient and the blow-up usually disappears. That is also the
basis of remediation (`06`).

---

## 5. Where regex runs on user input (the attack surface)

Regex is everywhere input is *shaped or validated*. Hunt these sinks:

- **Input validators** ★ — email, URL, hostname, phone, postal code, slug,
  username, password policy, credit-card, IBAN, color (`#hex`/`hsl`), date/time,
  semver, UUID. Validation libraries are the #1 source of ReDoS CVEs
  (validator.js, every framework's `Validators.pattern`).
- **Search / filter / query parsing** — user-supplied search terms compiled into
  a regex, "advanced search" wildcards, log-query DSLs.
- **Log / User-Agent / Referer parsing** ★ — UA-parser libraries (famous ReDoS
  CVEs), access-log parsers, SIEM/ingest pipelines applying regex to every line
  of attacker-influenced headers. The input (your UA string) is fully attacker-
  controlled and often unbounded.
- **WAF / IDS / IPS rules** — ironically, the defender's own regex. The 2019
  Cloudflare global outage was a PCRE ReDoS in a WAF rule (`.*.*=.*`); they
  rewrote the WAF on a non-backtracking Rust engine afterward.
- **Markup / markdown / templating** — `marked`, syntax highlighters, BBCode,
  rich-text sanitizers using regex for link/image/code parsing.
- **Routing & config** — route patterns, redirect allow-lists, CSP/CORS origin
  matching, `.htaccess`/rewrite rules built from input.
- **Data transformation** — `trim`/`toNumber`/number-formatting (lodash),
  date parsing (moment), CSV/field splitting, `String.prototype.replace` with a
  regex on user data.
- **Client-side** — the same engine (V8) runs in the browser; a vulnerable regex
  in client JS applied to URL/hash/`postMessage` data hangs the victim's tab (a
  self/stored DoS, lower severity but real).

> Rule of thumb: **anywhere an app says "is this a valid X?" there is probably a
> regex, and it probably runs on fully attacker-controlled bytes.** That is your
> first place to look.

---

## 6. Why it matters more on some runtimes

- **Single-threaded event loops (Node.js, and any single-worker async server).**
  One crafted request occupies the only thread → *the entire process* stops
  serving *all* users. This is the highest-severity ReDoS and is why Node ReDoS
  bugs score well.
- **Thread/worker pools (Java/Tomcat, .NET, PHP-FPM, Python WSGI/Gunicorn).**
  Each crafted request pins one worker. With *k* workers, a handful of
  single-request stalls exhausts the pool → full unavailability from very low
  request volume (still "a few requests", not a flood).
- **Per-request CPU limits / timeouts.** Some platforms kill a request after N
  seconds. That turns a hang into a 500 and *blunts* ReDoS — note it, because it
  changes severity (the attacker burns CPU but doesn't necessarily wedge the
  box). Microsoft explicitly warns its regex timeout is *not* a security boundary
  against malicious patterns — it caps one match, it doesn't fix the pattern.

Sources:
[OWASP ReDoS](https://community.owasp.org/attacks/Regular_expression_Denial_of_Service_-_ReDoS) ·
[Okta: Attacking Evil Regex](https://sec.okta.com/articles/2020/04/attacking-evil-regex-understanding-regular-expression-denial-service) ·
[Snyk: ReDoS & catastrophic backtracking](https://snyk.io/blog/redos-and-catastrophic-backtracking/) ·
[SoK: Literature & Engineering Review of ReDoS (arXiv 2406.11618)](https://arxiv.org/pdf/2406.11618) ·
[regular-expressions.info: Runaway regex & catastrophic backtracking](https://www.regular-expressions.info/catastrophic.html).
