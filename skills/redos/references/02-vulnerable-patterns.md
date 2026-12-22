# Vulnerable Patterns — Evil Shapes & Real CVE Regexes

The shapes that backtrack catastrophically, then the exact regexes from real
disclosed CVEs. Recognising these in source is most of source-review ReDoS. For
each, the **killer input** is the smallest string that forces worst-case
backtracking. Legend: `‹…›` placeholder · `▸` shape/entry · `⚑` gotcha · `★`
high-signal · ⏱ = polynomial (needs long input) vs ⚡ = exponential (needs ~30+).

---

## §A — The canonical evil shapes

**▸ Nested quantifier (quantifier over a quantified group) ⚡.** The archetype.
```
(a+)+$        (a*)*$        (\d+)*$        ([a-z]+)+$
```
Killer: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!` (30+ `a`s + a non-matching char). The
`$`/trailing char fails → engine tries all 2ⁿ partitions.

**▸ Quantified character-class group, starred ⚡.** The real-world dress of the
above — looks innocent in a validator.
```
([a-zA-Z]+)*$        (\w+)*$        ([a-z0-9]+)*$
```
Killer: 30+ class chars + one out-of-class char: `aaaa…aaaa!`.

**▸ Overlapping alternation under repetition ⚡.** Branches match the *same* text,
so each position has two ways to be consumed.
```
(a|a)*$        (a|a?)+$        (.|\n)*$   (mild)
```
Killer: `aaaa…aaaa!`.

**▸ Alternation with a superset branch — `(a|aa)+` ⚡.** The classic OWASP evil
regex; `a` and `aa` overlap so partitions explode.
```
(a|aa)+$        (a|aa)*$        (ab|a|b)+$
```
Killer: `aaaa…aaaa!` (for `(a|aa)+$`, a long run of `a` then `!`).

**▸ Optional-inside-repetition — `(a?)*` / `(a*)?` style ⚡.** The optional makes
the group matchable in exponentially many ways over a run.
```
(a?)+$        (a?a?)+$        (\s?)+$
```

**▸ Quantified group + overlapping trailing token ⏱→⚡.** The group's class and
the following token overlap, so the split point between them is ambiguous.
```
\d+\d+$            x*x*$            [a-z]+[a-z]+$
(\.\w+)*\.\w+$
```

**▸ Sequential overlapping quantifiers (polynomial) ⏱.** Two `.*`/`\S*` that can
both eat the same characters → O(n²) (add a third → O(n³)).
```
.*a.*a$            \s*\S*\s*$           ^.*.*=.*$   (the Cloudflare WAF shape)
```
Killer: tens of thousands of chars that *almost* match. Needs no failing tail;
the ambiguity itself is quadratic.

**▸ Repetition of a group ending in an optional/overlap-prone separator ⏱.**
Common in CSV/list/path validators.
```
(\w+,)*\w+$        (.*,)*$            ([^,]*,)*$
(\/\w+)*\/?$
```
Killer: `a,a,a,...,a,` ×many then a non-matching tail, or a long run with a bad
final separator.

**▸ Unanchored evil pattern that must ultimately fail ⚡.** No `$` needed — any
required context after the group that can fail (a literal, a lookahead, word
boundary) supplies the failing tail.
```
(a+)+b             (a+)+\b!            foo(a+)+bar
```

**▸ Catastrophic lookaround / backreference ⚡.** Lookahead containing a nested
quantifier, or a backreference re-scanning. (These can't be ported to RE2, a
remediation signal in itself.)
```
^(?=(a+)+$)        (\w+)\s+\1          (a+)+(?!b)
```

**▸ Nested repetition with whitespace/newline classes ⏱.** `\s`/`\S`/`[\s\S]`
pairs around user text; frequent in header, HTML, and log parsers.
```
(\s+)+$            ([\s\S]*?)*         (\s*\S\s*)+$
```

**▸ Unicode / `.`-with-DOTALL over long input ⏱.** `(.*)*` style with
`s`/DOTALL across multi-line attacker blobs; low exponent but large n possible.
```
(.*)*$             ((.|\n)+)+$
```

> ⚑ Pattern-spotting heuristic: **a `)` immediately followed by `+`, `*`, or
> `{n,}` where the group already contains `+`/`*`/`{n,}`/an overlapping `|`** is
> the tell. Grep source for `)[+*]` and `)\{` and eyeball each hit (`04`).

---

## §B — Real CVE patterns (the exact vulnerable regex)

These are the disclosed, fixed bugs. Use them as recognition templates — the
*shape* recurs constantly in code that never got a CVE. Confirm the vulnerable
*version range* via the advisory before claiming a finding.

**▸ lodash `trim`/`trimEnd`/`toNumber` — CVE-2020-28500 (⏱ polynomial, fixed
4.17.21).** Whitespace-trimming regex with overlapping repetition; blows up on a
long run of whitespace.
```
// reD5oS surface: lodash's trim used a pattern of the shape
/^[\s﻿\xA0]+|[\s﻿\xA0]+$/   // + toNumber's binary/number regexes
```
Killer: `_.trim(' '.repeat(50000) + 'a')` — ~50k whitespace chars. Polynomial;
needs a field that accepts large strings.
[SNYK-JS-LODASH-1018905](https://security.snyk.io/vuln/SNYK-JS-LODASH-1018905).

**▸ lodash date-parse — CVE-2019-1010266 (⏱, fixed 4.17.11).** Regex date
parsing "may cause a slowdown of 2 seconds per 50k characters." Same lesson:
unbounded string into a backtracking parser.
[SNYK-JS-LODASH-73639](https://security.snyk.io/vuln/SNYK-JS-LODASH-73639).

**▸ moment `preprocessRFC2822()` — CVE-2022-31129 (⏱, fixed 2.29.4).** RFC-2822
date-string normalization regex; crafted strings **over ~10k chars** blow up.
```
// moment fed user date strings through an RFC2822 cleanup regex with
// overlapping whitespace/comment handling — quadratic on long near-dates
```
Killer: a ~10k+ char pseudo-date passed to `moment(userInput)`.
[SNYK-JS-MOMENT-2944238](https://security.snyk.io/vuln/SNYK-JS-MOMENT-2944238).

**▸ moment locale format/standalone — pre-2.15.2 (⏱).** Any locale with separate
`format`/`standalone` options where `format` input is user-controlled.
[npm:moment:20161019](https://security.snyk.io/vuln/npm:moment:20161019).

**▸ marked (Markdown) — CVE-2018-25110 & later (fixed <0.3.18, 0.6.2, 0.7.0,
4.0.10).** Several inline-grammar regexes backtrack — one in the `_label`
sub-rule using backticks, others in `em`/link/heading parsing.
```
// marked inline rules of the shape /(?:[^`]+|`)*/ and nested em/link patterns
```
Killer: crafted Markdown with long runs of the overlapping delimiter (e.g. many
backticks / brackets) that never close.
[SNYK-JS-MARKED-451341](https://security.snyk.io/vuln/SNYK-JS-MARKED-451341) ·
[npm:marked:20180225](https://security.snyk.io/vuln/npm:marked:20180225).

**▸ ms (duration parser) — ReDoS (incomplete fix, then length cap).** The fix
limited input to 10,000 chars; that proved insufficient and could still block
the event loop ~0.3 s. Lesson: **a length cap is a mitigation, not a fix**, if
the cap is still large enough for the polynomial term to bite.
[ms advisory (Snyk)](https://security.snyk.io/).

**▸ validator.js `isEmail` / `isHSL` / `isSlug` etc. — multiple (fixed 13.6.0,
and 9.4.1, 3.22.1 earlier).** Classic evil email/color/slug regexes.
`isHSL`'s PoC loops input lengths up to 50,000.
```
// email/HSL validators with (group+)* over character classes
```
Killer: `validator.isEmail('a'.repeat(50000) + '@')` style long near-valid input.
[SNYK-JS-VALIDATOR-1090599](https://security.snyk.io/vuln/SNYK-JS-VALIDATOR-1090599) ·
[SNYK-JS-VALIDATOR-1090601](https://security.snyk.io/vuln/SNYK-JS-VALIDATOR-1090601).

**▸ OWASP's worked real-world examples (recognition templates).**
```
# Email (ReGexLib id=1757) — evil part is (([\-.]|[_]+)?([a-zA-Z0-9]+))*
^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$
# Java classname (OWASP Validation Regex Repository) — evil part is (([a-z])+.)+
^(([a-z])+.)+[A-Z]([a-z])+$
```
Both die on `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!`.
[OWASP ReDoS](https://community.owasp.org/attacks/Regular_expression_Denial_of_Service_-_ReDoS).

**▸ Framework/library families that recur (same shapes, many CVEs).**
- **UA-parser** libraries (`ua-parser-js`, python `ua-parser`) — huge regex sets
  applied to the fully-controlled `User-Agent` header. Historically multiple
  ReDoS CVEs.
- **Spring `UriTemplate` / `AntPathMatcher`**, **Rails/ActionPack** (several
  CVEs), **Django `URLValidator` / `EmailValidator`** (CVE-2019-14232/14233 et
  al.), **tough-cookie**, **minimatch**, **semver**, **ipaddress**, **color-string**.
- **Email anchors generally:** any `isEmail`-style regex with `([^@]+)+` or a
  starred group of allowed chars before `@`.

> ★ When you find one of these libraries at a **vulnerable version** on an input
> path you control, you often have the finding before writing any payload — the
> killer input is in the advisory. Confirm the version and the reachable sink,
> then one measured request (`04`).

See also: evil-regex injection — if the app lets a **user supply the regex
itself** (search "regex mode", rule editors, `grep`-as-a-service), they can plant
`^(([a-z])+.)+[A-Z]([a-z])+$` and the killer input themselves. That is the worst
case and is covered in `03` §A/§D and `05`.
