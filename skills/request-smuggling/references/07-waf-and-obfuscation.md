# WAF Evasion & Header Obfuscation

TE.TE desync *is* an obfuscation problem: both servers understand `Transfer-Encoding`, so
you must mangle the header so **exactly one** of them stops recognizing it. The same
obfuscation discipline defeats WAFs (AWS Desync Guardian, Imperva, Akamai, ModSecurity)
that blacklist "dangerous" framing. This file is the systematic matrix behind catalog §B/§C
plus the ordering/folding/duplication tricks. References: PortSwigger Academy
[obfuscating TE headers](https://portswigger.net/web-security/request-smuggling/obfuscating-te-header),
PayloadsAllTheThings, HackTricks, and the 2025 bare-LF findings.

> ⚑ Goal is always a **split in interpretation**, not a "more evil" header. Change one
> variable at a time and watch which server flips (`02` detection). A permutation that both
> servers accept, or both reject, is useless.

---

## 1. Transfer-Encoding obfuscation matrix

Each row is a mutation of `Transfer-Encoding: chunked`. "Effect" = how parsers typically
diverge. Try both directions (FE accepts/BE rejects **and** FE rejects/BE accepts).

| # | Mutation | Bytes | Why it splits |
|---|----------|-------|---------------|
| 1 | Space before colon | `Transfer-Encoding : chunked` | Strict RFC parser: name must abut `:` → ignores; lenient → accepts |
| 2 | Tab before colon | `Transfer-Encoding\t: chunked` | Tab not allowed in name by RFC; tolerance varies |
| 3 | Tab after colon | `Transfer-Encoding:\tchunked` | Tab as OWS vs part of value |
| 4 | Leading space(s) in value | `Transfer-Encoding:  chunked` | One side trims OWS, other keeps |
| 5 | Vertical tab in value | `Transfer-Encoding:\x0bchunked` | VT treated as whitespace by one side only |
| 6 | Form-feed in value | `Transfer-Encoding:\x0cchunked` | FF whitespace tolerance diverges |
| 7 | Trailing space/CR in value | `Transfer-Encoding: chunked\x0d` | Lone CR vs CRLF handling |
| 8 | Case on value | `Transfer-Encoding: Chunked` / `CHUNKED` | Case-sensitive comparator ignores → CL fallback |
| 9 | Quoted value | `Transfer-Encoding: "chunked"` | Quote-stripping differs |
| 10 | Bogus value, chunked-adjacent | `Transfer-Encoding: xchunked` / `chunkedx` / `chunk` | Substring vs exact match |
| 11 | Unknown value | `Transfer-Encoding: identity` / `cow` / `gzip, chunked` | One honors last token (`chunked`), other the whole string |
| 12 | Duplicate TE (valid + bogus) | two `Transfer-Encoding:` lines | FE honors first, BE honors last (or reverse) |
| 13 | Name case | `transfer-encoding: chunked` | Should be case-insensitive; bespoke proxies differ |
| 14 | Line folding (continuation) | `Transfer-Encoding:\r\n\tchunked` | Obsolete folding: one rejoins, one sees empty TE + stray line |
| 15 | Bare-LF termination | `Transfer-Encoding: chunked\n` | FE needs CRLF (ignores), BE accepts LF (2025 class) |
| 16 | Null byte in name/value | `Transfer-Encoding\x00: chunked` | NUL truncation in C vs managed parsers |
| 17 | Underscore variant | `Transfer_Encoding: chunked` | Some stacks map `_`↔`-`; most don't → one side blind |
| 18 | Smuggled via folded junk | `X: x\r\n\tTransfer-Encoding: chunked` | Folding hides the real TE behind a benign header |

⚑ **Chunk-body obfuscation** (separate from the header): some parsers accept **chunk
extensions** (`5c;foo=bar\r\n…`) or non-standard chunk-size whitespace. The 2025 timeline
lists **TE.TE via chunk extensions** as its own class — if the header matrix stalls, mutate
the chunk line, not just the header.

---

## 2. Content-Length obfuscation matrix

For CL.CL, CL.0, and TE.CL where the CL side is the lever.

| Mutation | Example | Why it splits |
|----------|---------|---------------|
| Duplicate CL, divergent | `Content-Length: 0` + `Content-Length: 44` | FE picks one, BE the other |
| Leading zeros | `Content-Length: 006` | Numeric-parse leniency |
| Leading `+`/sign | `Content-Length: +6` | Sign tolerance |
| OWS around value | `Content-Length:  6 ` | Trim differs; a rejected CL may fall to TE/zero |
| Space before colon | `Content-Length : 6` | FE ignores → uses other CL / TE |
| Hex/garbage value | `Content-Length: 0x6` | One parses prefix `0`, other errors |
| Name case/underscore | `content-length:` / `Content_Length:` | Normalization differs |
| CL on bodyless method | `GET` + `Content-Length: 44` | FE drops it, BE honors → CL.0/desync |

---

## 3. Header ordering & duplication

- **Which duplicate wins?** Servers disagree on first-vs-last for duplicate `Transfer-Encoding`,
  `Content-Length`, and `Host`. Enumerate: put the "real" one first in one test, last in
  the next.
- **Order of CL vs TE:** some parsers only check for TE if they haven't already committed to
  CL (or vice versa); swap their order.
- **Duplicate `Host`** → routing/`Host`-of-troubles (`03` F9) and SSRF-to-internal.
- **Interleave a junk header** between CL and TE to defeat WAF rules that key on adjacency.

---

## 4. Line endings: CRLF, bare-LF, bare-CR

RFC 9112 permits a bare `\n` as a line terminator; it also says to be liberal in what you
accept — which is exactly what breaks things.
- **Bare-LF (`\n`)** between headers: FE expecting `\r\n` may treat the line as not
  terminated (folds/ignores), BE accepts it → V-H/H-V discrepancy. The engine behind many
  2025 Expect and TE obfuscations.
- **Bare-CR (`\r`)** without LF: rarer, but some parsers treat it as a line end.
- **CRLF *inside* a value** (esp. via HTTP/2 downgrade, `04` §5): injects new header lines.
⚑ Burp normalizes line endings — use the Inspector / "don't update Content-Length" and, for
bare-LF, HTTP Request Smuggler or a patched Turbo Intruder HTTP client (Burp Repeater may
silently CRLF-ify your LF).

---

## 5. Line folding (obsolete header continuation)

A header line beginning with SP/TAB is a continuation of the previous header (deprecated by
RFC 7230 but still accepted by many). Uses:
- **Hide a header from one server:** fold `Transfer-Encoding` so a folding-aware server
  rejoins it (sees TE) while a folding-rejecting server sees a stray value line.
  ```
  Foo: bar
   Transfer-Encoding: chunked
  ```
- **Smuggle a value:** fold attacker data into a trusted header the BE reads.

---

## 6. Method / target obfuscation

- **Switch outer method** when the FE rejects bodies on `GET`: use `POST`/`OPTIONS` (TE.0
  used `OPTIONS`, `03` A6).
- **Absolute-URI request line** (`GET http://‹host›/ HTTP/1.1`) or odd `:path` (h2) to
  confuse routing/`Host` derivation.
- **Trailing-slash / case / dot-segment** path variants to hit early-response gadgets and
  cache keys (`05` §4).

---

## 7. Defeating specific WAFs / mitigations (notes)

- **AWS ALB Desync Guardian:** blocked CL.TE; **H2.TE** bypassed it (`04` §3). Even after
  the H2.TE fix, **header smuggling** (H-V: spoofed IP, sometimes auth bypass) remained.
  Mitigation flags: `routing.http.drop_invalid_header_fields.enabled`,
  `routing.http.desync_mitigation_mode = strictest`.
- **Akamai:** obfuscated **Expect** → CL.0 (**CVE-2025-32094**); plain TE obfuscations were
  historically caught — the Expect vector was the bypass.
- **TE-blacklisting WAFs generally:** pivot to **CL.0 / 0.CL / Expect** which use *no*
  `Transfer-Encoding` at all (`03` §A/§E) — the single most reliable WAF sidestep.
- **ModSecurity / generic:** combine a benign interleaved header + line folding + bogus-value
  TE so the rule's regex doesn't see a clean `Transfer-Encoding: chunked`.

---

## 8. Obfuscation workflow

```
pick a discrepancy direction (V-H or H-V)
  → run HTTP Request Smuggler permutation engine (it tries this matrix for you)
  → for each reported split, confirm with timing + single-connection differential
  → if a WAF blocks TE entirely, switch to CL.0/0.CL/Expect (no TE)
  → if HTTP/2 edge, move the obfuscation into h2 headers / downgrade (04)
  → lock the exact bytes (line endings!) before writing the PoC
```

> ⚑ Obfuscation changes *which* server mis-parses, never *whether* smuggling is safe. Keep
> the follow-up request yours and avoid shared caches regardless of how clever the bypass.

> Next: `08-payloads-and-cheatsheet.md` for copy-paste raw requests per class.
