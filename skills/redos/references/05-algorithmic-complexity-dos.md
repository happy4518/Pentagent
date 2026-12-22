# Algorithmic-Complexity DoS Beyond Regex

ReDoS is one member of a family: **a single small input that forces super-linear
work.** Same mental model as `01` — *does one unit of input cause more than one
unit of work, with no cap in between?* Each entry below is framed **detect +
defend**, and every demonstration is **ONE crafted request / document against an
authorized target or a local harness** — never volumetric, never amplification,
never aimed at a third party. Legend: `‹…›` placeholder · `▸` entry · `⚑` gotcha ·
`★` high-signal.

---

## 1. HashDoS (hash-collision complexity) ★

**What.** Hash tables give O(1) insert/lookup *on average*, but O(n) per
operation when keys collide — O(n²) to insert n colliding keys. If the hash
function is deterministic and known (and unseeded), an attacker crafts many keys
in the same bucket. Introduced by **Crosby & Wallach (USENIX 2003)**; it is
low-bandwidth by design (the cost is server-side CPU, not your bandwidth).

**Where one request carries n colliding keys.** Any untrusted key/value
collection parsed into a map:
- a **JSON object** body with thousands of crafted keys,
- a **form-urlencoded** body (`a=1&b=2&…`) → the framework's param map,
- **HTTP headers** / query parameters → the header/param map,
- a **multipart** form with many named parts.

One large request with many colliding keys triggers the O(n²) worst case on its
own — that is why HashDoS fits the single-request discipline.

**Detect.**
- Does the app parse an untrusted collection into a hash map? What hash does the
  runtime use, and is it **seeded/randomized**?
- Local harness: build n keys that collide under the target's hash, insert, and
  plot insert-time vs n — quadratic growth confirms.
- Historic sinks: pre-2012 PHP/Java/Python/Ruby collection parsers (the 2011
  28c3 "Efficient DoS" wave), and more recently unseeded hash maps in lower-level
  languages. The 2025 QUIC work (NCC Group / Black Hat EU) showed collisions in
  `xquic` via an "equivalent-substring" technique.

**Defend.**
- **Randomized-seed hashing** (SipHash with a per-process secret) — adopted by
  Python (3.3+, `PYTHONHASHSEED`), Ruby, Perl, Rust `HashMap`, modern JS engines.
- **Cap collection size** (max params/headers/JSON keys per request).
- Use data structures with guaranteed worst case (balanced tree / `O(log n)`)
  for untrusted keys.

[Crosby & Wallach, USENIX Security 2003](https://www.usenix.org/legacy/event/sec03/tech/full_papers/crosby/crosby_html/index.html) ·
[NCC Group: Hash DoS in QUIC implementations](https://www.nccgroup.com/research/technical-advisory-hash-denial-of-service-attack-in-multiple-quic-implementations/).

---

## 2. Billion laughs / XML entity expansion ⚡  →  see `../xxe`

**What.** A tiny XML document defines nested entities (`&lol9;` → ten `&lol8;` →
…) that expand to gigabytes of memory/CPU from a few hundred bytes — exponential.
"Parameter blowup" and "quadratic blowup" are polynomial siblings.

**Do not duplicate — cross-reference.** The full payloads, parameter-entity
variants, and exploitation/impact framing live in the **`../xxe`** skill:
`../xxe/references/03-techniques-catalog.md` §H and
`../xxe/references/07-exploitation-and-impact.md` (which already notes "billion
laughs / parameter blowup — note the potential; don't fire in prod; DoS is often
out of scope").

**Detect.** XML parser with **DTD processing / entity expansion enabled**.
**Defend.** Disable DTDs (`FEATURE_SECURE_PROCESSING`,
`disallow-doctype-decl`), or cap entity expansion depth/count; prefer a
non-expanding parser.

---

## 3. Decompression / zip bombs ⏱  →  see `../file-upload`

**What.** A tiny archive or zlib/gzip stream expands to gigabytes on
decompression (high ratio, nested archives, PNG zlib bomb). One uploaded file
exhausts disk/memory/CPU.

**Do not duplicate — cross-reference.** The upload-side detail lives in the
**`../file-upload`** skill:
`../file-upload/references/08-exploitation-and-impact.md` (`▸ Decompression
bomb` and `▸ Pixel flood`) and `../file-upload/references/06-path-and-overwrite.md`.
It already states: confirm the extractor has no ratio/size cap — **a short spike,
not a sustained flood**.

**Detect.** Does the extractor/image-decoder have **no ratio or absolute-size
cap**? (See [libpng decompression bombs](https://libpng.sourceforge.io/decompression_bombs.html).)
**Defend.** Cap decompressed size *and* ratio, stream with a hard byte limit,
reject nested archives beyond a depth, cap declared image dimensions before
allocation (pixel flood).

---

## 4. Quadratic (and worse) string / parse blow-up ⏱

**What.** Accidental O(n²) on attacker input:
- repeated string concatenation in a loop (immutable strings → O(n²) copying),
- a parser that re-scans from the start per token,
- `str.replace`/`split` used in a loop over growing data,
- naive CSV/TSV parsing that is quadratic in line length.

**Detect.** Local harness: feed inputs of size n = 1k, 2k, 4k, 8k and time the
operation; a 4× jump per doubling is quadratic. In source, look for a loop whose
body touches all of the accumulated-so-far data.
**Defend.** Use `StringBuilder`/`bytes.Buffer`/rope, linear single-pass parsers,
and streaming with bounded buffers; cap input length.

---

## 5. Inefficient sort / pagination / query ⏱

**What.**
- A **user-controlled sort key** or comparator that degrades to O(n²) (or a
  comparator that throws on adversarial ordering).
- **Deep offset pagination** (`OFFSET 1000000`) or an uncapped `limit`/`pageSize`
  forcing full scans/sorts.
- A single request asking the DB to sort/aggregate an unbounded set.

**Detect.** Time response vs page depth / requested row count with single
requests; look for `ORDER BY <userInput>` and uncapped `limit`.
**Defend.** Cap `pageSize`, use **keyset/seek pagination** instead of `OFFSET`,
allow-list sortable columns, bound result sets, add indexes.

---

## 6. JSON / YAML / document parse amplification ⚡/⏱

**What.**
- **YAML alias bomb** — anchors referenced repeatedly (`a: &a [*a,*a]` nested)
  expand exponentially (the YAML "billion laughs").
- **Deeply nested JSON/array** — `[[[[…]]]]` thousands deep blows recursive
  parsers (stack/CPU), and deeply nested objects stress key maps.
- **Large number / bignum** literals forcing arbitrary-precision math.

**Detect.** Nesting depth, alias usage, numeric magnitude in one document; time
parse vs depth in a harness.
**Defend.** Depth caps, disable YAML aliases / use `yaml.safe_load`, reject
documents past a size/nesting limit, bound numeric precision.

---

## 7. Memory / allocation amplification from a declared size ⏱

**What.** A single field declares a size the server trusts and pre-allocates: an
image header's `width×height` (pixel flood → `../file-upload`), a protocol
length prefix, a `?count=` / `repeat` parameter, an `Array(n)` from input.

**Detect.** Does a small declared number cause a large allocation *before*
validation? Send one request with a large declared value (not large *data*) and
watch memory/time.
**Defend.** Validate and cap declared sizes **before** allocating; allocate lazily
/ stream; reject implausible dimensions/counts.

---

## 8. Protocol / parser state blow-up ⚡

**What.** A single request/connection forcing super-linear server bookkeeping:
multipart with tens of thousands of parts, huge header counts, HTTP/2
HPACK/CONTINUATION flood, QUIC connection-ID hash flooding (NCC/Black Hat EU
2025). These straddle the line toward network DoS.

**Detect (defensively).** Count parts/headers/fields per request; review whether
the server caps them. For first-party systems, a local harness proves the
per-request blow-up.
**Defend.** Hard caps on part/header/field counts per request; apply the
framework's limits (`maxParameterCount`, header-count limits); keep protocol
stacks patched.

> ⚑ **Scope line for §8 (and §1).** These shade into protocol/network DoS. Do the
> *detection* by source review and a **local** harness, and the *defense* in code.
> Do **not** fuzz a third party's protocol stack — that is volumetric testing and
> out of scope. If the only way to show impact is sustained load, you report the
> vector + remediation from analysis, not a live flood.

---

## The common defense pattern (all eight)

1. **Cap the input** (length, count, depth, ratio, declared size) *before* the
   expensive operation.
2. **Use a worst-case-bounded algorithm/engine** (linear regex, seeded hash,
   non-expanding parser, keyset pagination).
3. **Fail fast and cheaply** on inputs that exceed the cap — reject, don't
   process-then-truncate.
4. **Isolate and time-box** untrusted work (worker with a kill timer) as
   defense-in-depth — never as the only control.

Sources:
[Crosby & Wallach 2003](https://www.usenix.org/legacy/event/sec03/tech/full_papers/crosby/crosby_html/index.html) ·
[NCC Group QUIC HashDoS](https://www.nccgroup.com/research/technical-advisory-hash-denial-of-service-attack-in-multiple-quic-implementations/) ·
[libpng decompression bombs](https://libpng.sourceforge.io/decompression_bombs.html) ·
`../xxe` (billion laughs) · `../file-upload` (decompression / pixel flood).
