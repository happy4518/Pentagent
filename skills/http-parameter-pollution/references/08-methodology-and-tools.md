# Methodology & Tooling

A repeatable workflow for finding HPP at scale, plus the tools for each step. Works for a
single app or a wide bug-bounty scope. HPP is cheap to test (one extra `&key=value`) but
only matters when you prove a *consequence* — budget your time on escalation, not on
collecting bare differentials. Legend: `‹…›` placeholder · `⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and logged-out; let
  proxy history build.
- **Inventory every parameter** in every transport: query string, urlencoded body, JSON
  bodies (and their keys), multipart parts, path/matrix segments, and any param the app
  *generates itself* (hidden form fields, server-set defaults, OAuth/redirect params).
- Note parameters that control **value-sensitive logic** (price, qty, role, id, account,
  recipient, status, redirect/url) and parameters the app **reflects into generated
  links/redirects/forms** — those are your server-side-override and client-side-HPP
  candidates respectively.
- **Fingerprint the stack**: `Server`/`X-Powered-By` headers, Wappalyzer, error pages,
  cookie names (`PHPSESSID`, `JSESSIONID`, `csrftoken`/`sessionid` Django, `_rails`...).

### 2. Fingerprint the parser ★
For a representative parameter, send the differential probe and read the **raw** output:
```
?p=AAAA&p=BBBB     → AAAA (first) · BBBB (last) · AAAA,BBBB (concat) · both (array)
```
Also probe `p[]`, `p%00x`, `;` separator, and case-collision (`07 §1`). Record
first/last/all/array per endpoint — the same app can differ by route/framework (`02`).
⚑ Confirm *both* how the **edge/WAF** treats duplicates and how the **origin** does; the
gap between them is the exploit (`02 §E`).

### 3. Hunt the four payoffs
- **Override** (`04 §3`): duplicate value-sensitive params in the winning position;
  look for accepted price/role/qty/recipient changes.
- **Validation desync** (`04 §2`): duplicate identity/authz params; look for
  authorize-A-act-B.
- **WAF bypass** (`04 §1`): take an already-blocked payload and split it
  (occurrence/join/transport); confirm it now **executes**.
- **Client-side** (`05`): inject `%26marker` into every reflected param; grep raw output
  for a decoded extra param in a URL attribute.

### 4. Escalate to a consequence
Chain to the target class (`06`, `../sqli`/`../xss`/`../ssrf`/`../open-redirect`/
`../access-control`). Prove the override took effect / the payload ran / the victim
request carried your param.

### 5. Document
Minimal raw request, raw response/generated HTML, the two disagreeing components named,
the consequence, remediation (`06` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — the primary HPP tool. Repeater (hand-craft duplicates, reorder
  occurrences, move a copy query→body), Intruder (fuzz which occurrence wins), **Logger**/
  Logger++ (spot how the app echoes duplicates), Comparer (diff single vs polluted
  responses), match/replace to auto-append a duplicate across a session.
- **Burp Param Miner ★** — discovers hidden/unlinked parameters (great for finding the
  *server-fixed* params you can then override) and has guided **server-side/query-vs-body**
  and cache-poisoning checks; use its "identify suspicious input transformations" and
  guess-headers/params features.
- **Caido** — fast modern alternative; good automation/workflow replay.
- **ZAP** — free; request editor + fuzzer; HPP scan rule.

### Discovery / wide scope
- `katana`, `hakrawler`, `gospider` — crawl for parameterized URLs.
- `gau`, `waybackurls`, `urlfinder` — historical URLs (lots of params to duplicate).
- `paramspider`, `arjun`, `x8` — parameter brute/discovery (find hidden + overridable
  params; Arjun also finds params accepted in body vs query).
- `qsreplace` / `unfurl` / `uro` — rewrite/duplicate params and dedupe at scale.
- `gf` patterns (redirect/ssrf/sqli/xss) to prioritize which params to pollute.

### Scanners (leads, not proof)
- **Nuclei** — templated checks for known HPP/param-tampering/open-redirect patterns.
- **Invicti/Acunetix** and other DAST have HPP signatures — treat hits as leads.
⚑ No scanner reliably proves HPP impact; a differential/echo hit still needs manual parser
classification and a demonstrated consequence.

### Wordlists
- SecLists `Discovery/Web-Content/` and `burp-parameter-names.txt` (for Param Miner/Arjun),
  `Fuzzing/` for payloads to split, and your own list of value-sensitive names
  (`price qty amount role isAdmin user id account to from next url redirect status`).

---

## Scaling across a wide scope

```
subdomains → live hosts → crawl + historical URLs → extract params
  → fingerprint parser per host (?p=AAAA&p=BBBB)              [bucket first/last/all/array]
  → duplicate value-sensitive params in the winning position [override candidates]
  → inject %26marker into reflected params                   [client-side HPP candidates]
  → split known-blocked payloads across dup/body/json        [WAF-bypass candidates]
  → manual escalation on every hit → consequence + report
```

Example glue (authorized targets only):
```bash
# flag endpoints where duplicating a param changes the response (parser differential lead)
gau ‹domain› | uro | grep '=' | while read u; do
  a=$(curl -sk "$u"); b=$(curl -sk "${u}&$(echo "$u" | sed -E 's/.*[?&]([^=]+)=.*/\1/')=ZZPOLLUTE");
  [ "$a" != "$b" ] && echo "DIFF: $u"
done
# client-side HPP sweep
gau ‹domain› | uro | grep '=' | qsreplace 'x%26hpptest=INJECTED' | while read u; do
  curl -sk "$u" | grep -q 'hpptest=INJECTED' && echo "REFLECTED-&: $u"
done
```

⚑ Every automated hit is a **lead**. HPP reports get closed as informational when they
show only a parser quirk — always carry it to a demonstrated override / executed payload /
victim-side effect before reporting (`06`). Keep all activity within authorized scope and
respect rate limits; duplicating params is low-noise but still active testing.

---

## Quick reference — detection by goal

| Goal | Probe | Confirm |
|------|-------|---------|
| Classify parser | `?p=AAAA&p=BBBB` | raw echo = first/last/all/array |
| Override a value | duplicate it in winning slot | server acts on your value |
| Validation desync | `?user=you&user=victim` | authorize-you, act-victim |
| WAF bypass | split blocked payload | payload **executes** |
| Client-side HPP | `?x=v%26marker=1` | decoded `&marker=1` in a URL attr |
| Cache confusion | `?id=1&id=‹mark›` + cache buster | `‹mark›` served from cache |
| Proxy-vs-origin | reorder occurrences | edge blocks one order, not the other |
