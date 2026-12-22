# Types & Variants

SSRF is classified by **how the response (or its side effects) comes back to you**. That
dictates your whole playbook: in-band SSRF lets you read internal content directly;
blind SSRF forces you into out-of-band confirmation, port scanning, and protocol
smuggling. Classify first — it decides which reference files matter.

Probe order for classification: point the sink at your OOB canary
(`http://‹ID›.‹your-collab›`) and at `http://169.254.169.254/`, then watch (a) the
response body, (b) the response time/status/error, and (c) your collaborator's DNS+HTTP
logs. The combination tells you the variant.

---

## 1. Basic / in-band (full-response) SSRF

The server fetches your URL **and reflects the response body back to you**. The jackpot:
you read internal apps, metadata, and files directly in the HTTP response.

- **Signature:** your fetched content (HTML/JSON/bytes) appears in the response, or an
  error quotes it.
- **Detect:** request `http://‹your-host›/marker` and confirm the marker page's body
  comes back. Then swing to `http://169.254.169.254/latest/meta-data/` and internal
  hosts.
- **Exploit:** read metadata/creds (`04`), internal admin/unauth APIs, `file:///etc/passwd`
  (`06`), source/config. Highest-leverage variant — invest here first.
- ⚑ "In-band" can be **partial** (see §3) — the app wraps, truncates, or transforms the
  response (e.g. tries to parse it as an image/JSON and only echoes an error or a field).

## 2. Blind SSRF

The server makes the request but **nothing about the response reaches you** in-band. You
confirm it only out-of-band.

- **Signature:** no reflected body, no reliable timing/status difference for *content* —
  but your collaborator sees DNS and/or HTTP hits from the server's egress IP.
- **Detect:** OAST canary (Burp **Collaborator** / **interactsh**). ★ A **DNS-only** hit
  (no HTTP) still confirms SSRF: the server resolved your host even if an egress firewall
  blocked the connection. See `07`.
- **Exploit paths** (since you can't read responses):
  - internal **port scan** via timing/status oracles (`07`),
  - **protocol smuggling** to fire-and-forget services — `gopher://` → Redis `SLAVEOF`/
    cron/SSH-key, FastCGI PHP RCE, SMTP mail, DB writes (`06`/`08`),
  - **metadata** when the sink allows method/header control and you can route creds to an
    attacker-reachable second request (rare but possible),
  - error-message / DNS exfiltration oracles (`07`).
- ⚑ Many "blind" cases are blind only because you didn't try the right scheme. Blind-via-
  HTTP services vs blind-via-gopher services: see the assetnote
  [blind-ssrf-chains](https://github.com/assetnote/blind-ssrf-chains) catalog.

## 3. Semi-blind / partial SSRF

The response doesn't come back verbatim, but the app **leaks a side-channel about it** —
a fragment, a parsed field, a distinct error, a size, or a thumbnail.

- **Signatures / oracles:**
  - **Error-message leak:** the fetch error embeds part of the response or the resolved
    IP/port/scheme (`Failed to parse JSON: <!doctype html...`, `Connection refused to
    10.0.5.12:6379`). Invaluable for turning blind into readable.
  - **Status-code differential:** `200` vs `500` vs `302` reveals open vs closed vs
    redirecting internal endpoints → boolean port/host oracle.
  - **Content-length / render differential:** a URL→image/PDF/preview that renders only
    when the fetch succeeds; the output size or presence is your oracle (`02`).
  - **Field extraction:** app pulls one field (title, `<title>`, OpenGraph tags, image
    dimensions) from the fetched doc — host a page/resource whose field *is* the data you
    want to exfiltrate (e.g. put a stolen value in a `<title>`).
- **Exploit:** build a boolean/one-bit oracle, then automate port/host enumeration and
  char-by-char exfiltration. See `07` (oracles) and `02` (unfurler/renderer field leaks).

## 4. Time-based SSRF

A pure timing oracle: the only observable is **how long the server's request takes**.

- **Signatures:** an open internal port returns fast (connection accepted then your
  payload hangs/errs) vs a closed port (fast RST) vs a filtered port (full timeout). Tune
  per environment — sometimes *open* = slow, *closed* = fast; calibrate against a known
  host first.
- **Detect/measure:** send N identical requests, record latency distribution; compare
  `127.0.0.1:22` (likely open) vs `127.0.0.1:1` (likely closed). A stable split = usable
  oracle.
- **Exploit:** internal **port scan** and host liveness across the internal range; combine
  with DNS rebinding to pivot targets without re-passing validation (`05`/`07`).
- ⚑ Noisy. Average multiple samples, pin concurrency low, and account for DNS-lookup time
  vs connect time vs full-response time — they differ and can each be the oracle.

---

## Orthogonal axis: where the request *comes from* and *goes*

Variant (above) is one axis. Independently classify:

- **Egress reachability.** Can the server reach the public internet (OOB works), only an
  internal network (OOB fails but internal targets work), or is it fully air-gapped except
  metadata? Probe metadata + an internal RFC1918 host + your OOB host separately.
- **Client capability.** What library performs the fetch? It decides which schemes work
  and whether redirects are followed:
  | Client | Follows redirects | `file://` | `gopher://`/`dict://` | Sets arbitrary method/headers |
  |---|---|---|---|---|
  | PHP `curl`/`file_get_contents` | yes (often) | yes (`file_get_contents`) | `curl` yes (`--enable gopher`) | partial |
  | Python `requests`/`urllib` | yes | `urllib` file: yes | no (by default) | yes |
  | Java `URL`/`HttpURLConnection` | yes | yes | `jar:`,`netdoc:` | some |
  | Node `fetch`/`undici`, Go `net/http` | yes | no | no | yes |
  | Headless Chrome / Puppeteer (PDF/screenshot) | yes | often (`file://`) | no | via injected JS |
  | `libcurl` (default build) | configurable | yes | yes (if compiled) | via options |
  Fingerprint it: the error strings, the `User-Agent` reaching your OOB host, and which
  schemes succeed all reveal the client. This decides `06` (protocol smuggling) viability.
- **Followed-redirect depth.** Even a locked-down client that only allows
  `https://external` can often be redirected by *your* server to `http://169.254.169.254/`
  or `gopher://…` (`05` redirect techniques).

> Record the variant + egress + client triple in your notes per sink. It determines every
> subsequent choice: in-band → read directly; blind + gopher-capable client + internal
> Redis → RCE; time-based only → oracle-driven scan.
