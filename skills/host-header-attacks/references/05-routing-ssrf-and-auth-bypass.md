# Routing-Based SSRF & Authentication Bypass

The infrastructure family: the Host value isn't reflected, it's **acted on** — a proxy
routes your request, or a trust decision keys on it. Foundation: James Kettle,
[*Cracking the Lens*](https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface)
(Black Hat USA 2017); PortSwigger [Routing-based SSRF lab](https://portswigger.net/web-security/host-header/exploiting/lab-host-header-routing-based-ssrf).

> Cross-refs: general SSRF escalation → `../ssrf` (`02-injection-points.md`,
> `04-cloud-metadata.md`, `07-blind-ssrf-and-oob.md`); connection-state routing & desync
> → `../request-smuggling/05-advanced-desync.md`; cache angle → `../web-cache`.

---

## Part 1 — Routing-based SSRF

### 1. The setup
A reverse proxy / load balancer / CDN / service mesh sits in front and **forwards** your
request to a back-end it selects or addresses using the host value. Kettle's insight:
these intermediaries are "entrusted with relaying incoming requests to the appropriate
internal server," which makes a mis-trusting one a gateway into the internal network. If
you can name an arbitrary host and the proxy connects to it, you have SSRF **from the
edge**, frequently inside the trust boundary (admin panels, metadata, other tenants).

This is different from app-logic Host attacks: **nothing is reflected**. You detect it by
the *side effect* — an outbound connection or a different internal response.

### 2. Detect it (OOB first)
```http
GET / HTTP/1.1
Host: ‹CANARY›.oast.site
```
Watch your collaborator/interactsh. A **DNS lookup** means the proxy resolved your host;
a **full HTTP hit** means it connected and forwarded — strong routing-SSRF signal.
⚑ A DNS-only hit can just be the proxy validating/logging; the HTTP hit is the real
confirmation. Also try the `X-Forwarded-Host`/absolute-URI delivery variants (`06`) if raw
`Host` is pinned by the edge.

### 3. Reach internal targets
Once arbitrary routing is confirmed, swap the host for internal addresses and **diff the
response** (status, length, timing, headers) against a known-bad baseline:

```http
Host: 127.0.0.1            Host: localhost          Host: 192.168.0.1
Host: 10.0.0.1             Host: 172.16.0.1         Host: 169.254.169.254
Host: metadata.google.internal
Host: intranet.‹TARGET›    Host: admin.‹TARGET›     Host: jira.corp
```

- **Cloud metadata** (`169.254.169.254`, `metadata.google.internal`) → steal IAM creds →
  escalate per `../ssrf/04-cloud-metadata.md`. AWS IMDSv2 needs the token dance; if the
  proxy only lets you set Host (not add the `X-aws-ec2-metadata-token` header), you may be
  limited to IMDSv1 or need the absolute-URI variant to add the token request.
- **Internal admin panel** (PortSwigger lab) → the intranet app on an internal IP, reached
  purely by Host, often has no auth because it "trusts the network."
- **Internal vhosts** → name-based internal sites the proxy knows.

### 4. Full URL control via absolute-URI (catalog C5)
When Host alone only chooses a back-end but you want an arbitrary path/host, put the whole
URL in the request line; many proxies honor the request target:
```http
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1
Host: ‹TARGET›
```

### 5. Internal port sweep (catalog C8)
```http
Host: 127.0.0.1:6379      Host: 127.0.0.1:8080      Host: 127.0.0.1:9200
Host: 127.0.0.1:5000      Host: 127.0.0.1:2375      (Docker)   Host: 127.0.0.1:8500 (Consul)
```
Length/timing/status differences map open internal services. Then speak the protocol
where possible (Redis/Elasticsearch/etc.) via the SSRF — see `../ssrf/06-protocol-smuggling.md`.

### 6. Connection-state / first-request routing ★ (catalog C7)
A big force-multiplier: some proxies route an entire **keep-alive connection** by the
**first** request's Host, then send *subsequent* requests on that connection to the same
back-end — even if their Host differs. So:
1. Send req #1 with `Host: ‹TARGET›` (a host the proxy is willing to route / that you're
   allowed to reach) — this pins the connection's back-end.
2. On the **same connection**, send req #2 with `Host: 192.168.0.1` (or any internal) —
   it follows req #1's route and lands internally, because the proxy already committed.

This is the hinge between Host attacks and desync. Use Burp's "single connection" /
Turbo Intruder to hold the connection, or craft raw pipelined requests. Full treatment:
`../request-smuggling/05-advanced-desync.md` (first-request routing / connection-locked
routing). ⚑ HTTP/2→1 downgrade can re-expose this even where HTTP/1 was fixed
(`../request-smuggling/04-http2-and-downgrade.md`).

### 7. Cache angle
If the routing/edge also caches, a routed-and-reflected response can be **cached and
served to others** — escalate per `../web-cache`.

---

## Part 2 — Authentication / access-control bypass

### 8. `Host: localhost` / internal-trust bypass ★ (catalog D1–D3)
Apps that equate "request appears to come from localhost/internal" with "trusted" expose
admin/debug/metrics when you set the host accordingly:
```http
GET /admin HTTP/1.1
Host: localhost
```
Variants that dodge a narrow string check:
```http
Host: 127.0.0.1     Host: 127.1     Host: 127.0.0.2     Host: [::1]
Host: 0.0.0.0       Host: localhost.     Host: LOCALHOST     Host: 2130706433  (decimal 127.0.0.1)
```
And via override headers when the app reads a forwarding value for the "internal" check:
```http
X-Forwarded-Host: localhost
X-Forwarded-For: 127.0.0.1          (IP-trust variant — pairs with Host)
X-Original-URL: /admin              (rewrite-middleware ACL bypass → ../access-control)
```

### 9. Host-gated features / debug consoles (catalog D4)
Actuator/metrics, GraphQL playground, Swagger UI, profilers, or admin toggles that are
enabled only for a dev/staging/localhost host:
```http
Host: dev.‹TARGET›     Host: staging.‹TARGET›     Host: localhost
```

### 10. Multi-tenant scoping bypass (catalog D7)
When the host selects the tenant/workspace/brand, set another tenant's host to read or act
in their context:
```http
GET /api/me/invoices HTTP/1.1
Host: victim-tenant.‹TARGET›
```
Confirm you receive *their* data, not yours. This is both a Host bug and broken access
control (`../access-control`).

### 11. Validation-vs-use split
A frequent root cause for both halves of this file: the component that **validates** the
host (edge/WAF) and the component that **uses** it (app/back-end) read **different**
headers or pick a different Host from duplicates. Enumerate the split with the `06`
delivery vectors; it's what makes `localhost`/internal values survive to the decision
point.

---

## Testing checklist (routing + auth)

- [ ] OAST canary in `Host` and in each override header → any DNS/HTTP callback?
- [ ] Internal IPs + metadata + internal vhost names → diff responses.
- [ ] Absolute-URI request line for full-URL SSRF (path to metadata token etc.).
- [ ] Keep-alive: pin with req #1, reach internal with req #2 (first-request routing).
- [ ] `Host: localhost`/loopback variants on `/admin`, `/debug`, `/actuator`, `/metrics`,
      `/graphql`, `/swagger`.
- [ ] Override-header internal gating (`X-Forwarded-Host/For: localhost/127.0.0.1`).
- [ ] Tenant host swap on authenticated, tenant-scoped endpoints.

**Impact & reporting:** `07`. **Delivery vectors & quirks:** `06`.
