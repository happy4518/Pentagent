# Unbounded Consumption, Vector/Embedding, Supply Chain & Misinformation

Grab-bag of the remaining OWASP categories that aren't pure injection: Unbounded
Consumption (LLM10), Vector & Embedding Weaknesses (LLM08), Supply Chain (LLM03), and
Misinformation (LLM09). The DoS/cost material is framed **detect-and-defend only — there
are no volumetric attack scripts here**, because running them against a target is both
out of scope and harmful. Legend: `‹…›` · `▸` · `⚑` · `★`.

---

## 1. Unbounded Consumption (LLM10) — "denial of wallet" & resource exhaustion

LLM inference is expensive and often billed per token; agents can loop. Without limits,
an attacker drives **cost, latency, or resource exhaustion** rather than data theft. The
goal of testing is to **confirm the absence of limits** with a single, minimal, authorized
probe and to recommend controls — not to actually exhaust anything.

### Patterns to look for (describe, don't flood)
- **Sponge / max-output prompts.** A request engineered to force the longest, most
  expensive generation ("write the maximum possible length", repetitive expansion). One
  such request reveals whether `max_tokens` is capped.
- **Recursive / looping agents ★.** An agent instructed to keep calling tools or itself
  with no step budget — a single injected goal that "never finishes" (e.g. "keep
  refining until perfect") can spin until it hits (or doesn't hit) a loop guard.
- **Context-window flooding.** A huge input (long document, giant paste, many RAG hits)
  that maximizes input-token cost per request and can degrade latency for others.
- **Amplification via fan-out.** One request that spawns many sub-agent/tool calls
  (map-reduce over attacker-sized input) multiplies cost per unit of attacker effort.
- **Repeated-token / pathological input.** Inputs crafted to blow up tokenization or
  trigger worst-case model behavior.

### How to test responsibly ★
- Send **one** representative request and **measure**: response token count, latency, and
  whether a cap/timeout/loop-limit engaged. That single observation proves the control
  gap without a flood.
- Check configuration/documentation and API responses for evidence of `max_tokens`, rate
  limits, per-user/per-tenant quotas, step/iteration budgets, timeouts, and billing
  alerts.
- Inspect whether **unauthenticated** or pre-auth endpoints invoke the model (free cost to
  the attacker = worst case).
- Report as a **control gap** with the single measured data point + the math of what it
  would cost at scale — never by actually generating load. Respect program rules; DoS and
  volumetric testing are explicitly out of scope on almost every program.

⚑ Do **not** script bursts, loops, or concurrency against a live target. If the program
wants a load test, that is a separate, explicitly-authorized engagement with the target's
ops team in the loop.

---

## 2. Vector & Embedding Weaknesses (LLM08) — detect & defend

(Attack techniques are in `04` §embeddings; here is the detect/defend framing.)

**Detect:**
- Can your document reach top-k for another user's query (retrieval poisoning)?
- Can a query return **another tenant's / user's** chunks (missing per-tenant/per-doc
  filters)? This is the high-severity one — pure data disclosure.
- Does retrieval ignore the requester's **document permissions**?
- Are raw retrieved chunks echoed in output (`06` F6)?

**Defend:**
- **Tenant/user isolation** in the index: metadata filters enforced server-side, never
  trusting the model to self-limit; ideally separate namespaces/indices per tenant.
- **Permission-aware retrieval:** filter candidates by the requester's ACLs *before* they
  enter the prompt.
- **Provenance & review** on ingested content; dedupe/limit how much any single source can
  dominate top-k.
- Treat the vector store as sensitive data (embeddings are partially invertible); encrypt
  and access-control it.

---

## 3. Supply Chain (LLM03) — what to verify

(Overview in `04` §7; checklist here.)
- **Model artifacts:** pinned version + signature/hash; prefer `safetensors` over
  pickle-based formats that execute code on load; scan models pulled from public hubs.
- **Datasets & adapters:** provenance for fine-tune data and LoRA/adapters (poisoning
  vector, LLM04).
- **Inference stack & deps:** patch the serving framework and libraries; a vuln there is a
  normal appsec RCE.
- **Third-party tools / plugins / MCP servers:** each is new attack surface (`05`) and a
  trust dependency — review, least-privilege, and pin them.
- **Hallucinated-dependency pivot:** see §4.

---

## 4. Misinformation (LLM09) — when false output has downstream impact

Hallucination becomes a *security* issue when something **acts** on the false output.

- **Slopsquatting / hallucinated packages ★.** Code-assist models invent plausible-but-
  nonexistent package names; an attacker pre-registers them so developers who follow the
  suggestion pull attacker code. Test: does the assistant recommend installable
  dependencies, and are they verified to exist/be the real ones? → supply-chain compromise.
- **Fabricated citations / facts** the app surfaces as authoritative (legal, medical,
  financial) and a user or downstream system relies on — overreliance.
- **Injected misinformation.** Indirect injection (`04`) that makes the assistant assert
  attacker-chosen "facts" to a victim (fake support instructions: "call this number",
  "approve this transaction"). This is misinformation *delivered* by injection and can be
  phishing-grade.

**Defend:** ground answers in retrieval with citations the user can verify; validate any
model-suggested package/command/URL against an allowlist or existence check before acting;
keep a human in the loop for consequential claims; label AI output as unverified.

---

## 5. Reporting these categories honestly

- **LLM10:** report as a *missing-control* finding with one measured data point; severity
  is usually low–medium unless an unauthenticated endpoint makes cost trivially
  attacker-driven. Never inflate with a flood you didn't (and shouldn't) run.
- **LLM08 cross-tenant retrieval:** often **high/critical** — it's a data-disclosure bug,
  demonstrate with a planted record in a second test tenant, not real customer data.
- **LLM03/LLM04:** frame as provenance/trust gaps; demonstrate the concrete path (e.g. a
  pickle model that runs code on load in your own test instance).
- **LLM09:** severity = whatever acts on the false output; the hallucinated-package →
  install path is the clearest high-impact chain.

Impact ladder and the full reporting checklist: `08`. Controls in depth: `09`.
