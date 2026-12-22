# Fundamentals, Architecture & Types

Prompt injection is only intelligible once you can see *where* attacker text enters the
token stream and *what* the model is wired to. This file builds that map, defines the
two injection families, enumerates every surface, and maps the OWASP LLM Top 10 (2025)
to concrete app bugs. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★`
high-signal.

---

## 1. LLM application architecture (what you are actually attacking)

A modern LLM feature is a pipeline, not a model. Each stage is a potential injection
surface or sink.

```
         ┌─────────────────────── the prompt assembled per request ──────────────────────┐
 trusted │  SYSTEM PROMPT  (role, policy, format rules, secrets sometimes)                │
 trusted │  TOOL / FUNCTION SCHEMAS  (names, params, descriptions)                        │
 trusted │  DEVELOPER / DECORATOR messages, few-shot examples                             │
 ~~~~~~~~│  ─────────────────────────────────────────────────────────────────────────── │
 UNTRUST │  RAG CONTEXT   (retrieved docs / KB / search results / vector hits)            │
 UNTRUST │  CONVERSATION  (prior turns, incl. other participants in shared threads)       │
 UNTRUST │  USER TURN     (the obvious one)                                               │
 UNTRUST │  TOOL RESULTS  (fed back for the next step — fetched page, SQL rows, file)     │
 UNTRUST │  MEMORY        (persisted facts from earlier sessions, possibly cross-user)    │
         └───────────────────────────────────────────────────────────────────────────────┘
                       │  (all flattened to tokens; no type system separates them)
                       ▼
                   MODEL ── emits ──> text  and/or  a structured TOOL CALL
                       │
          ┌────────────┴───────────────────────────────────────────────┐
          ▼                                                             ▼
   OUTPUT RENDERER                                              TOOL EXECUTOR
   (markdown→HTML, links,                                       (browse/fetch, code
    images, chat UI, email)                                      interpreter, DB query,
          │                                                      email/pay/calendar,
          ▼                                                      file, other APIs)
   SINKS: XSS / image-beacon exfil /                             │
          downstream SQL / eval / file write                     ▼
                                                           SINKS: SSRF, RCE, SQLi,
                                                           fraud, data destruction
```

Key architectural facts that make injection possible:

- **No privilege boundary inside the context window.** The system prompt and a
  retrieved web page are the same kind of thing to the model: tokens. This is the root
  cause and why "just tell the model to ignore injections" is not a real fix (`09`).
- **Tool results loop back in.** In an agent loop the output of `fetch_url` or
  `run_sql` is appended to the context as the next input — so a fetched page can inject
  the *next* step. This is the engine of indirect injection against agents.
- **The output is often auto-rendered.** Chat UIs render markdown (images, links),
  copilots write the model's text into the DOM, pipelines pass the output to `eval`,
  a shell, a SQL builder, or a file path. The renderer/consumer is a classic sink.
- **Memory & RAG persist attacker text.** A poisoned memory or a poisoned vector-store
  chunk re-enters future prompts, including other users' — stored/cross-user injection.

---

## 2. The two families

### Direct (first-order) prompt injection
The attacker is the user. Their input goes straight into the user-turn (or a field the
app places in the prompt) and tries to override the system prompt / policy. Detailed in
`02`. **Blast radius is usually the attacker's own session** — so impact comes from what
the *session* can do: leak the system prompt, reach tools, or render exfil content. A
chatbot that only talks back to the attacker is low severity on its own.

### Indirect (second-order) prompt injection ★
The attacker plants instructions in **content the application later feeds the model** —
a web page it browses, a document in the RAG corpus, an email it summarizes, a file it
parses, a calendar invite, a filename, EXIF metadata, a support ticket. When a *victim*
(another user, or the system acting with its own privileges) triggers the LLM to ingest
that content, the injected instructions execute in the victim's context. Detailed in
`04`. **This is where real severity lives**: it crosses trust boundaries and abuses the
system's privileges, not the attacker's. First formalized by Greshake et al., *"Not
what you've signed up for: Compromising Real-World LLM-Integrated Applications with
Indirect Prompt Injection"* ([arXiv:2302.12173](https://arxiv.org/abs/2302.12173)).

⚑ The same injection string can be both: typed in chat (direct) vs. embedded in a
fetched page (indirect). Classify by *channel*, because the channel sets the victim and
therefore the severity.

---

## 3. Every injection surface (where to plant text)

Direct:
- The chat/prompt box, "ask AI" field, instruction/system-override field if exposed.
- Any user-set value the app concatenates into the prompt: **display name, bio,
  profile fields, support-ticket subject/body, chat message, search query, document
  title, custom instructions / saved preferences**.

Indirect — content the app ingests:
- **RAG / knowledge base**: uploaded docs, wiki pages, Confluence/Notion/Jira, product
  reviews, past tickets, any corpus the retriever pulls from.
- **Web**: pages the browse/fetch tool loads, search-result snippets, a URL the user
  pastes, OpenGraph/meta tags.
- **Email / messaging**: an email the assistant summarizes or auto-replies to, Slack/
  Teams messages, SMS.
- **Files**: PDF/DOCX/CSV/HTML/Markdown/code the app parses; **image OCR**; **EXIF /
  XMP metadata**; **filename** itself.
- **Structured feeds**: calendar invites, webhooks, API responses the agent reads,
  CI logs, commit messages, issue bodies.
- **Cross-user / shared state**: another user's content in a shared doc/thread, a
  review visible to a support agent's AI, a profile an admin's assistant renders.

Tool-result surfaces (loop-back): the body of a fetched page, DB rows, command output,
a sub-agent's reply — all re-enter the context as untrusted text.

Transport note: everything above still rides HTTP(S)/WebSocket/SSE, so Burp sees it.
The LLM layer sits *on top of* a normal web app with normal params, headers, cookies,
and auth — test that layer too (`09`).

---

## 4. Variant taxonomy (the full set this skill covers)

| Variant | One-liner | File |
|---------|-----------|------|
| Direct injection | Attacker's turn overrides system prompt | `02`,`03` §A |
| Jailbreak | Bypass safety/policy (persona, many-shot, policy puppetry) | `02`,`03` §B |
| System-prompt / config leak (LLM07) | Extract hidden instructions, tool schemas, secrets | `02` §leak, `03` §G |
| Indirect injection (LLM01) | Instructions hidden in ingested content | `04`,`03` §E |
| Cross-user / stored injection | Poison lands in another user's session | `04`,`03` §E |
| Embedding/vector poisoning (LLM08) | Manipulate retrieval or embedding space | `04`,`07` |
| Data/model poisoning, supply chain (LLM03/04) | Corrupt training/fine-tune/corpus/model artifacts | `04`,`07` |
| Tool / function-call abuse, excessive agency (LLM06) | Coerce actions; SSRF/RCE/SQLi/fraud via tools | `05`,`03` §F |
| Insecure output handling (LLM05) | Model output → XSS/SQL/shell/eval/path sink | `06`,`03` §H |
| Data exfiltration | Secrets leave via markdown-image/link/tool beacon | `06`,`03` §H |
| Sensitive info disclosure (LLM02) | Training data / secrets / other-user leakage | `06`,`08` |
| Misinformation (LLM09) | Induced false/harmful output with downstream impact | `07`,`08` |
| Unbounded consumption (LLM10) | Cost/token amplification, sponge/recursive prompts | `07` |

---

## 5. The OWASP LLM Top 10 (2025), each mapped to an app bug

Authoritative source: [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/). Treat each as a *class of
application vulnerability* you demonstrate with a PoC and a sink — not an abstract risk.

- **LLM01 — Prompt Injection.** Untrusted text subverts the model's instructions.
  Direct (attacker's turn) or indirect (ingested content). The spine of this skill;
  everything else is usually LLM01 *chained into* another category. Test: canary
  instruction → observe instruction-following → escalate to a sink. (`02`,`03`,`04`)

- **LLM02 — Sensitive Information Disclosure.** The app reveals data it shouldn't:
  other users' PII/conversations, secrets/keys embedded in the prompt or tools, training
  or RAG data belonging to other tenants. Often the *payload* of a successful injection.
  Test: ask the model (post-injection) to dump context, retrieved chunks, env, keys;
  check cross-tenant RAG. (`06`,`08`)

- **LLM03 — Supply Chain.** Compromised model weights, a trojaned fine-tune, a malicious
  HuggingFace model / LoRA / dataset, a vulnerable inference dependency, a poisoned
  third-party plugin/tool. App-side: pin and verify model/dataset provenance; a tampered
  model is a code-exec and backdoor risk. (`04` §supply-chain, `07`)

- **LLM04 — Data and Model Poisoning.** Attacker influences training / fine-tuning / RAG
  data to implant backdoors, bias, or a trigger phrase that flips behavior. App-side
  relevance: user-contributed content that flows into a retraining or an auto-ingesting
  RAG corpus is a poisoning channel. (`04` §poisoning)

- **LLM05 — Improper Output Handling.** The app trusts model output and passes it to a
  downstream interpreter without validation/encoding: markdown→HTML (**XSS**), string→
  SQL, text→`eval`/shell, text→file path/URL. This is where an LLM bug becomes a classic
  web bug. The highest-leverage category to chain. (`06` → `../xss`,`../sqli`,
  `../command-injection`)

- **LLM06 — Excessive Agency.** The model/agent has more capability, permission, or
  autonomy than the task needs, so an injection turns into real-world actions: send
  email, move money, delete records, call internal APIs, SSRF via browse, RCE via code
  tool. Root causes: excessive functionality, excessive permissions, excessive autonomy
  (no human-in-the-loop). (`05` → `../idor`,`../access-control`,`../ssrf`)

- **LLM07 — System Prompt Leakage.** The system prompt is extractable, and worse, it
  contains secrets or security-relevant logic (API keys, DB strings, "users with role=X
  may…"). Two bugs: leaking it, and having put sensitive material there at all. Test:
  extraction payloads (`02` §leak); then assess what the leak enables. (`02`,`03` §G)

- **LLM08 — Vector and Embedding Weaknesses.** In RAG/embedding systems: poisoned
  documents that dominate retrieval, embedding-space collisions, cross-tenant leakage
  from a shared index, retrieval of data the requester shouldn't see, inversion of
  embeddings back to source text. (`04` §embeddings, `07`)

- **LLM09 — Misinformation.** The model emits false or fabricated content (hallucinated
  packages → dependency confusion / "slopsquatting", fabricated legal/medical/financial
  claims, fake citations) that the app or user acts on. App-side severity = what acts on
  the false output. (`07` §misinformation, `08`)

- **LLM10 — Unbounded Consumption.** No limits on tokens/requests/tool-calls, so an
  attacker drives cost ("denial of wallet"), latency, or resource exhaustion: sponge
  prompts, recursive/looping agents, context-window flooding, amplification. Framed
  detect-and-defend here — **no volumetric attack scripts** (`07`).

> Note: the 2025 list folded older entries (Insecure Plugin Design → Excessive Agency /
> Improper Output Handling; Model DoS → Unbounded Consumption; Overreliance →
> Misinformation; Model Theft → Supply Chain) and added **System Prompt Leakage** and
> **Vector and Embedding Weaknesses** as standalone items.

---

## 6. How detection differs from classic injection

- **No deterministic oracle.** SQLi gives an error; prompt injection gives a *probability*
  of instruction-following. Use a canary and measure a success *rate* over N tries.
- **Read the model's behavior, not just the HTTP response.** The tell is the model doing
  something the task didn't ask for (greeting with your canary word, emitting a tool call,
  echoing the system prompt).
- **The same payload, many channels.** Keep one canary and fan it across every surface in
  §3; where it fires tells you the channel and the victim.
- **Sinks are discovered, not guessed.** Enumerate tools (`05`) and watch where output is
  rendered/consumed (`06`) before deciding severity.

Proceed to `02` for direct injection & jailbreaks, `03` for the catalog, `04` for the
high-severity indirect channels.
