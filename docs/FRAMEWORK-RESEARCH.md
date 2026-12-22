# BlackArc — Competitive Feature Research & Gap Analysis

**Date:** 2026-12-07
**Method:** Four parallel research passes over public docs/READMEs/papers, then synthesized against BlackArc's live API surface. Vendor accuracy/speed numbers are self-reported unless a named third party is cited. Primary sources (GitHub/official docs/arXiv) were weighted over marketing.

This maps everything comparable products do, marks what BlackArc already has, and ranks what to build next.

---

## 1. The landscape (four layers)

Comparable tools fall into four layers that are designed to **compose**, not compete:

1. **Autonomous security-testing runtimes** — open-source (Strix, CAI, PentAGI, PentestGPT, hackingBuddyGPT, Vulnhuntr, Nebula, HexStrike) and commercial (XBOW, HackerOne Hai, Bugcrowd Savant Pathseeker, ProjectDiscovery Neo, Horizon3 NodeZero, Pentera, Terra, RunSybil, FireCompass, Mindgard). **This is BlackArc's category.**
2. **Agent-platform runtimes** — LangGraph, CrewAI, AutoGen/MAF, OpenAI Agents SDK, Google ADK (state, HITL, orchestration).
3. **Observability / eval** — LangSmith, Langfuse, Arize Phoenix, AgentOps, Weave, Braintrust.
4. **Durable execution + gateways** — Temporal (deterministic replay), Portkey/Helicone (routing, budgets, guardrails).

**The single most important finding:** the closest analog to BlackArc is **ProjectDiscovery Neo** — adjustable autonomy, 20+ subagents sharing memory+sandbox, a dedicated *Verifier* agent, **scheduling with diff reports**, retest/replay, event triggers, persistent memory, PDF/JSON/MD reports. Most of BlackArc's biggest gaps are things Neo (and the agent-platform layer) have productized and the open-source pentest tools have *not* — which is exactly where BlackArc can lead.

---

## 2. What BlackArc already has ✅

Multi-agent + **teams**; **providers + fallback/alloy**; **skills** (+ upload); **MCP** (servers, test); **real browser** automation (stream/input/navigate/resume); **coverage enforcement** per run; **tasks** with **pause/resume**; **live steering** mid-run; **cross-model** panel; **findings** with validator status (`new|confirmed|false_positive|needs_info|duplicate`) + **CVSS vector** + escalate; **knowledge base**; **memory** files; **dashboard + usage/cost** (estimated); **agent versioning** (+restore); **test accounts**; **attack-map**; and newly shipped **replay**, **run export (MD/JSON)**, **run compare**, **webhook on completion**.

That already covers: multi-agent orchestration, HITL steering, pause/resume, cost tracking, a findings model with triage *status* + CVSS, versioning, and (now) replay/export/compare/webhooks.

---

## 3. Master gap matrix

`✅ have · ⚠️ partial · ❌ missing`

### A. Run lifecycle / observability (from the agent-platform + durable-exec layer)
| Capability | Who has it | BlackArc |
|---|---|---|
| Replay a run from its original request | LangGraph, CrewAI, OpenAI, Neo | ✅ (shipped) |
| **Fork/branch a run from a mid-run step** (cut-point) | LangGraph, CrewAI, OpenAI, Temporal | ❌ |
| **Checkpointing + durable resume after crash** | Temporal, LangGraph, Inngest | ⚠️ (systemd restart only; no run-level checkpoint) |
| Deterministic/event-sourced replay | Temporal (unique) | ❌ |
| **Time-travel state inspection / full event history UI** | LangGraph, Temporal | ⚠️ (LiveTrace, no history scrub) |
| Run compare / A-vs-B | Neo, LangSmith, Langfuse | ✅ (shipped) |
| **Diff report between runs** (regression / new-asset) | **Neo**, Pentera | ❌ |
| OTel/OpenInference tracing export | Langfuse, Phoenix, MAF, OpenAI | ❌ (own event stream only) |
| Waterfall/span trace view | Langfuse, Phoenix, AgentOps | ⚠️ (LiveTrace is linear) |

### B. Scheduling / triggers / notifications
| Capability | Who has it | BlackArc |
|---|---|---|
| **Scheduled / recurring runs (cron)** | **Neo, NodeZero, Temporal, LangGraph, CrewAI-AMP** | ❌ **(biggest gap)** |
| First-class schedule: overlap policy, backfill, catchup, jitter, pause-on-fail | Temporal | ❌ |
| **Event triggers** (new finding, code change, deploy, new CVE) | Neo, FireCompass, Mindgard | ❌ |
| Webhook on run completion | NodeZero, LangGraph, Langfuse | ✅ (shipped) |
| **Threshold alerts + Slack/PagerDuty formatting** | LangSmith, Langfuse | ⚠️ (raw webhook only) |

### C. Findings: validation, dedup, triage, reporting
| Capability | Who has it | BlackArc |
|---|---|---|
| Finding status + CVSS | most | ✅ |
| **Dedicated independent Verifier agent** ("assume FP", parallel) | **Neo** | ❌ |
| **Multi-dimension proof model + binary verdicts** | Neo (6 dims / 4 verdicts) | ❌ |
| **PoC / exploit-reproduction with evidence artifacts** (screenshots, logs, req/resp) | XBOW, Neo, HackerOne | ⚠️ (screenshot store shipped: magic-byte-validated, embedded in reports; logs/req-resp artifacts still open) |
| **Auto-dedup / clustering engine** (SimHash, group-by) | XBOW, HackerOne, Semgrep, Pentera | ⚠️ (manual `duplicate` status only) |
| **Triage workflow + ignore-reason taxonomy** | Semgrep, Pentera (6-stage) | ⚠️ (flat status) |
| CWE / OWASP / MITRE ATT&CK tagging | HackerOne, NodeZero, Strix | ⚠️ (CVSS only) |
| **Per-finding vuln report** (MD/PDF) | HackerOne, Neo, NodeZero | ✅ (shipped: MD/HTML/zip/JSON, HackerOne/Bugcrowd/Intigriti/standard templates; PDF via browser print) |
| **Executive summary + compliance-control mapping** | Terra, NodeZero, Pentera, Neo | ❌ |
| **Retest** — replay the exploit to confirm a fix closed it | XBOW, NodeZero, Neo, Terra, Pentera | ❌ |
| Systemic/root-cause grouping ("one fix closes N") | NodeZero, Pentera | ❌ |

### D. Cost / limits / guardrails / scope
| Capability | Who has it | BlackArc |
|---|---|---|
| Token + cost tracking | all | ✅ (estimated) |
| **Budget / spend caps** (stop at $X) | Portkey, LangSmith (rare) | ❌ |
| **Concurrency limits + rate limiting** | Temporal, CrewAI, Portkey | ❌ |
| Turn/loop caps, wall-clock/token run limits | OpenAI, hackingBuddyGPT, MAF | ⚠️ (coverage-gated, no hard limits) |
| Structured input/output/tool guardrails | OpenAI, CrewAI, Portkey | ⚠️ (prompt-level + classifier) |
| **Central scope manager** (in/out-of-scope enforced across runs) | Neo, Bugcrowd, all commercial | ⚠️ (prompt-level "scope is law") |
| Destructive-action command checker / kill switch | XBOW, Bugcrowd, Pentera | ⚠️ (cancel exists) |

### E. Eval / quality (observability layer — entirely missing)
| Capability | Who has it | BlackArc |
|---|---|---|
| **Eval datasets built from past runs** | LangSmith, Langfuse, Phoenix, Weave | ❌ |
| **Regression testing / CI quality gates** | LangSmith, Langfuse, Braintrust | ❌ |
| LLM-as-judge / trajectory eval | all eval tools | ❌ |
| Experiments w/ side-by-side + regression flagging | LangSmith, Langfuse, Phoenix | ⚠️ (compare is manual, 2 runs) |
| Annotation queues / human review of past runs | LangSmith, Langfuse | ❌ |

### F. Memory / knowledge / artifacts
| Capability | Who has it | BlackArc |
|---|---|---|
| Short-term conversation memory | all | ✅ |
| Knowledge base / RAG | CrewAI, PentAGI, Neo | ✅ (knowledge) |
| **Long-term semantic memory search** | LangGraph Store, CrewAI, ADK | ⚠️ (knowledge store; semantic search?) |
| **Knowledge graph** of assets/findings | PentAGI (Neo4j/Graphiti) | ❌ |
| **Versioned artifact/evidence store** | Google ADK, XBOW, Neo | ⚠️ (per-finding screenshot store shipped; versioning + non-image artifacts open) |

### G. Integrations / interfaces
| Capability | Who has it | BlackArc |
|---|---|---|
| REST API | all | ✅ |
| **Ticketing** (Jira / ServiceNow / GitHub / Linear) | HackerOne, Neo, NodeZero, XBOW | ❌ |
| **SIEM** (Splunk / Sentinel / CrowdStrike) | NodeZero, XBOW, Mindgard | ❌ |
| **CI/CD gate** (GH Actions, non-zero exit on findings) | Strix, Neo, Bugcrowd, Mindgard | ❌ |
| Prompt/version registry w/ labels + A/B | LangSmith, Langfuse, Portkey | ⚠️ (agent versioning only) |
| SCM/chat (Slack) | Strix, HackerOne, Neo | ⚠️ (generic webhook) |

### H. Orchestration patterns (mostly covered)
Sequential ✅, hierarchical/manager ✅ (teams), handoffs ⚠️, group-chat ✅ (teamtalk), agents-as-tools ⚠️, router ⚠️, **mentor/Adviser + Reflector self-reflection agents** ❌ (PentAGI, RefPentester), **parallel execution across targets** ⚠️.

---

## 4. Prioritized roadmap

**Tier 1 — biggest gaps, highest leverage, start here**
1. **Scheduled / recurring runs** — cron + interval, overlap policy, pause-on-failure, retry w/ backoff. The #1 capability every leading platform has and open-source pentest tools lack. Enables continuous monitoring.
2. **Diff reports between runs** — pairs with scheduling and with the compare feature already shipped: new/fixed findings, new assets, coverage delta. This is Neo's signature.
3. **Retest / verify-fix** — one-click re-run of a finding's run to confirm it's closed (extends replay). Universal in commercial tools.
4. **Budget caps + concurrency/rate limits** — stop starting runs past a spend ceiling or parallelism cap. Rare even among frameworks → a real differentiator and an ops-safety win.

**Tier 2 — findings maturity (matches HackerOne/Neo/Semgrep)**
5. **Independent Verifier pass** — a second agent that defaults to "assume false positive", scores a proof model (attacker-control, reachability, sink, guard, impact), emits a binary verdict. Turns `confirmed` into *earned*.
6. **Evidence/artifact store** — attach screenshots, request/response, PoC files to findings; versioned.
7. **Per-finding vuln report + executive summary export** (MD/PDF), optional compliance-control mapping.
8. **Dedup/clustering engine** + **triage workflow** (states + ignore-reason taxonomy) + **CWE/OWASP/ATT&CK tags**.

**Tier 3 — observability & quality loop (the eval layer BlackArc lacks entirely)**
9. **Save a run as an eval case → dataset → regression run** (compare new result to the golden run). LangSmith/Langfuse's core loop.
10. **OTel export** — emit OpenInference spans so BlackArc is instantly visible in Langfuse/Phoenix.
11. **Fork-from-step** (cut-point replay) + **run-history scrubber** in the UI.

**Tier 4 — integrations & reach**
12. Ticketing (Jira/GitHub/Linear) + Slack-formatted notifications (build on the webhook).
13. CI/CD gate (GH Action, non-zero exit on new findings).
14. Prompt/version registry with movable labels + A/B.
15. Central scope manager (structured in/out-of-scope enforced across every run).

**Already shipped this cycle:** replay · export · run-compare · webhooks · per-finding reports (4 templates) ·
per-finding screenshot evidence store · finding escalation via the Cross panel.

---

## 5. Notable design cues worth copying
- **Neo:** Verifier agent that assumes every finding is false until proven; up to 5 verifiers in parallel; scheduling with exponential-backoff retry; diff report per scheduled run; persistent cross-engagement memory; custom subagents + on-demand Skills.
- **Temporal:** deterministic replay via event history + `Replayer` CI test; first-class Schedule entity (overlap/backfill/catchup/jitter); Continue-As-New to bound long-lived agents; Signals/Updates for durable HITL.
- **Pentera Resolve:** 6-stage findings pipeline — Ingest → Deduplicate → Enrich → Prioritize → Assign/Route → Revalidate.
- **XBOW:** every finding ships a working exploit + full decision log; free unlimited retest; SimHash + screenshot-hash dedup; command-checker blocks destructive actions.
- **hackingBuddyGPT:** `log-view` replay + `log-analyze` stats; ground-truth success verification; per-run JSONL OTel trace.
- **PentAGI:** Adviser (intervenes on repetitive loops) + Reflector + Planner (decompose into 3–7 steps); knowledge graph of findings; full Grafana/Prometheus/OTel/Langfuse observability stack.
- **LangSmith/Langfuse:** turn a production trace into a dataset test case; movable prompt labels (staging/production) for deploy/rollback without a redeploy; annotation queues for human review.

---

## 6. Sources
Full per-tool source lists live in the research scratch files; headline primary sources:
- **OSS pentest:** github.com/usestrix/strix · github.com/aliasrobotics/cai (+arXiv 2504.06017) · github.com/vxcontrol/pentagi · github.com/GreyDGL/PentestGPT (+arXiv 2308.06782) · github.com/ipa-lab/hackingBuddyGPT · github.com/protectai/vulnhuntr · github.com/0x4m4/hexstrike-ai · BountyBench arXiv 2505.15216 · CyberGym arXiv 2506.02548
- **Commercial:** xbow.com · runsybil.com · terra.security · hackerone.com (hai / autonomous-pentesting / agentic-ptaas-security-architecture) · bugcrowd.com/products/pathseeker · docs.neo.projectdiscovery.io · horizon3.ai/nodezero · pentera.io/platform · mindgard.ai · firecompass.com · cymulate.com
- **AppSec/triage:** zeropath.com · corgea.com · docs.github.com (copilot-autofix) · snyk.io/platform/deepcode-ai · docs.semgrep.dev (semgrep-assistant) · elastic.co/security-labs · docs.hackerone.com (agentic-validation)
- **Agent infra:** docs.langchain.com (langgraph / langsmith) · docs.crewai.com · learn.microsoft.com/agent-framework · openai.github.io/openai-agents-python · docs.temporal.io · langfuse.com/docs · arize.com/docs/phoenix · docs.agentops.ai · portkey.ai/docs · adk.dev
