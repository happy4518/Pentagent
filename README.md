# Pentagent

A web platform for building and running AI agents, set up as a **bug-hunting / red-team machine**: a lead agent
plans an engagement and delegates to a squad of security specialists (recon, auth, injection, client-side, access
& logic, server-side, API & crypto), each backed by a 50-skill web-security arsenal and a full set of offensive
tools. You still create and edit agents, choose each one's model and tools, group them into teams, and watch every
run live — it is a general agent platform pointed at security.

**Authorized testing only.** Every agent is told that scope is law and to refuse out-of-scope or third-party
hosts. Only point it at targets you own or are allowed to test. See **`docs/BUGHUNTING.md`** for the squad, the
arsenal, the tools, and how to run an engagement.

## Layout

| Folder | What it is |
|---|---|
| `core/` | The agent runtime: agent loop, tool calling, tools, skills, memory, context compression, model adapters. Derived from NousResearch/hermes-agent (MIT), see `core/UPSTREAM.md`. |
| `server/` | The control plane (FastAPI + SQLite): providers, agents with version history, teams, conversations, runs and run events. |
| `web/` | The web app (Next.js): agent editor, teams, model providers, chat with a live trace. |
| `data/` | Created at first start: the database, the runtime's state, and one workspace folder per chat. Not in git. |
| `qa/` | Browser checks that drive the real app, see `qa/README.md`. |
| `docs/` | `BUGHUNTING.md` (the red-team setup), `UPGRADING.md` (how to change BlackArc and update the engine), `QA-CHECKLIST.md` (what was checked, tab by tab), and two PDFs that picture the architecture. |
| *(arsenal)* | The 50 web-security skills live at `/home/ram/skills` (set `BLACKARC_ARSENAL` to change this). They are installed into `data/home/skills` on start, so every specialist can load any skill by name. |

## Run

```bash
./run.sh          # API on http://localhost:8717, web app on http://localhost:3717
# other ports: BLACKARC_API_PORT=9001 BLACKARC_WEB_PORT=9002 ./run.sh
```

Then in the web app: **Models** → add a provider and key (the roster runs on Claude Opus 4.8 when Anthropic is set
up, else NVIDIA), **Agents** →
the seeded squad (Red Lead + 7 specialists) is ready to edit, **Teams** → the **Red Team** runs the whole squad.
To run an engagement: **Tasks → New task → Multi → Red Team**, describe the target and its scope, and watch the
Running / Results / Findings tabs.

## Pages

| Page | What it is for |
|---|---|
| Chat | Talk to an agent or team. Previous chats on the left; model, tools and skills for the chat above the message box; token totals and written files shown per chat. |
| Tasks | Define a job once and it runs to the end on its own: Running, Results, Findings, New task. One agent, a master with helpers, or Cross. |
| Dashboard | Token use by day, model, agent and tool. |
| Agents / Teams | Build and edit agents (with version history) and saved teams. |
| Cross | The panel of models that answer the same thing, review each other and reach one conclusion; what teams have learned. |
| Tools | Every tool an agent can use. Try BlackArc's own tools (web, recon — content discovery, DNS brute-force, port scan — and offense — reflection probe, CORS check), switch them on or off. Specialists also drive the installed CLIs (nmap, nuclei, httpx, subfinder, ffuf, sqlmap, dalfox, …) through the terminal tool. |
| Skills | The web-security arsenal (recon, auth, sqli, xss, ssrf, idor, ssti, …) plus any you write or upload. An agent loads a skill before testing. |
| MCP | Connect outside tool servers (Burp, Postman, …) by saying where they run. |
| Memory | Read and edit what agents remember between chats. |
| Models | Connect hosted model APIs, local model servers (Ollama, LM Studio, llama.cpp, vLLM) and coding programs (Claude Code, Codex, Gemini CLI). |

## Set up from scratch

```bash
uv venv --python 3.14 .venv
UV_PROJECT_ENVIRONMENT=$PWD/.venv uv sync --frozen --project core --extra anthropic --extra mcp
uv pip install --python .venv/bin/python -e server pytest
(cd web && pnpm install)
```

## Test

```bash
cd server && ../.venv/bin/python -m pytest -q
```

The tests run the real runtime against a small fake model server (`server/tests/fake_llm.py`), so they need no API key.

The web app is checked in a real browser by the scripts in `qa/` (start with `cd qa && ../.venv/bin/python pass1.py`,
which loads every tab at three window sizes and changes nothing). What was checked and what is still open is in
`docs/QA-CHECKLIST.md`. Before changing anything, read `docs/UPGRADING.md`.

## How a run works

- **Agent run:** the server builds a core agent from the stored record (provider, model, instructions, toolsets),
  runs it in the chat's workspace folder, and stores each text chunk, tool call and result as a run event.
  The web app follows `GET /api/runs/{id}/events` as a server-sent event stream.
- **Team run:** the lead agent plans tasks as JSON, each member runs its task in parallel on its own model,
  then the lead writes the final answer from the results (`server/blackarc/teams.py`).

## MCP

The MCP page connects outside tool servers. Type where one is running ("burp is running on 6666", a URL, or the
command that starts it) and BlackArc tries the usual MCP paths, connects, and gives the tools to agents as the tool
group `mcp-<name>`. Under WSL, a server that listens only on the Windows side is reached through a relay that uses
Windows' `curl.exe`; nothing is changed on Windows.

## Cross

Several models answer the same request independently, review each other, and the best-rated one writes the final
answer; each model's own answer stays visible. Choose the models on the Cross page. In chat, switch Cross on for
your messages or press "Cross-check this" under an answer. Teams have their own Cross mode (shared findings,
hand-off, review, lessons).

## How agents in a team work together
A team run goes: plan, work, review, follow-up, conclusion.

- **Plan in steps.** The lead's plan is a list of tasks with ids. A task that builds on others lists them in
  `after`; it starts when they finish and is given their results. Tasks with nothing between them run at once.
  Ordering does not rest on the lead alone: a member does one task at a time in plan order, and two tasks that
  name the same file wait for each other (`teams._ordered`).
- **Talk while working.** Every member gets the `team` tools: `team_ask` (put a question to one teammate and get
  the answer back before carrying on; at most 6 per task, and it waits at most 150 seconds: a later answer still lands on the board), `team_post` (tell the team or one teammate something)
  and `team_board` (who is doing what, what is finished, everything said so far). A question is answered by a
  fresh run of the teammate, which sees the job, the asker's task and its own finished work.
- **Review, then follow-up (Cross mode).** Members review the whole board. The lead reads the results, the
  conversation and the reviews, and may order one round of up to 4 follow-up tasks to close gaps.
- **Conclusion.** The lead writes the answer from all of it. The messages are kept (`GET /api/runs/{id}/messages`)
  and shown in the chat under "The agents exchanged N messages".

Code: `server/blackarc/teams.py` (the run), `server/blackarc/teamtalk.py` (room, messages, tools).

## Autopilot

With autopilot on (the default in chat, always on for tasks), an agent that used tools is asked to check its result
against the request when it finishes. It either confirms or keeps working, for at most two extra rounds.

## Known limits

- **Active security tools.** The toolkit's recon/offense tools and the installed CLIs send real requests. Only
  point them at targets you are authorized to test; name the in-scope hosts in every task. This is assessment,
  not denial of service.
- A snapshot of the neutral (pre-conversion) BlackArc is kept at `../blackarc-backup` (code, config and database;
  heavy regenerable folders excluded).
- Terminal, file and code tools run directly on this machine, inside the chat's workspace folder but not in a container.
- Provider API keys are stored unencrypted in the local SQLite database.
- There are no user accounts; the API is meant for localhost only.
- Restarting the server ends every run in progress. They are marked failed at the next start, and the message can be sent again.
- Deleting a chat stops anything running in it. Its runs stay on record for the usage figures and its files stay in `data/workspaces/`.
- The smaller open items are listed at the end of `docs/QA-CHECKLIST.md`.

