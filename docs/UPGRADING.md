# Upgrading BlackArc

A working guide for whoever changes BlackArc next: where things are, how to add the common things, the rules
that keep it working, and how to check a change before calling it done.

For what the product does, read `README.md`. For the picture of how the parts fit, open
`docs/BlackArc-overview.pdf` (one page) or `docs/BlackArc-architecture.pdf` (two pages).

## 1. Where things are

| Folder | What lives there |
|---|---|
| `web/` | The screens. Next.js 15, React 19, TypeScript. One page per tab under `web/app/<tab>/page.tsx`. |
| `server/blackarc/` | The manager: the API, the database, and everything that decides who does what. |
| `core/` | The agent engine, copied from Hermes. Treat it as a library: do not edit it (see section 6). |
| `data/` | Created at first start, not in git: `blackarc.db`, `home/` (the engine's state and `config.yaml`), `workspaces/<chat id>/` (one folder per chat), `api.log`, `web.log`. |
| `qa/` | Browser checks that drive the real app (see `qa/README.md`). |
| `docs/` | This guide, the QA checklist and the two PDFs (their sources are the `.html` files beside them). |

### Server files

| File | What it does |
|---|---|
| `api.py` | Every HTTP endpoint. Starts runs (`_start_run`), stops them (`_cancel_tree`), streams events. |
| `runtime.py` | Runs one agent: builds the engine, turns its output into run events, self-check, findings prompt. Owns `submit`, `_finish`, `cancel`, `reconcile`. |
| `teams.py` | A team run: plan → ordered work → review → follow-up → conclusion → lessons. |
| `teamtalk.py` | How team members talk: the room, `team_ask` / `team_post` / `team_board`. |
| `cross.py` | Cross: several models answer, review each other, the best one concludes. |
| `cli_engines.py` | Claude Code, Codex and Gemini CLI as engines: builds the command line, reads their output. |
| `toolkit.py` | BlackArc's own tools (the `TOOLS` list): web, recon, offense, encoding, data, `report_finding`. |
| `roster.py` | The seeded bug-hunting squad: the Red Lead, the 7 specialists, their skill clusters, and the Red Team. `seed()` runs once on first start (keyed by a Setting). |
| `templates.py` | The New-agent starting points (offensive: pentester, recon, exploit, blank). |
| `findings.py` | Recording findings and reading them out of a final report. |
| `mcp_servers.py` | Saved MCP servers, "connect by telling it", writing them into the engine's config. |
| `providers.py` | The kinds of model provider (`KINDS`) and how each is reached. |
| `skills.py`, `templates.py`, `winbridge.py` | Skill files; new-agent templates; reaching Windows-side servers from WSL. |
| `db.py` | The tables, and `init_db()` which adds new columns to an existing database. |
| `config.py` | Paths. Must be imported before anything from `core/`. |

### Web files

| File | What it does |
|---|---|
| `web/components/Chat.tsx` | The chat: sending, the live event stream, every kind of item shown in a run, the option menus. Used by Chat, the agent editor and Teams. |
| `web/components/Nav.tsx` | The menu. A new tab is added here. |
| `web/lib/api.ts` | `api()` (the one fetch helper), all shared types, `TOOL_INFO` (plain names for tool groups). |
| `web/app/globals.css` | The only stylesheet. |

## 2. Everyday commands

```bash
./run.sh                                             # build the web app and start both servers (8717, 3717)
cd server && ../.venv/bin/python -m pytest -q        # 70 tests, about a minute, no API key needed
cd web && pnpm exec tsc --noEmit                     # type check
cd qa && ../.venv/bin/python pass1.py                # every tab at three window sizes (read-only)
```

Restarting by hand, when `run.sh` is not what started it:

```bash
ss -ltnp | grep -E ':(8717|3717)\b'                  # find the two processes, then stop them
cd web && rm -rf .next && NEXT_PUBLIC_BLACKARC_API=http://localhost:8717 pnpm build
cd .. && nohup .venv/bin/uvicorn blackarc.api:app --host 127.0.0.1 --port 8717 --app-dir server > data/api.log 2>&1 &
cd web && NEXT_PUBLIC_BLACKARC_API=http://localhost:8717 nohup pnpm exec next start -p 3717 > ../data/web.log 2>&1 &
```

The web app is served from a build. A change to anything under `web/` is not visible until it is rebuilt.
Restarting the API ends every run in progress; they are marked failed with "The server was restarted" at the next
start, so check nothing important is running first.

## 3. Rules that keep it working

Each of these is here because breaking it caused a real bug.

1. **A run ends exactly once, through `runtime._finish`.** It ignores a second call, so a late error cannot turn a
   finished run into a failed one. Never set `run.status` to a final value anywhere else.
2. **Start top-level runs with `runtime.submit`,** never `pool.submit`. It records that this process is working on
   the run and closes the run if its thread dies. Stop (`_cancel_tree`) relies on that to tell a live run from a
   dead one.
3. **Validate before you save.** `_start_run_checked` creates the conversation only after every check has passed, and
   holds a lock so two quick messages cannot both pass the "is this chat busy" check.
4. **The web app and the server agree on event names.** A new event type must be added in three places: where it
   is emitted (`runtime.emit`), `EVENT_TYPES` and `apply()` in `Chat.tsx`, and `describe()` in `Chat.tsx` if it should show in
   the collapsed summary. The Tasks page's "what is it doing now" line comes from `_activity` in `api.py`.
5. **In `Chat.tsx`, never read a shared variable inside a state updater.** React runs updaters later; capture the
   value first (see `const id = Number(ev.lastEventId)` in `subscribe`). Getting this wrong lost words from live output.
6. **The engine's tool search must stay off.** `mcp_servers.sync_config()` writes `tools.tool_search.enabled: off`
   into `data/home/config.yaml` at start-up. With it on, agents see three search tools instead of their real tools.
7. **Tools never raise.** `toolkit.run` turns every failure into `{"error": …}` and checks the result can be sent
   as JSON. A new tool that can loop or grow without bound needs its own limit (see `calculator`, `regex_extract`).
8. **Unattended means unattended.** A task run gets `UNATTENDED_RULES`, loses the `clarify` tools and gains
   `report_finding`. Anything that would wait for a person must not be reachable from a task.
9. **One stylesheet, one theme.** Black background, red only as an accent, no glows or gradients. The theme block
   in the lower half of `globals.css` overrides older rules above it; new rules go at the end. Narrow-window rules
   are in the `@media` blocks at the very end.
10. **Database columns are added in code.** There is no migration tool: add the field to the model in `db.py` and a
    line to the `added` table in `init_db()`, with a default, so existing databases get the column.

## 4. How to add things

### A tool for agents

1. In `toolkit.py`, write a plain function that returns a dict and raises `ValueError` for bad input.
2. Add an entry to `TOOLS`: `{"fn": my_tool, "group": "Web", "description": "…", "props": {"url": _s("string", "…")}, "required": ["url"]}`.
   The description is what the model reads to decide when to use it, so say when and what for.
3. Nothing else: it registers itself at start-up, appears on the Tools page with a "Try it" form, and every agent
   with the Toolkit group gets it.
4. Add a line to `test_toolkit_tools_are_listed_runnable_and_usable_by_agents`.

A tool that needs to know which run it is in (like `report_finding`) sets `"needs_run": True` and takes `_run_id`.

### A page (a new tab)

1. `web/app/<name>/page.tsx`, starting with `"use client";`. Copy the shape of a small page such as
   `web/app/memory/page.tsx`: load with `api()`, keep `error` in state, show `Loading…` and an empty state.
2. Add the link in `web/components/Nav.tsx`.
3. Put shared types in `web/lib/api.ts`.
4. Add the page to `PAGES` in `qa/pass1.py` so it is checked at all three widths.

### An API endpoint

Add it to `api.py` next to its neighbours. Use `_get(Model, id)` for "exists or 404" and `_save(row)` to write
(it turns a duplicate name into a clear 409). Raise `HTTPException(422, "plain words")` for bad input; the web app
shows that text as it is.

### A kind of model provider

Add one line to `KINDS` in `providers.py` (`Kind(runtime_provider, default_base_url, needs_key, label, family)`).
`family` is `hosted`, `local` or `cli` and decides which section of the Models page it appears in. A `local` kind
is found by "Scan again" automatically: `detect_local()` asks every local kind's default address for its models.

### A coding program as an engine

In `cli_engines.py`: add the command line in `command()`, and a `_<name>_line` function if the program prints JSON
events (otherwise its plain output is used). Add its `Kind` with `family="cli"`. The web app treats
`claude-code`, `codex` and `gemini-cli` as programs by name in a few places; search for `"gemini-cli"` under
`web/` and add the new kind to each list.

### A step in the team flow

The flow is one function, `run_team` in `teams.py`. A step is: build a prompt, `start(agent, prompt, "<step name>")`,
run it with `_safe_run`. Then:

- give the fake model an answer for the new prompt in `server/tests/fake_llm.py` (it matches on text in the prompt),
- add the step name to the labels in `Chat.tsx` (search for `followup`) and to `_activity` in `api.py`,
- update the expected step order in the team tests.

### A field on agents, teams or tasks

Model in `db.py` plus the `added` table (rule 10); the `…In` / `…Patch` classes in `api.py`; the type in
`web/lib/api.ts`; the form in the page. For agents, add it to `_VERSIONED` in `api.py` and `FIELDS` in the agent
editor if it should be part of version history.

## 5. Before you call a change done

1. `pytest` passes, and a bug you fixed has a test that fails without the fix.
2. `tsc --noEmit` is clean.
3. Rebuild and restart, then `qa/pass1.py` reports no problems (it only loads pages).
4. For a change to a page, look at it yourself at a wide and a narrow window. The scripts catch things sticking
   out of the window; they do not catch something that is simply ugly. Screenshots are in `qa/out/`.
5. For a change to chat or the event stream, run `qa/pass4.py`: it sends one real message and checks the answer on
   screen is the whole answer.
6. Update `docs/QA-CHECKLIST.md`: move the item to the right mark, or add it.

Real model runs cost money. Use the NVIDIA provider for checks; a single trivial Claude Code run costs about
$0.35.

## 5b. The bug-hunting setup

- **The squad** is seeded by `roster.py::seed()` on first start, keyed by the Setting `roster_seeded_v1`. It only
  adds what is missing (by agent/team name), so it never clobbers agents the user made. To change the roster,
  edit `SPECIALISTS` / `LEAD` in `roster.py`. To re-seed after editing on a database that already ran, delete the
  `roster_seeded_v1` Setting row (and the agents/team you want rebuilt) and restart.
- **Add a specialist:** add an entry to `SPECIALISTS` via `_focus(name, mission, skills, playbook, tools)`, listing
  the skills it loads from the arsenal. It joins the Red Team automatically on a fresh seed. Update the lead's
  prompt (the "specialists and what each owns" list) and `docs/BUGHUNTING.md`.
- **The arsenal** is `config.ARSENAL` (default `/home/ram/skills`, override with `BLACKARC_ARSENAL`). `config.py`
  points `HERMES_BUNDLED_SKILLS` at it, so the core's `sync_skills` installs it into `data/home/skills` on start
  and every agent with the `skills` toolset can load any skill by name. **Add a skill:** drop a folder with a
  `SKILL.md` (frontmatter `name:` / `description:`) into the arsenal, restart, and reference its name in a
  specialist's prompt. Keep the name a loadable id (lowercase, hyphenated).
- **Offensive tools** are ordinary `toolkit.py` `TOOLS` entries in the `Recon` and `Offense` groups. They are
  pure-Python and must stay bounded (timeouts, capped request/port/name counts) — assessment, not flooding. The
  heavy artillery is the installed CLIs the specialists reach through the `terminal` toolset.
- **Scope is enforced by prompt**, not by code: every offensive agent's system prompt says scope is law. There is
  no network allowlist; if you want a hard one, add it in `toolkit._fetch` and the CLI path.

## 6. Updating the engine in `core/`

`core/UPSTREAM.md` records where the code came from (NousResearch/hermes-agent, MIT) and the exact commit.
BlackArc does not change files in `core/`; everything BlackArc-specific is in `server/`. Keep it that way and an
update stays a replace-and-test job.

What the server uses from the engine. If one of these moves or changes shape upstream, that is where it breaks:

| Used from `core/` | By | For |
|---|---|---|
| `run_agent.AIAgent`, `run_conversation(..., task_id=)` | `runtime.py` | Running an agent. BlackArc reads `final_response`, `messages`, `completed`, `failed`, `interrupted`, `tool_calls_attempted` and the token counts from the result. |
| `agent.runtime_cwd.set_session_cwd` / `reset_session_cwd` | `runtime.py` | Making the chat's folder the working folder. |
| `tools.terminal_tool.register_task_env_overrides` / `clear_task_env_overrides` | `runtime.py` | The same, for the terminal tool. |
| `tools.registry.registry` (`register`, `get_entry`), `invalidate_check_fn_cache` | `toolkit.py`, `teamtalk.py` | Adding BlackArc's tools. |
| `tools.toolsets.TOOLSETS` | `api.py`, `toolkit.py` | Listing tool groups. |
| `tools.mcp.manager.discover_mcp_tools`, `tools.mcp.runtime.shutdown_mcp_servers` | `mcp_servers.py` | Connecting MCP servers inside the engine. |
| `hermes_cli.mcp_security.validate_mcp_server_entry` | `mcp_servers.py`, `api.py` | Refusing unsafe MCP commands. |
| `tools.skills_sync.sync_skills` | `api.py` | Installing the bundled skills. |
| `data/home/config.yaml` keys `mcp_servers`, `tools.tool_search.enabled`, `web.extract_backend` | `mcp_servers.py`, `config.py` | Engine settings BlackArc writes. |

Steps:

1. Fetch the new upstream commit into a scratch folder, not over `core/`.
2. Copy it over `core/`, leaving out what `UPSTREAM.md` lists as left out, and update the commit and date there.
3. Reinstall: `UV_PROJECT_ENVIRONMENT=$PWD/.venv uv sync --frozen --project core --extra anthropic --extra mcp`
   (drop `--frozen` if upstream changed its dependencies), then `uv pip install --python .venv/bin/python -e server pytest`.
4. Run the tests. They run the real engine against the fake model, so a changed signature or result field shows up
   here first.
5. Do one real chat with a tool call and one real task before trusting it.

## 7. What is not built yet

- Tools run directly on this machine, in the chat's folder but not in a container.
- Provider keys are stored unencrypted in the local database. There are no user accounts; the API is for localhost.
- No scheduled tasks. A task runs when you start it.
- Coding-program agents (Claude Code, Codex, Gemini CLI) cannot use the team talk tools.
- The open items at the end of `docs/QA-CHECKLIST.md`.
