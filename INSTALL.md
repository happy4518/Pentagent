# Installing BlackArc on another machine

Everything runs on **localhost** — this is the normal local install, not a public server.

## Quick start (clone from GitHub)

The skills arsenal is committed in the repo (`./skills`), so a clone is self-contained:

```bash
git clone <your-repo-url> blackarc && cd blackarc
bash setup.sh        # one-time: builds the venv, installs everything, inits the DB
./test-here.sh       # verify the install (no API key needed)
./run-here.sh        # start it; then open http://localhost:3717
```

That's the whole flow. The rest of this file is the detail behind those commands.

`setup.sh` writes `run-here.sh` and `test-here.sh` for you (they remember your
skills-arsenal path and ports). The rest of this file is what those commands need.

---

## 1. Tools the machine must already have

Install these first (all user-space, no root needed except where noted):

| Tool | Version | Why | Install |
|---|---|---|---|
| **git** | any | clone the repo | OS package manager |
| **curl** | any | `setup.sh` uses it to fetch `uv` | OS package manager |
| **Python** | **3.14** exactly | the runtime pins 3.14 | installed *for you* by `uv` (`uv python install 3.14`) |
| **uv** | latest | creates the venv and installs Python deps | `setup.sh` installs it if missing (`curl -LsSf https://astral.sh/uv/install.sh \| sh`) |
| **Node.js** | **20 or newer** | builds/serves the Next.js web app | [nvm](https://github.com/nvm-sh/nvm) or OS package |
| **pnpm** | 9+ | web package manager | `setup.sh` enables it via `corepack` if missing |

So in practice you only need **git, curl, and Node 20+** on a bare machine — `setup.sh`
brings `uv`, Python 3.14, and `pnpm` itself.

### Optional — the offensive CLIs
BlackArc's agents *drive* external security tools through the terminal tool when they
are on `PATH`: `nmap`, `nuclei`, `httpx`, `subfinder`, `ffuf`, `sqlmap`, `dalfox`, etc.
**None are required** to install, boot, or test BlackArc — install only the ones you want
agents to be able to call. The app runs fine without them.

---

## 2. Files the machine must have

### a) This repository
Copy the whole repo. These folders are the product:

| Folder/file | Needed? | Notes |
|---|---|---|
| `core/` | **yes** | the agent runtime (Hermes-derived) |
| `server/` | **yes** | FastAPI control plane |
| `web/` | **yes** | Next.js web app |
| `run.sh`, `setup.sh`, `README.md`, `docs/` | yes | |
| `qa/` | optional | browser checks; not needed to run |
| `.venv/`, `web/node_modules/`, `web/.next/`, `data/` | **NO — do not copy** | generated locally by `setup.sh`; they are git-ignored and machine-specific |

### b) The skills arsenal (now committed in the repo)
The 50-skill web-security arsenal lives at **`./skills`** inside the repo, so a clone or
bundle already has it — nothing extra to copy. `setup.sh` auto-detects `./skills` (it
checks for `skills/sqli/SKILL.md`). To use a different arsenal instead, run
`BLACKARC_ARSENAL=/path/to/skills bash setup.sh`.

---

## 3. What `setup.sh` does (so you know it's complete)

1. Locates the skills arsenal (`./skills`, `/home/ram/skills`, or `$BLACKARC_ARSENAL`).
2. Installs `uv` if missing; installs **Python 3.14** and creates `.venv`.
3. Installs **core + server** editable, **with the `anthropic` and `mcp` extras**
   (the Anthropic model provider and the whole MCP page need these) plus `pytest`.
4. Installs web deps with `pnpm install`.
5. Initializes the database and syncs the skills into `data/home/skills`.
6. Writes `run-here.sh` (start) and `test-here.sh` (verify), baking in your arsenal path
   and ports.

Ports default to API **8717** / web **3717**. To bake in different ports:

```bash
BLACKARC_API_PORT=9001 BLACKARC_WEB_PORT=9002 bash setup.sh
```

After starting, open the web app → **Models** and add a provider + API key (a fresh
machine starts with an empty DB and no key). With Anthropic configured the roster runs
on Claude Opus 4.8; otherwise it falls back to NVIDIA.

---

## 4. Easiest transfer: make one bundle file

On the **source** machine, build a single archive that contains the clean repo *and* the
skills arsenal:

```bash
bash deploy/make-bundle.sh            # writes deploy/blackarc-bundle.tar.gz
```

Copy that one file to the new machine, then:

```bash
mkdir blackarc && tar -xzf blackarc-bundle.tar.gz -C blackarc && cd blackarc
bash setup.sh && ./test-here.sh && ./run-here.sh
```

The bundle excludes every generated/machine-specific directory (`.venv`, `node_modules`,
`.next`, `data`, `.git`) and includes `skills/` so `setup.sh` auto-detects the arsenal.

---

## 5. Verifying

```bash
./test-here.sh
```

runs the server test suite (against a built-in fake model server — **no API key needed**)
and the web type-check. A good run ends with `69 passed` and `All checks passed.`
