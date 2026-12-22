"""Database tables and session helper."""
import time
import uuid
from typing import Any, Optional

from sqlalchemy import JSON, Column, event
from sqlmodel import Field, Session, SQLModel, create_engine

from . import config


def _id() -> str:
    return uuid.uuid4().hex[:12]


class Provider(SQLModel, table=True):
    id: str = Field(default_factory=_id, primary_key=True)
    name: str = Field(index=True, unique=True)
    kind: str  # see providers.KINDS
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    # Extra settings. For command-line engines: {"autonomy": "edits" | "full"}.
    options: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    created_at: float = Field(default_factory=time.time)


class Agent(SQLModel, table=True):
    id: str = Field(default_factory=_id, primary_key=True)
    name: str = Field(index=True, unique=True)
    description: str = ""
    system_prompt: str = ""
    provider_id: Optional[str] = Field(default=None, foreign_key="provider.id")
    model: str = ""
    toolsets: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    skills: list[str] = Field(default_factory=list, sa_column=Column(JSON))  # arsenal skills this agent is mapped to; auto-loaded in full each run
    group: str = Field(default="", index=True)  # roster group / version for the Agents-page selector, e.g. "Bug Hunting V2 (per-skill)"
    max_iterations: int = 50
    reasoning_effort: Optional[str] = None  # low | medium | high, where the model supports it
    version: int = 1
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class AgentVersion(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: str = Field(index=True)
    version: int
    snapshot: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    created_at: float = Field(default_factory=time.time)


class Team(SQLModel, table=True):
    id: str = Field(default_factory=_id, primary_key=True)
    name: str = Field(index=True, unique=True)
    description: str = ""
    lead_agent_id: str
    member_agent_ids: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    # Cross mode: members share findings, take over what another could not do, review each other, and the
    # team keeps what it learned for next time.
    cross: bool = True
    created_at: float = Field(default_factory=time.time)


class TeamMessage(SQLModel, table=True):
    """Something one agent said to another (or to the whole team) during a team run."""
    id: Optional[int] = Field(default=None, primary_key=True)
    run_id: str = Field(index=True)        # the team run
    sender: str
    recipient: str = ""                    # empty: everyone
    kind: str = "post"                     # post | ask | answer
    text: str = ""
    asker_run_id: Optional[str] = None     # for a question: the member run that asked it
    created_at: float = Field(default_factory=time.time)


class Finding(SQLModel, table=True):
    """Something notable a run turned up, recorded by the agent while it worked."""
    id: str = Field(default_factory=_id, primary_key=True)
    task_id: Optional[str] = Field(default=None, index=True)
    run_id: Optional[str] = Field(default=None, index=True)   # the top-level run
    conversation_id: Optional[str] = None
    title: str
    severity: str = "info"   # critical | high | medium | low | info
    detail: str = ""
    evidence: str = ""
    source: str = ""         # the agent or model that recorded it
    status: str = "new"      # new | confirmed | false_positive | needs_info | duplicate (set by the Validator)
    cvss_vector: str = ""    # a CVSS 3.1 vector, when scored
    note: str = ""           # the Validator's note on how it was checked
    # ---- the write-up: what a triager needs to reproduce and accept it (Reports page) ----
    asset: str = ""          # the affected URL / endpoint / host
    weakness: str = ""       # the vulnerability class, ideally with a CWE, e.g. "CWE-639: IDOR"
    steps: str = ""          # numbered steps to reproduce (Markdown)
    poc: str = ""            # the proof of concept: raw HTTP request, curl command or script
    impact: str = ""         # what an attacker gains, concretely
    remediation: str = ""    # how to fix it
    refs: str = ""           # references, one per line
    report_status: str = "draft"   # draft | ready | submitted
    report_by: str = ""      # the run that last wrote the report (an AI draft), if any
    attachments: list[dict] = Field(default_factory=list, sa_column=Column(JSON))  # screenshots: [{file, caption, added}]
    updated_at: float = Field(default_factory=time.time)
    created_at: float = Field(default_factory=time.time)


class Setting(SQLModel, table=True):
    """One saved choice for the whole app, e.g. which models take part in Cross."""
    key: str = Field(primary_key=True)
    value: Optional[list] = Field(default=None, sa_column=Column(JSON))


class TestAccount(SQLModel, table=True):
    """A test identity the operator provisions for authorised testing — the agent logs in and reuses it instead of
    signing up. The secret (password) lives only in this local DB and is never returned to the browser."""
    id: str = Field(default_factory=_id, primary_key=True)
    target: str = Field(index=True)      # host / scope it belongs to, e.g. "atomicmail.io" or "www.netflix.com"
    label: str = ""                      # a short name, e.g. "user1"
    username: str = ""                   # email or username to log in with
    secret: str = ""                     # password — local DB only, never sent to the browser
    url: str = ""                        # login URL
    kind: str = "login"                  # login (a site account) | email (an inbox used to receive verification)
    notes: str = ""
    status: str = "available"            # available | in_use | broken
    session_name: str = ""               # the shared-browser session this identity was last established in
    created_at: float = Field(default_factory=time.time)


class McpServer(SQLModel, table=True):
    """An outside tool server (MCP). Reached by address, or started with a command."""
    id: str = Field(default_factory=_id, primary_key=True)
    name: str = Field(index=True)
    url: str = ""
    command: str = ""
    args: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    env: dict = Field(default_factory=dict, sa_column=Column(JSON))
    headers: dict = Field(default_factory=dict, sa_column=Column(JSON))
    transport: str = "http"       # http | sse | stdio
    via_windows: bool = False     # listens only on the Windows side of a WSL machine
    enabled: bool = True
    all_agents: bool = True       # every agent gets its tools; otherwise only agents that pick the tool group
    info: str = ""
    status: str = ""
    error: str = ""
    tools: list[dict] = Field(default_factory=list, sa_column=Column(JSON))
    created_at: float = Field(default_factory=time.time)


class Knowledge(SQLModel, table=True):
    """Something a team learned in Cross mode, given to its members at the start of later runs."""
    id: str = Field(default_factory=_id, primary_key=True)
    team_id: Optional[str] = Field(default=None, index=True)  # None: shared by every team
    text: str
    source_run_id: Optional[str] = None
    created_at: float = Field(default_factory=time.time)


class Conversation(SQLModel, table=True):
    id: str = Field(default_factory=_id, primary_key=True)
    agent_id: Optional[str] = Field(default=None, index=True)
    team_id: Optional[str] = Field(default=None, index=True)
    title: str = ""
    messages: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class Run(SQLModel, table=True):
    id: str = Field(default_factory=_id, primary_key=True)
    conversation_id: Optional[str] = Field(default=None, index=True)
    parent_run_id: Optional[str] = Field(default=None, index=True)
    agent_id: Optional[str] = None
    team_id: Optional[str] = None
    agent_name: str = ""
    model: str = ""
    input: str = ""
    output: Optional[str] = None
    status: str = "queued"  # queued | running | completed | failed | cancelled | paused (resumable)
    error: Optional[str] = None
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cost_usd: float = 0.0
    # Per-run choices made in the chat or task form; they win over the agent's saved settings.
    # Keys: provider_id, model, toolsets, skills, reasoning_effort.
    overrides: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    created_at: float = Field(default_factory=time.time)
    started_at: Optional[float] = None
    finished_at: Optional[float] = None


class Task(SQLModel, table=True):
    """A structured job: what to do, which pages to use, which skills, and who does it."""
    id: str = Field(default_factory=_id, primary_key=True)
    title: str = ""
    description: str = ""
    urls: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    skills: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    mode: str = "single"  # single | multi
    agent_id: Optional[str] = None
    team_id: Optional[str] = None
    conversation_id: Optional[str] = Field(default=None, index=True)
    run_id: Optional[str] = Field(default=None, index=True)
    # Reporting: which platform's format the reports are written in, and whether they are written up on their own
    # (each finding re-checked + PoC + screenshots, then the final report) when the task's run ends.
    report_template: str = "standard"   # standard | hackerone | bugcrowd | intigriti
    auto_report: bool = True
    report_state: str = ""     # "" | drafting | ready | failed
    report_info: str = ""      # progress or the reason it failed
    report_updated: float = 0
    created_at: float = Field(default_factory=time.time)


class RepeaterRequest(SQLModel, table=True):
    """A saved HTTP request in the Repeater (a Burp-Repeater-style manual tester): craft a request, send it, read the
    full response, edit and resend. ``headers`` keeps order and duplicates ([{name, value}])."""
    id: str = Field(default_factory=_id, primary_key=True)
    name: str = ""
    method: str = "GET"
    url: str = ""
    headers: list[dict] = Field(default_factory=list, sa_column=Column(JSON))
    body: str = ""
    follow_redirects: bool = False
    timeout: float = 20
    http_version: str = "auto"              # auto | 2 | 1.1
    verify_tls: bool = False                # validate TLS certs (off: test targets often self-signed)
    last_response: dict = Field(default_factory=dict, sa_column=Column(JSON))   # {status, reason, http_version, url, headers:[[k,v]], body, size, ms, truncated, error}
    history: list[dict] = Field(default_factory=list, sa_column=Column(JSON))   # capped: [{ts, method, url, status, ms, size}]
    conversation_id: str = ""   # optional: where it was sent from (a chat/task), for "send to Repeater"
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class RunEvent(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    run_id: str = Field(index=True)
    type: str
    data: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    ts: float = Field(default_factory=time.time)


engine = create_engine(config.DB_URL, connect_args={"check_same_thread": False, "timeout": 30})


@event.listens_for(engine, "connect")
def _sqlite_pragmas(conn, _):
    if config.DB_URL.startswith("sqlite"):
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")   # safe + faster paired with WAL; cuts fsync stalls under the run thread pool
        conn.execute("PRAGMA foreign_keys=ON")


def init_db() -> None:
    SQLModel.metadata.create_all(engine)
    # create_all never alters an existing table, so columns added after the first release are added here.
    added = {"team": {"cross": "BOOLEAN NOT NULL DEFAULT 1"}, "provider": {"options": "JSON NOT NULL DEFAULT '{}'"},
             "agent": {"skills": "JSON NOT NULL DEFAULT '[]'", "group": "VARCHAR NOT NULL DEFAULT ''"},
             "run": {"cache_read_tokens": "INTEGER NOT NULL DEFAULT 0", "overrides": "JSON NOT NULL DEFAULT '{}'"},
             "finding": {"status": "VARCHAR NOT NULL DEFAULT 'new'", "cvss_vector": "VARCHAR NOT NULL DEFAULT ''", "note": "VARCHAR NOT NULL DEFAULT ''",
                         **{c: "VARCHAR NOT NULL DEFAULT ''" for c in ("asset", "weakness", "steps", "poc", "impact", "remediation", "refs", "report_by")},
                         "report_status": "VARCHAR NOT NULL DEFAULT 'draft'", "updated_at": "FLOAT NOT NULL DEFAULT 0",
                         "attachments": "JSON NOT NULL DEFAULT '[]'"},
             # tasks made before reports were automatic keep auto_report off: nothing is drafted behind anyone's back
             "task": {"report_template": "VARCHAR NOT NULL DEFAULT 'standard'", "auto_report": "BOOLEAN NOT NULL DEFAULT 0",
                      "report_state": "VARCHAR NOT NULL DEFAULT ''", "report_info": "VARCHAR NOT NULL DEFAULT ''",
                      "report_updated": "FLOAT NOT NULL DEFAULT 0"},
             "repeaterrequest": {"http_version": "VARCHAR NOT NULL DEFAULT 'auto'", "verify_tls": "BOOLEAN NOT NULL DEFAULT 0"}}
    with engine.begin() as conn:
        for table, columns in added.items():
            have = {row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")}
            for name, ddl in columns.items():
                if name not in have:
                    conn.exec_driver_sql(f'ALTER TABLE {table} ADD COLUMN "{name}" {ddl}')  # quote: a name may be a SQL keyword ("group")


def session() -> Session:
    return Session(engine, expire_on_commit=False)


def ctf_mode() -> bool:
    """Whether CTF / exploit mode is on. A live Setting (`ctf_mode`) wins; otherwise the env var BLACKARC_CTF.
    In CTF mode agents are told to actively exploit, get RCE, pivot and read the real flag — and the usual
    recon-only / report-only / internal-target guards are relaxed. Off by default."""
    import os
    try:
        with session() as s:
            row = s.get(Setting, "ctf_mode")
        if row is not None and row.value is not None:
            return bool(row.value and row.value[0])
    except Exception:
        pass
    return os.environ.get("BLACKARC_CTF", "").strip().lower() in ("1", "true", "yes", "on")


def set_ctf_mode(on: bool) -> bool:
    with session() as s:
        row = s.get(Setting, "ctf_mode")
        if row is None:
            row = Setting(key="ctf_mode", value=[1 if on else 0])
        else:
            row.value = [1 if on else 0]
        s.add(row)
        s.commit()
    return on
