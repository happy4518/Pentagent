export const API = process.env.NEXT_PUBLIC_BLACKARC_API ?? "http://localhost:8717";

export interface Provider { id: string; name: string; kind: string; base_url: string | null; has_key: boolean; key_hint: string | null; options: Record<string, any> }
export interface ProviderKind { kind: string; label: string; default_base_url: string | null; needs_key: boolean; family: "hosted" | "local" | "cli" }
export interface CliTool { kind: string; label: string; program: string; installed: boolean; path: string | null; version: string }
export interface LocalServer { kind: string; label: string; base_url: string; models: string[] }
export interface Agent {
  id: string; name: string; description: string; system_prompt: string; provider_id: string | null; model: string;
  toolsets: string[]; skills?: string[]; group?: string;
  max_iterations: number; reasoning_effort: string | null; version: number; updated_at: number;
}
export interface AgentVersion { id: number; version: number; created_at: number; snapshot: Partial<Agent> }
export interface Toolset { name: string; description: string; tools: string[]; mcp?: string; all_agents?: boolean }
export interface Team { id: string; name: string; description: string; lead_agent_id: string; member_agent_ids: string[]; cross: boolean }
export interface Knowledge { id: string; team_id: string | null; text: string; source_run_id: string | null; created_at: number }
export interface Run {
  id: string; conversation_id: string | null; parent_run_id: string | null; agent_id: string | null; team_id: string | null;
  agent_name: string; model: string; input: string; output: string | null; status: string; error: string | null;
  input_tokens: number; output_tokens: number; cache_read_tokens: number; cost_usd: number; created_at: number; started_at: number | null;
  overrides?: Record<string, any>;
  finished_at: number | null; children?: Run[]; live?: string;
}
export interface PanelModel { provider_id: string; provider_name: string; model: string; on: boolean; label: string }
export interface CrossRun { id: string; conversation_id: string | null; input: string; status: string; created_at: number; models: string[]; check: boolean }
export interface Conversation { id: string; agent_id: string | null; team_id: string | null; title: string; updated_at: number; runs?: Run[] }
export interface AgentTemplate { key: string; label: string; summary: string; description: string; system_prompt: string; toolsets: string[]; max_iterations: number }
export interface Skill { name: string; description: string; category: string; path: string; custom: boolean; files: string[] }
export interface RunEvent { id: number; run_id: string; type: string; data: Record<string, any>; ts: number }

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(API + path, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error(`Cannot reach the BlackArc server at ${API}. Is it running?`);
  }
  if (!res.ok) {
    const detail = await res.json().then((j) => j.detail).catch(() => null);
    // FastAPI reports bad input as a list of {loc, msg}; say it in words.
    const listed = Array.isArray(detail) ? detail.map((d) => `${(d.loc ?? []).filter((x: unknown) => x !== "body").join(".") || "input"}: ${d.msg}`).join("\n") : null;
    throw new Error(typeof detail === "string" ? detail : listed ?? (detail ? JSON.stringify(detail) : `${res.status} ${res.statusText}`));
  }
  const text = await res.text();   // some answers (a delete, for one) have no body
  return (text ? JSON.parse(text) : undefined) as T;
}

export const isFinal = (status: string) => status === "completed" || status === "failed" || status === "cancelled" || status === "paused";
export const when = (ts: number) => new Date(ts * 1000).toLocaleString();

export interface TaskRow {
  id: string; title: string; description: string; urls: string[]; skills: string[]; mode: string;
  agent_id: string | null; team_id: string | null; conversation_id: string | null; run_id: string | null;
  created_at: number; run: Run | null; findings: number; files: number; activity?: string; steps?: number;
  report_template?: string; auto_report?: boolean; report_state?: "" | "drafting" | "ready" | "failed"; report_info?: string; report_updated?: number;
}

/** The report formats a task can be written up in (server: reports.TEMPLATES). */
export const REPORT_TEMPLATES: [string, string, string][] = [
  ["hackerone", "HackerOne", "Summary · Steps To Reproduce · Supporting Material · Impact — paste straight into the form"],
  ["bugcrowd", "Bugcrowd", "Target · VRT · Priority (P1–P5) · Overview · Business Impact · PoC"],
  ["intigriti", "Intigriti", "Domain · Vulnerability type · CVSS · Description · PoC · Impact · Recommendation"],
  ["standard", "Standard", "Pentest-style: executive summary, CVSS, evidence, remediation"],
];
export const templateLabel = (t?: string) => REPORT_TEMPLATES.find(([k]) => k === t)?.[1] ?? "Standard";
export interface Attachment { file: string; caption: string; source?: string; added: number; size?: number }
export interface Finding {
  id: string; task_id: string | null; run_id: string | null; conversation_id: string | null; title: string; severity: string;
  detail: string; evidence: string; source: string; created_at: number; task_title: string;
  status?: string; cvss_vector?: string; note?: string;
  // the write-up (Reports page)
  asset?: string; weakness?: string; steps?: string; poc?: string; impact?: string; remediation?: string; refs?: string;
  report_status?: "draft" | "ready" | "submitted"; report_by?: string; updated_at?: number; attachments?: Attachment[];
  cvss_score?: number | null; report?: { done: string[]; missing: string[]; score: number };
}

export interface Header { name: string; value: string }
export interface RepeaterResponse {
  status?: number; reason?: string; http_version?: string; requested_version?: string; url?: string; redirects?: string[];
  headers?: [string, string][]; content_type?: string; body?: string; size?: number; truncated?: boolean;
  ms?: number; error?: string;
}
export interface RepeaterRequest {
  id: string; name: string; method: string; url: string; headers: Header[]; body: string;
  follow_redirects: boolean; timeout: number; http_version: string; verify_tls: boolean;
  last_response: RepeaterResponse;
  history: { ts: number; status?: number; ms?: number; size?: number; error?: string }[];
  conversation_id: string; created_at: number; updated_at: number;
}
export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"];
export const HTTP_VERSIONS: { value: string; label: string }[] = [
  { value: "auto", label: "HTTP Auto" }, { value: "2", label: "HTTP/2" }, { value: "1.1", label: "HTTP/1.1" },
];

export interface ProxyStatus {
  running: boolean; port: number; scope: string; available: boolean; started_at: number;
  ca_ready: boolean; flows: number; proxy_url: string; error?: string;
}
export interface ProxyFlowRow {
  id: number; ts: number; method: string; scheme: string; host: string; port: number; path: string;
  status: number | null; content_type: string; resp_size: number; duration_ms: number | null; error: string;
}
export interface ProxyFlow extends ProxyFlowRow {
  url: string; reason: string; client: string; req_headers: [string, string][]; req_body: string; req_size: number;
  req_truncated: number; resp_headers: [string, string][]; resp_body: string; resp_truncated: number;
}

export interface RunLite {
  id: string; agent_name: string; status: string; parent_run_id: string | null; conversation_id: string | null;
  team_id: string | null; model: string; started_at: number | null; created_at: number; finished_at: number | null;
  input: string; doing: string; steps: number; task_title: string; replay_of?: string | null;
}
export interface WorkFile { path: string; size: number; modified?: number }
export interface UsageBucket { runs: number; input_tokens: number; output_tokens: number; cache_read_tokens: number; cost_usd: number; failed: number }
export interface Usage {
  days: number; total: UsageBucket & { conversations_or_tasks: number };
  by_day: (UsageBucket & { day: string })[]; by_model: (UsageBucket & { model: string })[];
  by_agent: (UsageBucket & { agent: string })[]; by_tool: { tool: string; calls: number }[];
  recent: Run[];
}

/** Plain-language names for the toolsets, used wherever tools are chosen or explained. */
export const TOOL_INFO: Record<string, { label: string; can: string }> = {
  web: { label: "Web", can: "Search the web and read any page you give it" },
  toolkit: { label: "Toolkit", can: "HTTP requests, DNS, certificates, decoding, hashing, JSON, text, time and maths" },
  browser: { label: "Browser", can: "Drive a real browser: click, type, log in, take screenshots" },
  terminal: { label: "Terminal", can: "Run shell commands and long-running processes" },
  file: { label: "Files", can: "Read, write, edit and search files in its workspace" },
  code_execution: { label: "Code", can: "Write and run Python scripts" },
  todo: { label: "Planning", can: "Break work into a checklist and track it" },
  memory: { label: "Memory", can: "Remember facts about you and its work between chats" },
  skills: { label: "Skills", can: "Find and follow skills, and write new ones" },
  delegation: { label: "Sub-agents", can: "Hand parts of the job to helper agents" },
  vision: { label: "Vision", can: "Look at images and screenshots" },
  session_search: { label: "Recall", can: "Search its past conversations" },
  cronjob: { label: "Schedules", can: "Create and manage scheduled jobs" },
  image_gen: { label: "Images", can: "Generate images" },
  search: { label: "Search only", can: "Search the web without reading pages" },
};
export const toolLabel = (name: string) => TOOL_INFO[name]?.label ?? name;
// "mcp__burp__url_encode" (and the dotted form coding programs use) reads as "burp · url_encode".
export const toolName = (name: string) => { const m = /^mcp__(.+?)__(.+)$/.exec(name); return m ? `${m[1]} · ${m[2]}` : name; };
export const compact = (n: number) => n >= 1e6 ? `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M` : n >= 1e3 ? `${(n / 1e3).toFixed(n >= 1e4 ? 0 : 1)}k` : String(n);

export interface McpServer {
  id: string; name: string; url: string; command: string; args: string[]; transport: string; via_windows: boolean;
  enabled: boolean; all_agents: boolean; info: string; status: string; error: string; toolset: string;
  tools: { name: string; description: string }[];
}

export interface ToolkitTool {
  name: string; description: string; group: string; enabled: boolean; needs_run?: boolean;
  parameters: { properties: Record<string, { type: string; description: string; enum?: string[] }>; required: string[] };
}
export interface ToolList {
  toolkit: ToolkitTool[];
  core: { toolset: string; description: string; tools: { name: string; description: string }[] }[];
  mcp: { toolset: string; server: string; description: string; tools: { name: string; description: string }[] }[];
}
