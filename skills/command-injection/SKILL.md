---
name: command-injection
description: >-
  Deep reference for finding and exploiting OS command injection (and the
  closely-related argument/option injection) in web apps, APIs, and backend
  services during authorized testing. Covers every variant (in-band/results-
  returned, blind, time-based, out-of-band/OAST, error-based, second-order),
  every injection point (shell-exec params, filenames, network tools, media/doc
  processors like ImageMagick/ffmpeg/Ghostscript/exiftool, archive/git/svn
  utilities, env/PATH, cron), a catalog of 60+ techniques, shell metacharacter
  and separator matrices (sh/bash vs cmd.exe vs PowerShell), filter/WAF evasion
  (${IFS}, brace/glob/wildcard, char construction, base64|sh, keyword splitting),
  blind & OOB detection and exfiltration, argument/option injection against
  tar/find/curl/wget/ssh/git/zip/rsync (GTFOBins mindset), reverse/bind shells,
  impact escalation to RCE/privesc, a copy-paste payload library, and a reporting
  checklist. Use for command-injection hunting, payload crafting, filter bypass,
  blind confirmation, triage, and writeups on in-scope / lab / CTF targets.
---

# OS Command Injection

OS command injection (a.k.a. shell/command injection) is the execution of
attacker-controlled operating-system commands on the server. The bug is always
the same shape: **untrusted input reaches a shell or a command-spawning API without
correct neutralization, so the shell interprets it as syntax (a separator, a
sub-command, an extra argument) instead of data.** The payoff is usually direct
RCE — the highest-value web finding there is — so command injection is worth
chasing hard wherever an app "does something" with your input (resolves a host,
converts a file, builds an archive, renders a document).

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find **in-band, blind, time-based, or out-of-band** command injection,
- figure out **what shell/parser** your input lands in and the minimal breakout,
- craft a separator/metacharacter payload that survives a **filter or WAF**,
- confirm a **blind** injection (time delay, DNS/HTTP callback, output redirection),
- recognise and exploit **argument / option injection** (no shell metacharacters
  needed — you smuggle a dangerous flag into `tar`/`curl`/`ssh`/`git`/…),
- turn a proof `id`/`sleep` into real **impact** (reverse shell, file read/write,
  secret theft, privesc) for a report.

## The one mental model

```
INPUT → [transport: URL / body / header / cookie / filename / upload / API field]
      → [app builds a command or argv]
      → SINK:  shell string  (system/popen/os.system/exec("sh -c …") )   ← metachar injection
             | argv array    (execve with attacker-controlled arg)       ← ARGUMENT injection
      → EXECUTOR: /bin/sh · bash · cmd.exe · PowerShell · the target binary itself
```

Two distinct bugs live here, and the distinction drives the whole exploit:

1. **Command injection (metacharacter):** your input is concatenated into a string
   handed to a shell. You break out with `;`, `|`, `&&`, `` ` ``, `$( )`, newline,
   etc. → arbitrary commands.
2. **Argument injection (option smuggling):** your input is passed as a *separate
   argv element* to a specific binary (no shell), so separators do nothing — but if
   it starts with `-`/`--` the binary treats it as an **option**, and many binaries
   have an option that runs a command, reads/writes a file, or changes a path
   (`tar --checkpoint-action`, `curl -o`, `ssh -oProxyCommand`, `git --upload-pack`).
   This is the GTFOBins mindset applied to web input. See `07`.

**Know which one you have before firing payloads** — a `;id` in an argv-only sink
is just a weird filename, and a `--upload-pack=` in a shell sink is just text.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | In-band, blind, time-based, OOB, error-based, second-order; command vs argument injection — how each works and how to detect |
| `references/02-injection-points.md` | Every place it hides: network tools, media/doc processors, archive/VCS utils, filenames, env/PATH, cron, wildcards |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-separators-and-shells.md` | Separator/metacharacter matrix; sh/bash vs cmd.exe vs PowerShell; quoting & breakout from inside quotes |
| `references/05-filter-and-waf-bypass.md` | Spaceless, char-construction, glob/wildcard, base64, keyword-splitting, encoding, WAF evasion |
| `references/06-blind-and-oob.md` | Time delays, DNS/HTTP OOB exfil to a collaborator, output redirection oracle, boolean exfil |
| `references/07-argument-injection.md` | Option smuggling into tar/find/curl/wget/ssh/git/zip/rsync/… and the `--` mitigation |
| `references/08-exploitation-and-impact.md` | Reverse/bind shells, file read/write, secret theft, persistence, privesc, reporting checklist |
| `references/09-payloads-and-cheatsheet.md` | Copy-paste library: separators, reverse shells, spaceless, OOB one-liners |
| `references/10-methodology-and-tools.md` | End-to-end workflow + commix, interactsh/Collaborator, Burp, detection |

## Fast triage decision tree

1. **Does the app run anything with my input?** Look for sinks: host/IP fields,
   "ping/traceroute/DNS lookup" features, file converters/thumbnailers, PDF/report
   generators, archive/backup/export, git/svn clone, SSRF-ish "fetch URL", webhook
   test, anything that shells out. (`02`)
2. **Metacharacter or argument sink?** Inject a pure separator probe (`;`, `|`,
   `` ` ``) *and* a leading-dash probe (`-x`, `--version`). (`01`, `07`)
3. **Do I get output back?** → *in-band*; append `; id` / `| whoami` and read the
   response (`01` §in-band, `03` §A/§B).
   - **No output but the page changes/errors** → *error-based*/boolean (`06`).
   - **No output at all** → go **blind**: `sleep`/`ping -c` for time, or
     `nslookup`/`curl` to your collaborator for OOB (`06`). This is the single most
     important move — most real-world CI is blind.
4. **Is a character/keyword filtered?** Climb the bypass ladder: `${IFS}` for spaces,
   brace/glob for paths, `base64 -d|sh`, keyword splitting (`05`).
5. **Prove minimally, then weaponize** → reverse shell / read secret / privesc (`08`).

## Core principles that save requests

- **Probe one metacharacter at a time** (`;` `|` `&` `\n` `` ` `` `$(`) to learn the
  parser instead of burning a full payload and tripping a WAF.
- **Assume blind.** A visible `id` is a luxury. Have the `sleep`/OAST confirmation
  ready *first* so a "nothing happened" response still tells you something.
- **Loopback, not the internet**, for time delays: `ping -c 10 127.0.0.1` /
  `sleep 10` — predictable and doesn't hammer third parties.
- **Context = which shell.** `;` and `` $() `` are Unix-only; `&`,`|`,`&&`,`||`
  work on both; PowerShell uses `;`/`|` and `IEX`. Fingerprint first (`04`).
- **If separators die, think arguments.** `execve`-style sinks ignore metacharacters
  but fall to option smuggling (`07`). Don't declare "not vulnerable" too early.
- **Blind ≠ unexploitable.** Route confirmation and exfil through a collaborator
  (`06`), then escalate to a shell (`08`).

## Impact ladder (what to aim for in a report)

`id` / `whoami` (proof of execution) → read sensitive file (`/etc/passwd`, app
config, cloud creds, `/proc/self/environ`) → write file (webshell to webroot, SSH
`authorized_keys`) → **interactive reverse shell** → harvest secrets / pivot to
internal network / SSRF-to-metadata → **privilege escalation** (sudo/SUID/GTFOBins,
weak service account) → lateral movement / full host + tenant compromise. Always
state the *highest demonstrated* impact with a minimal, safe PoC.

> **Authorization:** use only on systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab, CTF).
> Keep PoCs scoped and non-destructive: prove execution with `id`/`sleep`/a DNS ping
> to **your own** collaborator, read a single benign file, and point reverse shells at
> **your own** listener. Reverse/bind shells and any write/persistence step are
> lab/authorized-use only — don't run them against shared production without explicit
> sign-off.

## Legend of symbols used in payload listings

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹ID›.oast.site`, `‹LHOST›`, `‹LPORT›`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-quirk note.
- `★` — high-signal / frequently-works-in-the-wild.
- `§` — a section within a reference file.
