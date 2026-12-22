# Injection Points — Where Command Injection Hides

Command injection lives wherever the app **shells out** or **hands your input to a
native binary**. This file is a hunting map: the features, parameters, and
file/tool sinks that historically shell out, plus *what* reaches the command line.
Pair with `01` (which variant) and `07` (argument-injection sinks).

Legend: `‹…›` placeholder · `▸` sink · `⚑` gotcha · `★` high-signal.

---

## §1 — Classic shell-exec parameters

Any parameter the app passes to a system call. These are the bread-and-butter web
sinks.

- **▸ Host / IP / domain fields ★** — "ping this host", "check connectivity",
  "DNS lookup", "WHOIS", "traceroute", network-diagnostics pages on routers/IoT/NAS
  admin panels. The canonical `system("ping -c 4 "+ip)`.
- **▸ URL / "fetch" fields** — "test webhook", "import from URL", "screenshot this
  page", "validate RSS/feed" — often `curl`/`wget`/`wkhtmltopdf`/headless browser
  behind them (also an SSRF surface).
- **▸ Free-text passed to a tool** — "convert", "compress", "run report", "export",
  "backup", "send to printer", "OCR", "virus-scan".
- **▸ Admin/config values** — hostnames, NTP servers, SMTP relay, syslog target,
  interface names, SNMP community, DNS servers in device/appliance UIs; frequently
  shelled into `ntpdate`, `snmpwalk`, `smbclient`, etc. (huge in embedded/IoT).
- ⚑ Numeric-looking params still get shelled: `count=4;id`. Don't skip "it's just a
  number" fields.

## §2 — Filenames, paths & upload metadata

The shell often meets a filename you influence.

- **▸ Uploaded filename** — stored then passed to a converter/scanner
  (`convert user.jpg …`, `clamscan user.file`). A filename like
  `$(id).jpg`, `;id;.png`, or `-oProxyCommand=….jpg` can inject.
- **▸ User-chosen output/export name** — "download as ‹name›.pdf" that becomes part
  of a shelled `… -o ‹name›`.
- **▸ Archive member names** — files *inside* an uploaded zip/tar whose names are
  later used in a command (second-order).
- **▸ File content / metadata** — EXIF/XMP fields (ImageMagick, exiftool), PDF
  author/title, ID3 tags, document properties processed server-side.
- ⚑ Leading-dash filenames are **argument injection** even with no shell (`07`):
  `--checkpoint-action=…` as a filename fed to `tar`.

## §3 — Network / diagnostic tools (the classics)

Features that wrap a CLI networking tool. Inject after the host argument.

- **▸ ping** — `ping -c N ‹host›` → `127.0.0.1; id` / `127.0.0.1 & ping -c10 127.0.0.1 &`
- **▸ nslookup / host / dig** — DNS lookup features; also a built-in OOB channel.
- **▸ traceroute / tracert / mtr**
- **▸ nmap / masscan** wrappers (and `nmap --script`/`-oG` argument injection).
- **▸ curl / wget / nc / telnet / ssh / scp / sftp** connectivity testers.
- **▸ whois / arp / netstat / iptables** admin actions.

## §4 — Media / document / image processors ★

These libraries shell out internally or have their own command DSLs — a rich,
high-severity surface (often reachable via file upload, avatar, "preview", or
"convert").

- **▸ ImageMagick / GraphicsMagick** — the `convert`/`mogrify` pipeline. Historic
  RCE: **ImageTragick** (CVE-2016-3714) via crafted MVG/SVG with `url()`/`fill`
  running a delegate command; `-write`/`label:@file`/`MSL` vectors; delegate
  pass-throughs. Trigger by uploading a malicious image to anything that
  thumbnails/resizes. [ImageTragick](https://imagetragick.com/).
- **▸ Ghostscript (gs)** — PostScript/PDF/EPS processing (often *behind* ImageMagick's
  PDF/EPS delegate). `-dSAFER` bypasses → RCE: CVE-2018-16509, CVE-2019-6116,
  CVE-2023-36664 (`%pipe%`/parenthesis in filename → command exec). Upload a crafted
  `.eps`/`.pdf` to anything that renders previews.
- **▸ ffmpeg / libav** — HLS/`concat`/`subfile` SSRF & local file read via crafted
  playlists; some builds reach command exec via protocols/filters. Upload a crafted
  `.m3u8`/`.avi`.
- **▸ exiftool** — **CVE-2021-22204**: malicious DjVu/metadata → Perl eval → RCE.
  Any "we read EXIF server-side" feature is suspect (famously GitLab's uploads).
- **▸ pandoc / LaTeX** — `pandoc`→LaTeX with `\write18`/`--shell-escape` enabled →
  shell; also PDF export features.
- **▸ wkhtmltopdf / headless Chrome / LibreOffice --headless** — HTML/doc→PDF
  converters; file read (SSRF/`file://`) and sometimes argument injection.
- **▸ libreoffice / unoconv / antiword / catdoc / tika** document conversion.

## §5 — Archive, backup & VCS utilities

Backup/export/import features and "clone this repo" integrations.

- **▸ tar / gtar** — `--checkpoint-action=exec=`, `--to-command=`,
  `--use-compress-program=` (argument injection, `07`); also member-name issues.
- **▸ zip / unzip / 7z / 7za** — `--unzip-command=`; `7z` list-file `@file` /
  `-o` tricks.
- **▸ gzip / bzip2 / xz** wrappers (`--use-compress-program`).
- **▸ git** — clone/fetch/ls-remote of a user-supplied repo URL: `ext::`,
  `--upload-pack=`, `-c core.sshCommand/core.pager/…`, hyphen-prefixed host →
  `ssh -oProxyCommand` (`07`). CI/CD, webhooks, package managers, "import from git".
- **▸ svn / hg / bzr** — similar remote-handler and config-option abuse.
- **▸ rsync** — `-e ‹cmd›` remote-shell option; daemon pre/post-xfer.
- **▸ pip / npm / gem / bundler / composer / terraform** — installing an
  attacker-named/attacker-controlled dependency runs install hooks/`setup.py`/
  `preinstall`/gemspec (`07` supply-chain subset).

## §6 — Specialised protocol / data sinks

- **▸ PDF generators / report builders** — LaTeX `\write18`, PostScript, headless
  browsers; also template-engine→shell chains (SSTI pivoting to RCE).
- **▸ DNS / mail tooling** — `dig`, `sendmail`/`mail` `-X`/`-C` argument injection,
  `postfix`/`exim` admin.
- **▸ SNMP** — community string / OID shelled into `snmpwalk`/`snmpset`; appliance
  monitoring.
- **▸ Printing** — `lp`/`lpr -o`, CUPS filters.
- **▸ XSLT / XML processors** — `xsltproc` with extensions, `xmllint`; Saxon/`exec`.
- **▸ Spreadsheet / CSV → "formula"** processed by a server-side tool that shells out.

## §7 — Environment, PATH & interpreter-controlled execution

Sometimes you don't inject the command — you influence *how* a fixed command
resolves.

- **▸ PATH / IFS / env injection** — if you can set an environment variable the app
  shells with (CGI, some frameworks), prepend a malicious dir to `PATH` so a bare
  `ping`/`ls` resolves to your binary, or abuse `IFS`. Classic CGI/Shellshock-adjacent.
- **▸ `LD_PRELOAD` / `LD_LIBRARY_PATH` / `BASH_ENV` / `ENV` / `PS4`** — if
  attacker-settable and a shell/suid process runs, these load attacker code.
- **▸ Shellshock (CVE-2014-6271)** — crafted env var value `() { :;}; cmd` executed
  by vulnerable Bash via CGI (`User-Agent`, `Referer` → env → bash). Still found on
  legacy/embedded.
- **▸ Interpreter env** — `PYTHONSTARTUP`, `PERL5LIB`, `NODE_OPTIONS=--require …`,
  `RUBYOPT` when the app launches an interpreter with attacker-influenced env.

## §8 — Scheduling & deferred execution

- **▸ cron / crontab / at** — if you can write to a crontab, a cron.d drop-in, or an
  `at` job (often via file-write primitive), you get scheduled RCE (and persistence).
- **▸ systemd timers / Windows Scheduled Tasks** — same idea on modern/Windows hosts.
- **▸ Job/queue workers** — stored payload executed by a background worker
  (second-order, `01`).

## §9 — Wildcard / argument-of-a-known-command injection

When you control a *filename* or *argument list* that a fixed admin command later
globs or expands — you don't need metacharacters, just well-named files.

- **▸ Wildcard injection ("tar/chown/rsync wildcard")** — an admin script runs e.g.
  `tar czf backup.tar *` or `chown -R user *` in a dir where you can create files.
  Create files named like options: `--checkpoint=1`,
  `--checkpoint-action=exec=sh shell.sh`, `-R`, `--reference=…`. The glob expands
  them into the command as options. (See `07` + [GTFOBins](https://gtfobins.github.io/).)
- **▸ `find … -exec`-style** admin maintenance where filenames become arguments.
- ⚑ This is where **argument injection meets the filesystem**: your "input" is the
  set of filenames in a directory you can write to.

---

## How to prioritise

1. **Anything that converts/renders a file you can upload** (§4) — highest severity,
   often pre-auth, reachable via avatar/preview. Try ImageMagick/Ghostscript/exiftool
   CVEs first.
2. **Host/URL/diagnostic fields** (§1, §3) — easiest classic metachar injection;
   test in-band then blind/OOB.
3. **"Clone/import from git/URL", backup/export** (§5) — argument injection even when
   metachars are filtered.
4. **Stored fields reaching background jobs** (§8, `01` second-order) — plant OAST
   canaries early and let them marinate.

> Map sinks before firing. A single ImageMagick upload field can outrank a hundred
> reflected params. Keep uploads and callbacks on your own infra and in scope.
