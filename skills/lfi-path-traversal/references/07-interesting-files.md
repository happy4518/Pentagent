# Interesting Files to Read

Once you have a read primitive, *what you read* decides the severity. This is a target
catalog: proof-of-concept files (harmless, confirm the bug), then the files that
actually move impact — credentials, keys, source, and the inputs for the RCE primitives
in `05`. Prefer a benign proof for the report; only read secrets as far as needed to
demonstrate impact, and never exfiltrate other users' real data.

Legend: `‹…›` placeholder · `⚑` gotcha · `★` high-signal.

---

## Linux — proof-of-concept (harmless)

| File | Why |
|---|---|
| `/etc/passwd` ★ | universal traversal oracle (`root:x:0:0`); users + home dirs + shells |
| `/etc/hostname`, `/etc/hosts` | tidy, non-sensitive proof; internal hostnames |
| `/etc/issue`, `/etc/os-release` | OS/version fingerprint |
| `/proc/version`, `/proc/self/cmdline` | kernel + how the process was launched |

## Linux — escalation targets ★

| File | Payload / payoff |
|---|---|
| `/etc/shadow` | password hashes — **only if the web user is root/privileged** (usually not) |
| `~/.ssh/id_rsa`, `~/.ssh/id_ed25519`, `/root/.ssh/id_rsa` | private keys → SSH in |
| `~/.ssh/authorized_keys`, `~/.ssh/known_hosts` | lateral-movement map |
| `/home/‹user›/.bash_history`, `.zsh_history` | pasted creds, commands, hostnames |
| `/proc/self/environ`, `/proc/self/status`, `/proc/self/maps` | env secrets; CVE-2024-2961 leak (`05`) |
| `/proc/self/fd/N`, `/proc/‹pid›/cmdline` | open FDs (poison target), other procs' args |
| `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/*` | scheduled jobs → write-primitive targets |

## Linux — application source & secrets ★

| File | Payoff |
|---|---|
| `/var/www/html/config.php`, `wp-config.php`, `configuration.php` | DB creds, salts (read via `php://filter`!) |
| `.env` (Laravel/Symfony/Node/Rails) ★ | `APP_KEY`, DB, mail, AWS, Stripe, JWT secrets |
| `config/database.yml`, `settings.py`, `appsettings.json` | framework DB/secret config |
| `/var/www/html/index.php` + included files | source review → more bugs |
| `.git/config`, `.git/HEAD`, `.git-credentials`, `.netrc`, `.npmrc`, `.pypirc` | VCS/registry creds |
| `composer.json`/`package.json`/`requirements.txt` | dependency inventory (known-CVE pivot) |
| `/etc/apache2/*`, `/etc/nginx/*`, `php.ini`, `.htaccess`, `.user.ini` | vhosts, doc roots, ini (RFI gates) |

⚑ For any `.php`/`.env` on a PHP app, read it through
`php://filter/convert.base64-encode/resource=‹file›` so an `include` sink returns the
*source* instead of executing/partially-rendering it (`05` §1).

## Linux — cloud & container ★

| File | Payoff |
|---|---|
| `~/.aws/credentials`, `~/.aws/config` | AWS keys |
| `~/.config/gcloud/…`, `/var/run/secrets/kubernetes.io/serviceaccount/token` | GCP creds, K8s SA token |
| `/run/secrets/*` (Docker/Swarm), `/proc/1/environ` | mounted secrets, PID-1 env |
| `/.dockerenv`, `/proc/self/cgroup`, `/proc/self/mountinfo` | containerization + mount map |
| cloud metadata (via SSRF-wrapper): `http://169.254.169.254/…` | IMDS creds (`06`) |

## Linux — logs (for poisoning / recon)

| File | Use |
|---|---|
| `/var/log/apache2/access.log`, `/var/log/nginx/access.log`, `/var/log/httpd/access_log` | log-poison RCE (`05` §8) |
| `/var/log/apache2/error.log`, PHP error log | alt poison target |
| `/var/log/auth.log`, `/var/log/secure` | SSH-username poison |
| `/var/log/mail.log`, `/var/log/vsftpd.log` | mail/FTP poison |
| `/var/lib/php/sessions/sess_*`, `/tmp/sess_*` | session-poison RCE (`05` §10) |

---

## Windows — proof-of-concept (harmless)

| File | Why |
|---|---|
| `C:\Windows\win.ini` ★ | universal Windows traversal oracle (`[fonts]`) |
| `C:\Windows\System32\drivers\etc\hosts` | internal name mappings |
| `C:\boot.ini` (legacy) | old-Windows proof |

## Windows — escalation & source ★

| File | Payoff |
|---|---|
| `C:\inetpub\wwwroot\web.config` ★ | connection strings, machine keys (read as `::$DATA`) |
| app source: `Default.aspx`, `Global.asax`, `*.config`, `appsettings.json` | secrets, logic |
| `C:\Windows\System32\config\SAM`, `SYSTEM`, `SECURITY` | hashes — locked while running (grab shadow copy) |
| `C:\Windows\System32\config\RegBack\*` | registry backups (sometimes readable) |
| `C:\Users\‹user›\.ssh\id_rsa`, `%USERPROFILE%\.aws\credentials` | keys/cloud creds |
| `C:\Windows\debug\NetSetup.log`, `Panther\Unattend.xml`, `sysprep.inf` | plaintext/decryptable creds |
| `C:\inetpub\logs\LogFiles\W3SVC1\*.log` | IIS logs (poison/recon) |
| `C:\xampp\apache\conf\httpd.conf`, `C:\xampp\php\php.ini` | XAMPP config, RFI gates |

⚑ Windows reads: use `::$DATA` to fetch source past extension/serve logic
(`web.config::$DATA`), trailing-dot/space and 8.3 names to dodge denylists (`04` §8),
and UNC (`\\you\share`) to steal the service-account NTLM hash (`06` §4).

---

## Discovery helpers

- **List before you read:** `glob:///var/www/html/*`, `glob:///home/*` (via a wrapper
  that iterates, `05`); or read `/proc/self/maps`/`/proc/mounts` for paths.
- **Find the doc root / base dir:** the `include()` warning in an error, `.htaccess`,
  nginx/apache vhost configs, or `/proc/self/cmdline`.
- **Framework fingerprint → known secret files:** Laravel→`.env`+`storage/logs/laravel.log`;
  WordPress→`wp-config.php`; Django→`settings.py`; Rails→`config/database.yml`,
  `config/master.key`; Spring→`application.properties`, `/actuator/env`;
  Node→`.env`, `ecosystem.config.js`.
- **Wordlists:** SecLists `Discovery/Web-Content/LFI/`, `Fuzzing/LFI/`, and the Linux/
  Windows "interesting files" lists; Jhaddix `LFI` list (`10`).

> Next: `08-exploitation-and-impact.md` to turn these reads into reported impact.
