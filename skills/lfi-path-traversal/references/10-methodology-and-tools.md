# Methodology & Tooling

A repeatable end-to-end workflow for hunting path traversal / LFI / RFI at scale, plus
the tools that make each step fast. Works for a single app or a wide bug-bounty scope.

Legend: `‹…›` placeholder · `⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or ZAP/Caido). Browse logged-in and logged-out; let
  proxy history build.
- **Crawl & collect params:** `katana`, `gau`, `waybackurls`, `hakrawler`,
  `paramspider`; extract with `unfurl`, `qsreplace`, `uro` (dedupe).
- **Flag path-ish params** (`03`/`02`): `file`, `path`, `page`, `doc`, `template`,
  `view`, `lang`, `locale`, `include`, `download`, `img`, `url`, `src`, `report`,
  `theme`. `gf lfi` / `gf redirect` patterns help bucket them.
- **Note indirect sinks:** image/PDF/font loaders, log viewers, archive upload/extract,
  import features, URL fetchers (`02`).

### 2. Confirm a filesystem sink
- Swap a known-good value → content changes; bogus value → a *file* error (`fopen`,
  `include()` warning, "No such file") rather than a generic 400.
- Read the error: it often leaks the **base dir** and any **appended extension** — that
  tells you which bypass (`04`) you need before you send one.

### 3. Prove traversal / read
- Fire the canonical oracle: `/etc/passwd` (Linux) / `win.ini` (Windows), with
  over-climb (`../`×many) and absolute-path variants.
- No luck → walk the encoding ladder and strip bypasses (`04`): single → double →
  overlong/`%u`; `....//`; `..;/`; wrappers.
- Read sink → immediately pull source/secrets with `php://filter` base64 (`05` §1).

### 4. Classify read vs execute, then escalate
- Does a `.php` target print (read) or run (include)? Execute sink → go for RCE.
- Pick the first reachable RCE primitive per the `05` decision order (filter chain →
  CVE-2024-2961 → log/session/`/proc` → `data:`/`input`/RFI → phar).
- No reflection at all → the **error-based filter-chain oracle** (`08` §3).

### 5. Weaponize + escalate impact
- Scoped command PoC (`id`), decisive secret (`.env`), or the SSRF/UNC/cloud pivot.
  State the highest demonstrated rung (`08`).

### 6. Document
- Minimal reproducible request/response, bypass used, impact, remediation (`08`
  checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater, Intruder with the built-in **"Fuzzing - path traversal"**
  payload set, match/replace for header-based sinks, Collaborator for OOB/UNC, and
  **Turbo Intruder** for the phpinfo/upload race and the blind oracle.
- **Caido** / **ZAP** — fast alternatives; ZAP has a path-traversal active-scan rule.

### Fuzzing / discovery
- **ffuf** ★ / **feroxbuster** / **wfuzz** — fuzz the param with LFI wordlists; match on
  `root:.*:0:0:` or `[fonts]`:
  ```bash
  ffuf -u 'https://t/?page=FUZZ' -w ‹LFI-wordlist› -mr 'root:.*:0:0:' -c
  ```
- **LFISuite** — automated LFI/RFI detection + exploit (log poisoning, `/proc`, wrappers,
  auto-shell); dated but handy for the classic primitives.
- **Nuclei** — templated checks for known LFI/traversal CVEs and generic patterns
  (`-t http/vulnerabilities/` , `-t http/cves/`).
- **dotdotpwn** — traversal fuzzer that generates mutation/encoding permutations.
- **kadimus** — LFI/RFI scanner with source-disclosure + RCE helpers.

### PHP wrapper / RCE tooling ★
- **`php_filter_chain_generator.py`** (Synacktiv) — build `php://filter` convert chains
  that emit arbitrary PHP → LFI-to-RCE with default ini. 
- **`ambionics/cnext-exploits`** — CVE-2024-2961 iconv→RCE from a file-read primitive
  (PHP 7.0–8.3, unpatched glibc).
- **`wrapwrap`** (Lexfo) — generate a filter chain that wraps a file with a chosen
  prefix/suffix (defeat magic-byte/`getimagesize` checks).
- **`php_filter_chains_oracle_exploit`** / **`lightyear`** — blind/error-based file read
  via the filter-chain oracle.
- **`phpggc`** — build phar/POP gadget chains for `phar://` deserialization RCE.
- **impacket `smbserver`** / **Responder** — capture NTLM from Windows UNC includes.

### Wordlists
- **SecLists** ★ — `Fuzzing/LFI/*` (gracefulsecurity Linux/Windows lists),
  `Discovery/Web-Content/LFI/`, `Web-Content/directory-traversal`, and the interesting-
  files lists. `Payloads/` has traversal/encoding permutations.
- **Jhaddix** LFI list; PayloadsAllTheThings `File Inclusion/Intruders/` collections.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → extract + bucket path-ish params
   → qsreplace a traversal canary across all of them, grep for root:/[fonts]
   → for PHP hosts: try php://filter base64 on config.php/.env
   → manual bypass (04) on anything that half-works (reflects base dir / errors on ../)
   → escalate confirmed reads to RCE (05) or the blind oracle (08)
```

Example glue:
```bash
gau ‹domain› | uro | grep -Ei '=(.*)(file|path|page|doc|template|lang|download|img)=' \
  | qsreplace '/etc/passwd' \
  | while read u; do curl -sk "$u" | grep -qE 'root:.*:0:0:' && echo "LFI? $u"; done
# verify each hit manually — a grep match still needs a real read proof.
```

- **Try every transport:** if the URL path is sanitized, resend the same payload in a
  JSON field, a `multipart/form-data` filename, or a header (`02` §E).
- **Blind everywhere:** plant `../`-bearing values in stored fields (avatar/import/
  backup names) and headers for second-order reads; let them marinate.

> ⚑ Automated "LFI" ≠ exploitable. Grep/scanner hits still need manual context
> classification and a real read (or RCE) proof before reporting. Keep all activity
> within the authorized scope, use your own infra for RFI/OOB/UNC, and respect rate
> limits and out-of-scope lists.

---

## Primary references

- [PortSwigger: File path traversal](https://portswigger.net/web-security/file-path-traversal)
- [PayloadsAllTheThings: File Inclusion](https://swisskyrepo.github.io/PayloadsAllTheThings/File%20Inclusion/)
- [Synacktiv: PHP filter chains](https://synacktiv.com/publications/php-filters-chain-what-is-it-and-how-to-use-it) ·
  [error-based oracle](https://synacktiv.com/publications/php-filter-chains-file-read-from-error-based-oracle)
- [Lexfo: iconv CVE-2024-2961](https://blog.lexfo.fr/iconv-cve-2024-2961-p1.html) ·
  [wrapwrap](https://blog.lexfo.fr/wrapwrap-php-filters-suffix.html) ·
  [lightyear](https://blog.lexfo.fr/lightyear-file-dump.html)
- [ambionics/cnext-exploits](https://github.com/ambionics/cnext-exploits)
- [Assetnote: blind file oracle (Flarum)](https://blog.assetnote.io/2023/08/28/leaking-file-contents-with-a-blind-file-oracle-in-flarum/)
- [Snyk: Zip Slip](https://security.snyk.io/research/zip-slip-vulnerability)
- [PHP RFC: limit filter chains](https://wiki.php.net/rfc/limit-maximum-number-of-filter-chains)
