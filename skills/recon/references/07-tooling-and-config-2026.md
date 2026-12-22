# Tooling & Configuration (Dec 2026)

> **Authorized targets only.** Every active command here sends traffic. Before you run it, confirm the asset is in scope and apply the program's rate cap and identification-header rules.

This file is the workbench reference: how to install and update the stack, which versions are current, where API keys and configs go, and which resolvers and wordlists to use. It also gives the bug-bounty-safe command line and header flag for each tool, the per-mode safe defaults, the old syntax to stop using, and a complete reference for the shipped `scripts/recon.sh`. Methodology lives in the other reference files. This one is about making the tools behave.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.
Confidence tags: **[V]** means checked against the README, source or release notes in Dec 2026. **[U]** means unverified, so run `-h` before automating it.

---

## 1. Install and update

### 1.1 ProjectDiscovery tools: use `pdtm` ★

```bash
go install -v github.com/projectdiscovery/pdtm/cmd/pdtm@latest
pdtm -ia                         # install all PD tools: subfinder dnsx httpx naabu katana nuclei tlsx alterx asnmap uncover chaos notify cdncheck shuffledns … (naabu: not used by recon.sh — no port scanning)
pdtm -ua                         # update all          ← run weekly, and before any big run
pdtm -up                         # self-update pdtm
pdtm -bp "$HOME/go/bin" -ua      # update in place if your PD tools already live in ~/go/bin
nuclei -update                   # (= -up) engine update; use when nuclei came from go install or apt
nuclei -ut                       # templates → ~/nuclei-templates (v10.5.x as of Dec 2026)
sudo apt install -y libpcap-dev  # only for naabu SYN scans — not used by recon.sh (port scanning excluded by policy); skip it
```

[pdtm README](https://github.com/projectdiscovery/pdtm) [V]: `-ia` installs all, `-ua` updates all, `-up` self-updates, and `-bp` sets the binary path (default `$HOME/.pdtm/go/bin`). Building PD tools from source now needs **go1.26.10+** ([shuffledns README](https://github.com/projectdiscovery/shuffledns)).

⚑ pdtm installs into `~/.pdtm/go/bin` by default. If older copies sit in `~/go/bin`, `/usr/local/bin` or `~/.local/bin` earlier on `PATH`, the update is silently shadowed. Use `-bp` to update in place, or put `~/.pdtm/go/bin` first on `PATH`.

### 1.2 Other Go tools

```bash
export PATH="$HOME/go/bin:$PATH"
go install github.com/d3mondev/puredns/v2@latest
git clone https://github.com/blechschmidt/massdns ‹src›/massdns && make -C ‹src›/massdns && sudo make -C ‹src›/massdns install   # puredns needs massdns on PATH
CGO_ENABLED=0 go install -v github.com/owasp-amass/amass/v5/cmd/amass@main
go install github.com/sensepost/gowitness@latest              # v3 CLI
go install github.com/lc/gau/v2/cmd/gau@latest
for t in anew unfurl waybackurls assetfinder gf; do go install github.com/tomnomnom/$t@latest; done
go install github.com/BishopFox/jsluice/cmd/jsluice@latest
go install github.com/ffuf/ffuf/v2@latest
go install -v github.com/PentestPad/subzy@latest
go install github.com/Josue87/gotator@latest
go install github.com/gwen001/github-subdomains@latest
go install github.com/xm1k3/cent/v2@latest                      # community nuclei templates (unvetted, see §6)
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b "$HOME/.local/bin"
# findomain: grab the release binary from https://github.com/findomain/findomain/releases
# gf patterns (gf ships none): copy JSON patterns into ~/.gf
git clone https://github.com/tomnomnom/gf ‹src›/gf && git clone https://github.com/1ndianl33t/Gf-Patterns ‹src›/gfp
mkdir -p ~/.gf && cp ‹src›/gf/examples/*.json ‹src›/gfp/*.json ~/.gf/
```

⚑ One `go install` call cannot install packages from several modules, which is why the TomNomNom tools go in a loop.

### 1.3 Python tools: use `pipx`

```bash
sudo apt install -y pipx && pipx ensurepath
pipx install bbot                 # 3.1 needs Python ≥ 3.11; massdns replaced by blastdns
pipx install waymore
pipx install git+https://github.com/xnl-h4ck3r/xnLinkFinder.git   # or: pip install xnLinkFinder
pipx install arjun
pipx install subwiz               # Hadrian transformer subdomain predictor
pipx install uro
git clone https://github.com/vortexau/dnsvalidator ‹src›/dnsvalidator && pipx install ‹src›/dnsvalidator   # README documents setup.py install [U pipx path]
pipx upgrade-all
```

Sources: [BBOT](https://github.com/blacklanternsecurity/bbot), [waymore](https://github.com/xnl-h4ck3r/waymore), [xnLinkFinder](https://github.com/xnl-h4ck3r/xnLinkFinder) (README lists `pip install xnLinkFinder` and the pipx git form), [Arjun](https://github.com/s0md3v/Arjun), [subwiz](https://github.com/hadriansecurity/subwiz).

### 1.4 Rust tools: use `cargo`

```bash
cargo install x8                  # crate branch (original reqwest); use the Releases page for the modified build
cargo install feroxbuster         # or apt install feroxbuster on Kali
```

[x8 README](https://github.com/Sh1Yo/x8) [V].

### 1.5 PATH gotchas ⚑

- **Python `httpx` shadows ProjectDiscovery `httpx`.** `pip install 'httpx[cli]'` drops an `httpx` binary that has nothing to do with PD. Kali packages PD httpx as **`httpx-toolkit`** (this box has `/usr/bin/httpx-toolkit` as well as a PD build in `~/.local/bin/httpx`).
  ```bash
  type -a httpx subfinder nuclei amass katana     # every copy, in PATH order
  httpx -h 2>&1 | grep -q -- '-tech-detect' && echo "PD httpx" || echo "NOT PD httpx"
  # Kali-only fallback (only if no other httpx is on PATH):
  ln -s /usr/bin/httpx-toolkit ~/.local/bin/httpx
  hash -r                                          # forget bash's cached lookups after any upgrade
  ```
- `recon.sh` resolves every tool with `command -v`, so **the first copy on PATH wins**. A missing tool skips its stage with a warning instead of failing the run.
- `subfinder -recursive` means "use only the sources that support recursive lookups". It does not recurse into results. `recon.sh` runs it as a second pass in passive and active modes because that source set differs.

### 1.6 Local box note (this machine, Dec 2026)

The owner's box is behind on several tools:

| Tool | Local | Latest | Effect on `recon.sh` | Action |
|---|---|---|---|---|
| nuclei | **v2.9.15** | v3.11.1 | Runs, but templates v10.x target the v3 engine. Expect template parse errors and missing `-dast`. The `kev`/`vkev` tags need current templates | `nuclei -update` (or `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`), then `nuclei -ut` |
| amass | **v4.2.0** | v5.1.3 | `recon.sh` detects v3/v4 and uses `enum -passive … -o`. After a v5 upgrade it switches to `enum` + `amass subs -names` automatically | Optional; v5 changes the storage to asset-db |
| bbot | **3.0.1** | 3.1.0 | Syntax already matches 3.x (`-p subdomain-enum -rf passive -om subdomains -y --silent`; `--silent` is the long form of `-S`) | `pipx upgrade bbot` (local Python 3.13 is fine) |
| gowitness | **3.0.1** | 3.2.2 | v3 syntax matches (`scan file`, `--write-db`, `--chrome-header`) | Optional |
| httpx | v1.12.0 | v1.13.0 | Every flag `recon.sh` uses exists in 1.12 | `pdtm -ua` |
| katana | v1.8.0 | v1.9.0 | OK | `pdtm -ua` |
| arjun | has `--rate-limit` | — | `recon.sh` greps `arjun -h` and picks `--rate-limit` or `--ratelimit` | — |

⚑ **On this box `~/go/bin` comes last on PATH**, after `~/.local/bin`, `/usr/local/bin` and `/usr/bin`. A `go install` upgrade of amass or subfinder is therefore shadowed by the `/usr/local/bin` copies, and the `~/.local/bin` copies of httpx, ffuf, feroxbuster, jsluice, trufflehog and massdns win over anything in `~/go/bin`. Run `type -a` after upgrading.

⚑ `~/.config/notify/` holds only `config.yaml`. `--notify` does nothing useful until `provider-config.yaml` exists (§3).

Recommended refresh before the next run:

```bash
pdtm -ua && nuclei -update && nuclei -ut && pipx upgrade-all && hash -r && type -a nuclei httpx amass
```

---

## 2. Version matrix (latest seen, Dec 2026)

| Tool | Latest | Date | Notes | Source |
|---|---|---|---|---|
| subfinder | v2.17.0 | Oct 2026 | adds `crtname`, `subdomaincenter`, `-match-regex`/`-filter-regex`; `facebook` source removed | [releases](https://github.com/projectdiscovery/subfinder/releases) [V] |
| httpx (PD) | v1.13.0 | 02 Dec 2026 | ML page types `-kb -fpt`, `-fd` near-dup filter, `-mdc/-fdc`; `-random-agent` on by default | [releases](https://github.com/projectdiscovery/httpx/releases) [V] |
| katana | v1.9.0 | 02 Dec 2026 | `-aip` AI crawl, `-al` auto-login, `-s priority`, `-fsu` | [releases](https://github.com/projectdiscovery/katana/releases) [V] |
| nuclei | v3.11.1 | 08 Aug 2026 | signed JS templates required; `-dast` replaces `-fuzz`; `-rlm` deprecated | [releases](https://github.com/projectdiscovery/nuclei/releases) [V] |
| nuclei-templates | v10.5.4 | 04 Dec 2026 | tags `vkev`, `kev`, `passive`; tag is `exposure`, not `exposures` | [releases](https://github.com/projectdiscovery/nuclei-templates/releases) [V] |
| PD build toolchain | go1.26.10+ | — | | shuffledns/cdncheck READMEs [V] |
| BBOT | 3.1.0 | 12 Nov 2026 | AGPL-3.0; `-s` = seeds, `-S` = silent; Python ≥ 3.11 | [releases](https://github.com/blacklanternsecurity/bbot/releases) [V] |
| Amass | v5.1.3 | Oct 2026 | engine + asset-db; `intel` and `db` removed | [releases](https://github.com/owasp-amass/amass/releases) [V] |
| gowitness | 3.2.2 | Oct 2026 | v3 CLI rewrite | [releases](https://github.com/sensepost/gowitness/releases) [V] |
| ffuf | v2.3.0 | 09 Sep 2026 | pre/postflight requests | [releases](https://github.com/ffuf/ffuf/releases) [V] |
| feroxbuster | v2.14.0 | 12 Nov 2026 | multiple `-w` | [releases](https://github.com/epi052/feroxbuster/releases) [V] |
| trufflehog | v3.100.1 | Nov 2026 | `--results=verified,unknown` | [releases](https://github.com/trufflesecurity/trufflehog/releases) [V] |
| gitleaks | v8.28.x | — | "feature complete"; the author moved to betterleaks | [repo](https://github.com/gitleaks/gitleaks) [V] |
| betterleaks | v2.0.0-rc.x (v1 stable) | — | gitleaks successor | [repo](https://github.com/betterleaks/betterleaks) [V] |
| waymore | v8.9 | — | | [repo](https://github.com/xnl-h4ck3r/waymore) [V] |
| xnLinkFinder | v8.2 | — | | [repo](https://github.com/xnl-h4ck3r/xnLinkFinder) [V] |
| gau | v2.2.4 | Oct | configurable `~/.gau.toml` location | [releases](https://github.com/lc/gau/releases) [V] |
| reconFTW | v4.1 stable; v5.0.0-beta.1 (Go) | — | | [repo](https://github.com/six2dez/reconftw) [V] |
| subwiz | 0.5.x (PyPI) | Apr 2025 launch | | [repo](https://github.com/hadriansecurity/subwiz) [V] |
| kiterunner | v1.0.2 (2021) | — | **unmaintained**; its datasets are still useful | [repo](https://github.com/assetnote/kiterunner) [U] |

---

## 3. API keys and config files

Passive recon quality is mostly a function of keys. Rough order of value for web bug bounty:

| # | Source | What it buys you | Where it goes | Free-tier notes |
|---|---|---|---|---|
| ★1 | **GitHub PATs** (several) | `github-subdomains` (run by `recon.sh` when `GITHUB_TOKEN` is set), subfinder `github`, org secret scans | env `GITHUB_TOKEN`; subfinder `github: [ghp_a, ghp_b]` | REST code search has its own bucket, about 10 req/min per token ([GitHub rate limits](https://docs.github.com/en/rest/rate-limit/rate-limit)) |
| ★2 | **PDCP key** (`PDCP_API_KEY`) | Chaos (`recon.sh` runs `chaos` when set), **asnmap (required for the `-O` org stage)**, subfinder `chaos`, nuclei `-ai` | env, or `asnmap -auth`; subfinder `chaos: [KEY]` | Free account. Chaos API is 60 req/min per IP. `CHAOS_KEY` is legacy; `recon.sh` still accepts it as a fallback |
| 3 | VirusTotal | subdomains + URL history | subfinder `virustotal: [K1, K2]` | about 4 req/min, 500/day [U] |
| 4 | SecurityTrails | historical DNS, associated domains | subfinder `securitytrails: [K]` | tiny, about 50 calls/month [U]; burns fast on big lists |
| 5 | Shodan | subfinder `shodan` + `shodanct` (CT), uncover | subfinder/uncover provider-config | InternetDB (`naabu -passive`, `uncover` on a CIDR) needs no key |
| 6 | Censys **Platform** | cert/host pivots | uncover `censys: [TOKEN:ORG_ID]` | Legacy API sunset Sept 2026. **Free accounts have no org ID, so no API** ([transition guide](https://docs.censys.com/docs/platform-api-transition-guide)) |
| 7 | Cert Spotter | CT | subfinder `certspotter: [K]` | `recon.sh` calls it unauthenticated (low limits). A key raises them |
| 8 | urlscan | URLs, reverse references | waymore `URLSCAN_API_KEY`; gau config | key recommended |
| 9 | Long tail: BeVigil, Netlas, FOFA, ZoomEye (v2 API), Hunter.how, IntelX, LeakIX, ODIN | breadth | subfinder / uncover provider-config | Netlas Community: 50 req/day |

```text
~/.config/subfinder/provider-config.yaml   # subfinder keys (override: -pc or SUBFINDER_PROVIDER_CONFIG)
~/.config/subfinder/config.yaml            # subfinder flag defaults
~/.config/uncover/provider-config.yaml     # uncover keys: censys TOKEN:ORG_ID, fofa EMAIL:KEY, google API_KEY:CX
~/.config/notify/provider-config.yaml      # notify webhooks (discord/slack/telegram); config.yaml is flag defaults only
~/.config/bbot/secrets.yml                 # bbot: modules.<module>.api_key (a list rotates)
~/.config/bbot/bbot.yml                    # bbot defaults (web.http_rate_limit, web.http_headers …)
~/.config/amass/datasources.yaml           # amass keys (+ config.yaml)
~/.config/waymore/config.yml               # URLSCAN_API_KEY, INTELX_API_KEY, FILTER_* …
~/.gau.toml                                # gau providers / urlscan key
~/.config/recon/                           # recon.sh cache: resolvers.txt, resolvers-trusted.txt, best-dns-wordlist.txt, sni/
env: PDCP_API_KEY  GITHUB_TOKEN            # read directly by recon.sh
```

subfinder key formats ([docs](https://docs.projectdiscovery.io/opensource/subfinder/install)) [V]:

```yaml
securitytrails: [KEY]
virustotal: [KEY1, KEY2]          # a list = rotation
github: [ghp_aaa, ghp_bbb, ghp_ccc]
certspotter: [KEY]
chaos: [PDCP_KEY]
censys: ["ID:SECRET"]             # documented legacy format; Censys legacy API sunset Sept 2026, verify before relying on it
fofa: ["EMAIL:KEY"]
intelx: ["HOST:API_KEY"]
zoomeyeapi: ["zoomeye.hk:KEY"]
bevigil: [KEY]
```

▸ **Key rotation and hygiene.**
- Give subfinder and BBOT lists of keys so they rotate.
- Give GitHub several PATs. `github-subdomains -t` also accepts comma-separated tokens or a `.tokens` file [U].
- Re-run `github-subdomains` a few times with sleeps in between, because GitHub code search is nondeterministic ([TBHM v4 notes](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition)).
- `chmod 600` every provider file.
- Keep keys out of recon output dirs and out of git. `recon.sh` writes `$GITHUB_TOKEN` literally (unexpanded) to `commands.log`.
- Rotate immediately if a key lands in a screenshot or report.
- Keep keys in one env file:
  ```bash
  set -a; . ~/.config/recon/keys.env; set +a     # PDCP_API_KEY=…  GITHUB_TOKEN=…
  ```

⚑ Stale BBOT configs after a major upgrade: `bbot --reset-config` / `--reset-secrets` regenerate them. The commands are destructive, but they back the file up first.

---

## 4. Resolvers

▸ **Two-tier resolvers ★.** Use a big untrusted pool for speed, then re-validate every answer against a small trusted set. [trickest/resolvers](https://github.com/trickest/resolvers) publishes `resolvers.txt`, `resolvers-trusted.txt`, `resolvers-extended.txt` (with org/country/hit count) and `resolvers-community.txt`. A Trickest workflow continuously re-validates them with dnsvalidator.

`recon.sh` behavior:
- It downloads `resolvers.txt` to `~/.config/recon/` and **re-downloads it when it is older than 3 days**.
- It downloads `resolvers-trusted.txt` only if the file is missing.
- `-R` and `-T` override both files.
- puredns's built-in trusted default is 8.8.8.8 and 8.8.4.4 ([puredns](https://github.com/d3mondev/puredns)).

```bash
curl -fsSL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt          -o ~/.config/recon/resolvers.txt
curl -fsSL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt  -o ~/.config/recon/resolvers-trusted.txt
# build your own pool (keep threads modest — high counts look like a DNS attack to your ISP)
dnsvalidator -tL https://public-dns.info/nameservers.txt -threads 20 -o ~/.config/recon/resolvers.txt
# rate-cap puredns: -l = public-resolver qps, --rate-limit-trusted = trusted qps (default 500)
puredns resolve subs.txt -r ~/.config/recon/resolvers.txt --resolvers-trusted ~/.config/recon/resolvers-trusted.txt \
  -l 1500 --rate-limit-trusted 300 --wildcard-tests 30 -w resolved.txt --write-wildcards wildcards.txt
```

Refresh cadence:
- Daily before a large brute force.
- Every 3 days is fine for resolve-only runs (`recon.sh`'s default).
- Monthly for the trusted list.

⚑ Resolvers in countries that censor DNS poison answers. Trusted re-validation catches this, which is why it is not optional.
⚑ Brute force through public resolvers still lands on the target's authoritative nameservers. "DNS only" is not zero-impact, so keep `-l` modest on small targets.
⚑ Some home ISPs and NAT routers drop massdns-scale UDP. Run brute force from a VPS. reconFTW's `DNS_RESOLVER=auto` picks dnsx behind NAT and puredns on a VPS.

---

## 5. Wordlists

| Use | List | Path / URL | Notes |
|---|---|---|---|
| DNS brute, full | Assetnote `best-dns-wordlist.txt` (~9M) | `https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt` → cached at `~/.config/recon/best-dns-wordlist.txt` | `recon.sh` active mode downloads it if missing and falls back to SecLists 110k |
| DNS brute, large alt | Assetnote `2m-subdomains.txt` | `https://wordlists-cdn.assetnote.io/data/manual/2m-subdomains.txt` [U path] | |
| DNS brute, wildcard-heavy | `n0kovo_subdomains.txt` (3M) | `/usr/share/seclists/Discovery/DNS/n0kovo_subdomains.txt` | |
| DNS brute, classic | Jhaddix `all.txt` (2.17M lines) | `/usr/share/seclists/Discovery/DNS/dns-Jhaddix.txt` | noisy, many junk entries |
| DNS brute, fast | top-1M 20k / 110k | `/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt` (fast-mode default), `…-110000.txt` | |
| Content, default | RAFT medium dirs | `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt` (`recon.sh` `-c` default) | |
| Content, jackpot | `quickhits.txt`; the shipped `scripts/data/jackpot-paths.txt` (79 paths) | `/usr/share/seclists/Discovery/Web-Content/quickhits.txt` | breadth-first first, heavy lists later |
| API routes | Assetnote `httparchive_apiroutes_*`; SecLists `api/api-endpoints.txt`, `graphql.txt` | Assetnote CDN; `/usr/share/seclists/Discovery/Web-Content/api/` | |
| Tech-specific | Assetnote `httparchive_{aspx_asp_cfm…,jsp,php…}_*` | `https://wordlists-cdn.assetnote.io/data/` | **regenerated on the 28th of each month**; fingerprint first (`httpx -td`) |
| Parameters | `burp-parameter-names.txt`; `BurpSuite-ParamMiner/lowercase-headers` (header discovery); Arjun's built-in db | `/usr/share/seclists/Discovery/Web-Content/…` | |
| Target-derived ★ | `targets/params-wordlist.txt` (from `triage.py`), `unfurl -u keys/paths`, `tok`, CeWL, `xnLinkFinder -owl` | your run dir | beats generic lists for hidden routes and params |

```bash
# everything Assetnote publishes (very large)
wget -r --no-parent -R "index.html*" https://wordlists-cdn.assetnote.io/data/ -nH -e robots=off
# target-derived lists from a finished run
unfurl -u keys  < ‹run›/urls/all.txt | sort -u > ‹run›/targets/keys.txt
unfurl -u paths < ‹run›/urls/all.txt | tr '/' '\n' | grep -v '^$' | sort -u > ‹run›/targets/pathwords.txt
cat ‹run›/js/files/*.js | tok | sort | uniq -c | sort -rn | awk '$1>2{print $2}' > ‹run›/targets/jswords.txt
```

Sources: [Assetnote wordlists](https://wordlists.assetnote.io/) [V on the CDN base and the 28th-of-month regeneration], [commonspeak2](https://github.com/assetnote/commonspeak2), [sidxparab's wordlist tiers](https://sidxparab.gitbook.io/subdomain-enumeration-guide/): best-dns on a VPS, n0kovo for wildcard-heavy zones, small lists from home.

⚑ Slice the huge lists (`head -n 20000`) and match them to the stack. Filter common English words out of derived lists, or brute-force time explodes.

---

## 6. Per-tool cheat table

Set the identification header once and reuse it everywhere:

```bash
H='X-HackerOne-Research: ‹h1-username›'     # or whatever the program brief mandates (§7.2)
UA='Mozilla/5.0 (X11; Linux x86_64) ‹program-required UA suffix›'
```

| Tool | Purpose | Bug-bounty-safe command | Header flag |
|---|---|---|---|
| subfinder | passive subdomains | `subfinder -dL roots.txt -all -silent -oJ -cs -o subs.jsonl` | — (third-party APIs only) |
| chaos | PD bug-bounty dataset | `chaos -dL roots.txt -silent` | — |
| amass v5 | passive graph enum | `amass enum -df roots.txt -timeout 25` then `amass subs -names -d ‹domain›` | — |
| BBOT 3 | wide passive / recursive | `bbot -t ‹domain› -p subdomain-enum -rf passive -n ‹name› -o out -y` | preset YAML `web.http_headers` + `web.user_agent_suffix` (below) |
| puredns | resolve / brute + wildcard filter | `puredns resolve subs.txt -r R.txt --resolvers-trusted T.txt -l 1500 --wildcard-tests 30 -w ok.txt` | — (DNS) |
| dnsx | records, CNAME, rcode | `dnsx -l ok.txt -a -aaaa -cname -resp -j -o dns.jsonl` | — |
| alterx | permutations | `alterx -l ok.txt -enrich -limit 200000 -silent` | — |
| subwiz | AI subdomain prediction | `subwiz -i ok.txt -n 2000 -q -o ai.txt` (then resolve) | — |
| tlsx | SAN/CN pivot | `tlsx -l ips.txt -p 443 -san -cn -resp-only -c 50 -silent` | — (TLS handshake) |
| naabu | ⚑ **not used by recon.sh** — port scanning is excluded by owner policy | only the passive lookup is acceptable: `naabu -list ips.txt -passive -silent` (Shodan InternetDB data, no packets to the target) | — |
| httpx | probe + fingerprint | `httpx -l hosts.txt -sc -title -td -server -ip -cname -cdn -favicon -hash mmh3 -fr -t 25 -rl 20 -random-agent=false -j -o httpx.json -H "$H" -H "User-Agent: $UA"` | `-H` (repeatable) |
| katana | crawl | `katana -list seeds.txt -d 3 -jc -kf all -c 5 -p 5 -rl 10 -ct 15m -cos 'logout\|signout\|delete' -H "$H"` | `-H` |
| gau | archive URLs | `gau --subs --threads 5 --blacklist png,jpg,css,woff ‹domain›` | — (archives) |
| waymore | archive URLs + responses | `waymore -i ‹domain› -mode U -oU urls.txt` (`-mode B -oR resp/` for bodies) | — |
| xnLinkFinder | links/params from a corpus | `xnLinkFinder -i ‹dir› -sp https://‹domain› -sf ‹domain› -o links.txt -op params.txt -owl words.txt` | `-H` (live crawl mode) |
| jsluice | JS URLs / secrets | `find js -name '*.js' \| jsluice urls -R https://‹host›/` | `-H` (when it fetches) |
| trufflehog | secrets | `trufflehog filesystem js/files --results=verified,unknown -j` | — (verification calls the provider, not the target) |
| nuclei | template scan | `nuclei -l live.txt -as -rl 20 -c 10 -bs 10 -mhe 10 -etags dos,intrusive,fuzz,bruteforce,default-login -jsonl -o n.jsonl -H "$H"` | `-H` |
| ffuf | content discovery | `ffuf -u https://‹host›/FUZZ -w words.txt -ac -mc all -fc 404 -rate 10 -t 10 -se -maxtime-job 600 -H "$H"` | `-H` |
| feroxbuster | recursive content | `feroxbuster -u https://‹host› -w words.txt --rate-limit 10 --scan-limit 2 -t 10 --auto-bail -H "$H"` | `-H` |
| x8 | hidden params | `x8 -u https://‹host›/path -w params.txt -c 1 -d 200 -H "$H"` | `-H` |
| Arjun | hidden params | `arjun -u https://‹host›/path -t 2 --rate-limit 5 --stable --headers "$H"` | `--headers` (newline-separated) |
| gowitness v3 | screenshots | `gowitness scan file -f urls.txt -t 4 --delay 3 --write-db --chrome-header "$H" --chrome-user-agent "$UA"` | `--chrome-header` (repeatable) |
| subzy | takeover fingerprints | `subzy run --targets subs.txt --concurrency 10 --hide_fails --https --timeout 10` | **none** ⚑ |
| uncover | search engines | `uncover -q 'ssl:"‹org›"' -e shodan,censys,fofa -l 200 -f host` | — |
| notify | alerts | `… \| notify -bulk -id recon -rl 1` | — |
| curl | manual verification | `curl -sS -H "$H" -A "$UA" https://‹host›/path` | `-H` |

Every row uses 2026 syntax from research-D §3 and §7 [V unless flagged]. Two exceptions:
- **Arjun:** the research notes recorded `--ratelimit` from the wiki, but current Arjun source and the local `arjun -h` both show `--rate-limit`.
- **puredns:** `-w` is the documented short form of `--write`. The local `puredns resolve --help` lists `-w, --write`.

BBOT headers belong in a preset file, because the CLI dict syntax for `-c web.http_headers=…` is undocumented [U]:

```yaml
# bugbounty.yml  →  bbot -t ‹domain› -p subdomain-enum web ./bugbounty.yml -ef loud invasive -em portscan   (no port scanning, by policy)
config:
  web:
    http_rate_limit: 20
    user_agent_suffix: " (bugbounty: ‹user›)"
    http_headers:
      X-HackerOne-Research: "‹user›"
  modules:
    nuclei:
      ratelimit: 20
```

⚑ **Headers that `recon.sh -H` does *not* reach:**
- **subzy:** it has no header flag (the takeover-stage nuclei call *does* carry `-H`).
- **tlsx and dnsx:** no HTTP layer.

If the program demands the header on *every* HTTP request, drop subzy (`rm $(which subzy)` from PATH for the run, or edit `s_takeover`) and rely on the nuclei takeover templates.

⚑ Community templates fetched with `cent` are unvetted. Run `nuclei -validate`, read any code or JS template, and never run unsigned code templates against a target. Nuclei 3.11+ refuses unsigned JS templates anyway (`nuclei -sign -t tpl.yaml`).

---

## 7. Safe defaults, identification and where to scan from

### 7.1 `recon.sh` defaults per mode

**`-r` is the knob.** Set it from the program rules. Every HTTP tool inherits it. No mode scans ports: HTTP stages touch the default web ports (80/443) only, and the TLS pivot uses 443.

| | rapid | quick | passive | fast | active |
|---|---|---|---|---|---|
| Default `-r` (rps) | **30** (irrelevant: no target traffic) | **20** | **10** (nominal: no target HTTP) | **30** | **20** |
| Target traffic | none: third-party APIs and archives only; `--resolve` adds DNS via public resolvers | DNS resolve; httpx on the default web ports 80/443; jackpot; nuclei (none with `--no-probe`) | none: DNS via public resolvers (skipped with `--strict`); JS pulled from Wayback `id_` snapshots | DNS brute + perms, TLS (443), HTTP (80/443) | everything except port scanning |
| Ports touched | none | 80/443 (none with `--no-probe`) | none | 80/443; tlsx 443 | 80/443; tlsx 443 |
| Scope file / prompt | auto-scope; no prompt | `-s` + prompt (auto-scope, no prompt with `--no-probe`) | auto-scope; no prompt | `-s` + prompt | `-s` + prompt |
| Passive sources (parallel) | all in parallel; subfinder **without** `-all`, `-max-time 1` | all in parallel; subfinder `-all` | + `subfinder -recursive`, amass, BBOT | as quick | as passive |
| Archive | gau `--providers wayback,otx,urlscan --timeout 30` + waybackurls | same as rapid | gau (all providers) + waymore | same as rapid | same as passive |
| httpx | — | `-rl 20 -t 25`, 80/443 | — | `-rl 30 -t 25` | `-rl 20 -t 25` + `-sr -srd live/responses` |
| jackpot sweep | — | yes (79 paths × live hosts) | — | yes | yes |
| katana | — | — | — | depth 2, top 25 hosts, `-c 10 -p 5 -ct 30m` | depth 3, top 100 hosts |
| JS fetch | — | — | ≤ 400 files from Wayback, 4 parallel | ≤ 150 live files, 5 parallel, 0.2 s sleep | ≤ 400 live files |
| nuclei | — | `-tags exposure,takeover,misconfig,panel`, severity medium+ | — | + `cve,token,config`, medium+ | all tags, low+ |
| nuclei (all modes) | `-etags dos,fuzz,intrusive,bruteforce,default-login -c 20 -bs 20 -mhe 10 -timeout 10 -retries 1` | | | | |
| ffuf | — | — | — | — | top 100 hosts, rate = `r/2` (min 5), `-t 20 -maxtime 600` per host |
| Arjun | — | — | — | — | top 100 dynamic endpoints, `-t 5`, rate = `r` |
| gowitness | — | — | — | — | top 500 by score, `-t 6 -T 20` |
| Time-boxing | per-command `RAPID_BOX` (§9.4) | per-command `QUICK_BOX` (§9.4) | — | per-command `FAST_BOX` (§9.4) | — |

Compare research-D's bug-bounty-safe baselines: httpx `-t 25 -rl 20`; katana `-c 5 -p 5 -rl 10`; nuclei `-rl 20 -c 10 -bs 10 -mhe 10`; ffuf `-rate 10..20 -t 10`; Arjun `-t 2` at 5 rps; gowitness `-t 4 --delay 3`. `recon.sh` sits at or slightly above those. **On a strict program pass `-r 10`**, which gives ffuf 5 rps.

⚑ `-r` is a per-process cap, not a global budget. Stages run one after another, so normally only one tool is active. Several things are not governed by `-r` at all:
- The JS downloader runs `r/5` parallel `curl`s (1–5) with a 0.2 s sleep each — roughly ≤ r rps.
- subzy (`--concurrency 10`) and tlsx (`-c 50`) have no rps cap; the refeed dnsx uses `-rl 100` (DNS to public resolvers).
- puredns runs with `-l $DNS_QPS` (`--dns-qps`, default 2000 qps to public resolvers; trusted re-validation keeps puredns' own 500 qps default).

Edit those lines if the program is sensitive.

⚑ httpx sends a random User-Agent by default. If the program mandates a UA, pass `-H 'User-Agent: …'` through `recon.sh -H`. When running httpx by hand, also add `-random-agent=false`.

### 7.2 Identification headers (program-specific, no platform-wide standard)

- **HackerOne:** the docs give `X-HackerOne-Research: ‹h1-username›` as the example header. H1 also offers per-hacker forwarding emails and Gateway VPN egress IPs, and some programs require them ([H1 traffic identification](https://docs.hackerone.com/en/articles/8369822-traffic-identification)).
- **Bugcrowd:** each program sets its own format. Arrow Electronics wants `X-Bug-Bounty: Bugcrowd-‹user›` ([update](https://bugcrowd.com/arrow-electronics-vdp/updates/d5e0023f-780e-4930-8197-77bee3469316)). FIS wants `X-Bug-Bounty: ‹user›` and **pays 75 % if it is missing** ([update](https://bugcrowd.com/fis/updates/dc67dbad-035e-41c0-ac5a-34dd59201503)). `X-Bugcrowd-Ninja: ‹user›` is also seen in the wild.
- **Intigriti:** "some programs demand that you set a custom header or user agent on every single request". Skipping it risks **suspension** ([Intigriti KB](https://kb.intigriti.com/en/articles/5412984-understanding-testing-requirements)).
- Generic headers like `X-Bug-Hunter: true` buy no leniency. Defenders are told not to trust them ([SANS ISC](https://isc.sans.edu/diary/32436)).
- In Burp, add the header with Proxy → Match & Replace so manual traffic carries it too.

`recon.sh -H 'Name: value'` is repeatable and reaches httpx (probe, jackpot, refeed, source maps), katana, nuclei (main scan), ffuf, Arjun (`--headers`), the JS `curl` fetcher and gowitness (`--chrome-header`). `run.meta` records the headers used, which is useful evidence if traffic is ever questioned.

### 7.3 Where to scan from

▸ **Scan from one static, known IP ★.** Use a VPS the program can allowlist and that you can name in a report, or H1 Gateway when the program requires it. Never scan from home: your residential IP gets blocklisted, and abuse reports land on your ISP account ([Miessler, Mechanizing the Methodology](https://danielmiessler.com/blog/mechanizing-the-methodology)). Heavy DNS brute force wants VPS bandwidth anyway.

▸ **Match egress to the target.** Haddix's 2024 advice ([CTBB Ep.63](https://www.criticalthinkingpodcast.io/episode-63-jhaddix-returns/)):
- Some targets block cloud and VPS ranges. Run low-thread httpx from a residential or geo-local egress there.
- Use a geo-local VPS or SOCKS proxy for region-locked ccTLD apps.
- API-Gateway IP rotation (Fireprox) is now widely blocklisted.

⚑ **Distributed fleets** (Ax/Axiom, Fleex, ShadowClone) are **only for programs that explicitly allow distributed scanning.** Spreading load across IPs to stay under a per-IP rate limit is rate-limit evasion. Most briefs forbid it, and it breaks the "one identifiable source" rule above. reconFTW's `-v` defaults to a 10-node fleet, so turn that off for bug bounty.

⚑ Don't upload target data to third-party dashboards or LLMs unless the program allows it. That covers httpx `-pd`, PDCP uploads, `nuclei -ai` (sends the prompt and target context to PD cloud) and hosted LLM APIs. Prefer local models (Ollama) for target data.

---

## 8. Deprecated → current

Stop writing the left column. Based on research-D §8 [V], with two rows corrected against current source.

| Old (don't use) | Current |
|---|---|
| `amass intel -org X` / `amass intel -asn` | **Removed in v5.** Use `asnmap -org`, `amass enum` with the engine, or BBOT |
| `amass enum -passive -d x -o out.txt` | `amass enum -d x` (passive is the default), then `amass subs -names -d x`; `-oA prefix` |
| `amass db -names -d x` / `amass viz -d3` (v3) | `amass subs -d x -names`; `amass viz -d3 -d x` |
| `gowitness file -f urls.txt` / `gowitness single URL` / `--destination` / `gowitness server` | `gowitness scan file -f urls.txt --write-db`; `gowitness scan single --url URL`; `-s/--screenshot-path`; `gowitness report server` |
| `bbot -t x -s` (silent) | `bbot -t x -S` (`-s` is now `--seeds`) |
| `bbot --allow-deadly`, `--whitelist`, `-f aggressive/deadly` | removed; scope = `-t`; flags are `safe/loud/invasive` |
| `bbot -p web-basic` / `web-thorough` / `dirbust-light` / `dirbust-heavy` / `nuclei-intense` / `spider-intense` / `baddns-intense` / `lightfuzz-medium` / `lightfuzz-superheavy` | `web` / `web-heavy` / `webbrute` / `webbrute-heavy` / `nuclei-heavy` / `spider-heavy` / `baddns-heavy` / `lightfuzz` / `lightfuzz-max` |
| `bbot -m httpx` / `-m ffuf` / `-m vhost` / `-om http` / `-m wappalyzer` / `-m smuggler` / `-m wpscan` | `-m http` / `-m webbrute` / `-m virtualhost` / `-om webhook` / (removed) / (removed) / (removed) |
| BBOT `-c web.httpx_timeout=20`, `web.ssl_verify` | `web.http_timeout`, `web.ssl_verify_target` |
| BBOT parsing `VULNERABILITY` events / `data` on URL events | `FINDING` with `data_json.severity` and `confidence`; URL data is in `data_json` |
| `nuclei -fuzz` | `nuclei -dast` |
| `nuclei -rlm N` | `-rl` (per second) |
| `nuclei -tags exposures` | `-tags exposure` (or `-t http/exposures/`) |
| Unsigned custom JS/code templates | `nuclei -sign -t tpl.yaml` (JS signing required since 3.11.0) |
| `httpx -fep` | `httpx -fpt ‹types›` (with `-kb`) |
| `pip install httpx` and expecting PD httpx | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` or `pdtm` (Kali: `httpx-toolkit`) |
| `naabu -Pn` | host discovery is off by default; `-wn` enables it · ⚑ naabu is not used by recon.sh (port scanning excluded by policy) |
| `subfinder -s facebook` | source removed (Meta API discontinued) |
| Censys `API_ID:SECRET` (legacy search.censys.io v2) | Censys Platform PAT + Org ID (`TOKEN:ORG_ID` in uncover); `POST /v3/global/search/query` |
| `chaos -key` with `CHAOS_KEY` env | `PDCP_API_KEY` (or `-key` = PDCP key) |
| `trufflehog … --only-verified` | `--results=verified` (or `verified,unknown`) |
| `gitleaks detect` / `gitleaks protect` | `gitleaks git` / `gitleaks dir` / `gitleaks stdin`; consider **betterleaks** |
| `shuffledns -d x -list l -r r` (no mode) | add `-mode resolve\|bruteforce\|filter` |
| `puredns resolve x -w out` | *Still valid*: `-w` is the short form of `--write` (research-D listed it as removed; local `--help` shows `-w, --write`). Prefer `--write` in docs for clarity |
| `arjun --ratelimit` (wiki / older docs) | `--rate-limit` in current source; `recon.sh` auto-detects. *Correction: research-D had this row reversed* |
| `katana -headless` only for JS | `-hl` hybrid + `-xhr`; `-jc`/`-jsl` for static JS parsing |
| Relying solely on crt.sh | crt.sh + certspotter + shodanct + ip.thc.org + Chaos + kaeferjaeger SNI |
| kiterunner as the main API discovery tool | unmaintained; use ffuf/feroxbuster with Assetnote API wordlists, katana `-xhr`, OpenAPI discovery |
| reconFTW `-v` "axiom" | now the "Ax framework" (same flag) |
| Sourcegraph for long-tail public repos | GitHub code search UI / `gh search code`, grep.app (Vercel; MCP) |
| Supabase key regex only for `eyJ…anon` | also `sb_publishable_[A-Za-z0-9_-]+` and `sb_secret_[A-Za-z0-9_-]+` (the `recon.sh` JS regex sweep covers both) |

Also dead as primary data sources: Rapid7 Sonar FDNS dumps, bufferover.run, Spyse, ThreatCrowd, gospider (use katana), httprobe (use httpx), altdns (use alterx, gotator or regulator).

---

## 9. `recon.sh` reference

`scripts/recon.sh` is a five-mode orchestrator: `rapid`, `quick`, `passive`, `fast`, `active`.
- **No mode scans ports.** HTTP probing uses the default web ports (80/443) only, and the TLS pivot uses `-p 443` (owner policy; `04 §3`).
- Every list that touches a target passes through `scope.py` first.
- Every stage is resumable.
- Every command is logged.
- It ends by running `triage.py` to produce `report.md` and the `targets/` buckets (see `08`).

### 9.1 Synopsis and flags

```bash
recon.sh -m rapid|quick|passive|fast|active -d example.com [options]
```

| Flag | Meaning | Default / notes |
|---|---|---|
| `-m MODE` | `rapid`, `quick`, `passive`, `fast`, `active` | required |
| `-d DOMAIN` | root domain; repeatable | at least one `-d` or `-l` |
| `-l FILE` | file of root domains (`#` comments and blank lines ignored) | appended to `-d` |
| `-s SCOPE` | scope rules file (syntax in §9.5) | **required for quick (with probe), fast and active**; rapid, passive and `quick --no-probe` auto-generate `.‹root›` rules |
| `-x OUTSCOPE` | out-of-scope rules; every line is an exclusion, `!` optional | — |
| `-O ORG` | org name for `asnmap -org` (passive/active `org` stage) and dorks | CIDRs are saved only, **never scanned** unless they are in `-s` |
| `-o DIR` | output dir | `./recon-‹first-domain›-‹mode›-‹YYYYmmdd-HHMM›` |
| `-r RPS` | max requests/sec per tool | rapid 30 (irrelevant: pure passive), quick 20, fast 30, active 20, passive 10 |
| `-H 'Name: val'` | header on all HTTP tools; repeatable | see §7.2 for what it reaches |
| `-w FILE` | DNS brute wordlist | fast: SecLists top-1M-20000; active: `~/.config/recon/best-dns-wordlist.txt` (auto-download) → SecLists 110k fallback |
| `-c FILE` | content-discovery wordlist | SecLists `raft-medium-directories.txt` |
| `-R FILE` / `-T FILE` | resolvers / trusted resolvers | `~/.config/recon/resolvers.txt` (refreshed after 3 days) / `resolvers-trusted.txt` |
| `-n N` | cap hosts for the crawl / content / param stages | fast 25, active 100 |
| `--deep` | active mode extras (the `perms` stage honors it in fast mode too) | runs permutations even above 1,500 resolved names and adds a gotator second-order permutation round. It no longer means a full-port scan: no mode scans ports |
| `--no-probe` | quick: stay fully passive (no httpx/jackpot/nuclei; runs `takeover_passive`) | — |
| `--resolve` | rapid: add DNS-only validation via public resolvers + the dangling-CNAME signal (runs `resolve` → `takeover_passive`) | off; adds ~2–3 min |
| `--strict` | skip DNS resolution entirely (`all.txt` is copied to `resolved.txt`) and skip BBOT (its core resolves DNS) → true L0 | intended for passive |
| `--dns-qps N` | cap puredns queries/sec to public resolvers (default 2000; 0 = unlimited) | all modes with DNS |
| `--sni` | download and grep the kaeferjaeger cloud SNI dumps (GBs, cached 7 days in `~/.config/recon/sni/`) | passive/active |
| `--prev DIR` | diff against a previous run dir → `new/subs.txt`, `new/live.txt` | — |
| `--notify` | send the `new/` diff through `notify -bulk` | needs `--prev` and a notify provider config |
| `--dry-run` | print every command, execute nothing | no `.done` markers written |
| `--yes` | skip the "Type YES" authorization prompt (quick-with-probe, fast, active) | needed for cron |
| `-h`, `--help` | usage | — |

`THREADS` is fixed at 25 (httpx `-t`). It has no flag; edit the script to change it.

### 9.2 Stages

| Stage | Modes | What it does | Main outputs |
|---|---|---|---|
| `org` | passive, active | `asnmap -org "$ORG"` (needs `PDCP_API_KEY`) | `osint/org-cidrs.txt` |
| `subs_passive` | all | Every source runs **in parallel** (wall time ≈ the slowest source). subfinder `-all` (rapid: no `-all`, `-max-time 1`), assetfinder, findomain, crt.sh JSON, Cert Spotter, ip.thc.org (2 s sleep per domain), Chaos (if key), github-subdomains (if `GITHUB_TOKEN`). Passive/active add `subfinder -recursive`, amass (version-aware, `-timeout 25`) and BBOT `subdomain-enum -rf passive`. Then merge → scope | `subs/*.txt`, `subs/all.raw`, **`subs/all.txt`** |
| `archive` | all | rapid/quick/fast: gau `--providers wayback,otx,urlscan --timeout 30` + waybackurls in parallel; passive/active: gau (all providers) + waymore `-xvt`. Then → scope → `uro`; archive-only hostnames are folded back into `subs/all.txt` | `urls/archive.txt`, `subs/from-archive.txt` |
| `sni` | passive, active (`--sni`) | grep the cloud SNI dumps for the roots | `osint/sni-hits.txt`, `subs/from-sni.txt` |
| `resolve` | quick, passive, fast, active; rapid with `--resolve` | puredns resolve (`--wildcard-tests 30`, trusted re-validation), or dnsx fallback; dnsx A/AAAA/CNAME JSON. Dangling CNAMEs: massdns CNAME sweep over **all** names → `dns/cnames-all.txt` (fallback without massdns: dnsx on the first 20k names) → dnsx `-rcode nxdomain` on the unique CNAME targets → `dns/cname-targets-nx.txt` → `dns/nxdomain-cname.txt` (`host -> target [CNAME target NXDOMAIN]`) | `subs/resolved.txt`, `subs/wildcards.txt`, `dns/records.json`, `dns/ips.txt`, `dns/cnames.txt`, `dns/cnames-all.txt`, `dns/cname-targets-nx.txt`, `dns/nxdomain-cname.txt` |
| `brute` | fast, active | `puredns bruteforce ‹wordlist› -d roots.txt` → scope → appended to `resolved.txt` | `subs/brute.txt` |
| `perms` | fast, active | alterx `-enrich` → puredns. **Skipped above 1,500 resolved names** unless `--deep`; `-limit 200000` above 500 names or in fast mode. Active adds subwiz (`-n 2000`) if installed; `--deep` adds gotator | `subs/perms.txt`, `subs/perms-ai.txt`, `subs/perms2.txt` |
| `recursive` | active | puredns 5k-word brute under the 10 busiest non-wildcard parent zones (≥3 resolved children) | `subs/recursive-parents.txt`, `subs/recursive.txt` |
| `tls_pivot` | fast, active | tlsx SAN/CN on in-scope IPs (or hostnames) on port 443 only (`-p 443`) → new in-scope names | `dns/tls-names.txt`, `subs/from-tls.txt` |
| `takeover_passive` | passive, quick `--no-probe`, rapid `--resolve` | grep `dns/cnames-all.txt` for 40+ takeover-prone providers + dangling NXDOMAIN CNAMEs (no HTTP) | `vulns/cname-3rdparty.txt`, `vulns/takeover.txt` |
| `probe` | quick (unless `--no-probe`), fast, active | httpx JSON (status, title, tech, server, IP, CNAME, CDN, favicon, mmh3 body hash, location, length, content type), `-fr`; default web ports 80/443 only (no port scanning); active stores responses | `live/httpx.json`, `live/urls.txt`, `live/summary.tsv`, `live/responses/` (active) |
| `jackpot` | quick (with probe), fast, active | `httpx -path scripts/data/jackpot-paths.txt -mc 200,401,403` × every live URL (401/403 kept and tagged as auth-protected leads) → `jackpot_filter.py` drops root-hash clones, ≥3-paths-same-hash catch-alls and HTML-served data paths | `vulns/jackpot.raw.json`, **`vulns/jackpot.txt`** |
| `takeover` | fast, active | subzy on `subs/resolved.txt` + `nuclei -tags takeover` on `subs/all.txt` (DNS templates need unresolved names) + dangling CNAMEs | `vulns/takeover.txt`, `vulns/takeover-nuclei.jsonl` |
| `crawl` | fast, active | `triage.py` pre-ranks → top `-n` seeds → katana `-jc`, depth 2 (fast) or 3 + `-kf all` (active), `-ct 30m` | `urls/crawl-seeds.txt`, `urls/katana.txt` |
| `crawl_headless` | active | katana `-hl -xhr -d 3 -jc` on the top-15 crawl seeds, `-ct 10m`, rate r/2 (needs Chrome) | `urls/katana-headless.txt` |
| `urls` | all | merge archive + crawl → scope; extract `.js`/`.mjs` | `urls/all.txt`, `js/js-urls.txt` |
| `js` | passive, fast, active | download JS (Wayback `id_` in passive, live elsewhere); source-map probe (`-ms sourcesContent`, live modes only); jsluice URLs/secrets; trufflehog `--no-verification`; regex sweep (AWS `AKIA/ASIA`, `AIza`, Slack, `ghp_`/`github_pat_`, `glpat-`, Stripe `sk_live_/rk_live_`, SendGrid, `sk-`/`sk-proj-`/`sk-ant-`, private keys, Supabase `sb_secret_/sb_publishable_` + project URLs, Firebase, S3/Azure Blob/GCS) | `js/files/`, `js/index.txt` (hash → URL), `js/endpoints.txt`, `js/sourcemaps.txt`, `js/secrets.{jsluice,trufflehog,regex}`, **`js/secrets.txt`** |
| `refeed` | fast, active | hostnames first seen in crawl/JS → scope → dnsx → httpx, appended to `live/httpx.json` | `subs/refeed.txt`, `subs/refeed.resolved.txt` |
| `params` | active | Arjun on the top `-n` dynamic endpoints (`/api`, `/v1`, `/search`, `/user`, `/admin` …) | `params/seeds.txt`, `params/arjun.txt` |
| `content` | active | ffuf `-ac -mc all -fc 404,429` on the top min(`-n`, 30) hosts, rate `r/2`, 600 s max each (≤ 5 h worst case) | `content/*.json`, `content/hits.txt` |
| `nuclei` | quick (with probe), fast, active | template scan; tag set per mode (§7.1) | `vulns/nuclei.jsonl` |
| `shots` | active | gowitness v3 on the top 500 scored URLs | `shots/png/`, `shots/gowitness.sqlite3` |
| `dorks` | all | `dorks.py` → Google/GitHub/Shodan/Censys/FOFA/urlscan query pack (zero target traffic) | `osint/dorks.md` |
| `diff` | all (with `--prev`) | `comm` vs the previous run's `subs/all.txt` and `live/urls.txt`; optional notify | `new/subs.txt`, `new/live.txt` |
| *(triage)* | all, always | `triage.py ‹out› --top 40`. Not a stage, so it re-runs every time | `report.md`, `targets/priority.txt`, `targets/‹bucket›.txt`, `targets/params-wordlist.txt` |

Mode pipelines, in order:

```text
rapid   : subs_passive → archive → [--resolve: resolve → takeover_passive] → urls → dorks → diff → triage
quick   : subs_passive → archive → resolve → [--no-probe: takeover_passive | probe → jackpot → nuclei] → urls → dorks → diff → triage
passive : org → subs_passive → archive → sni → resolve → takeover_passive → urls → js → dorks → diff → triage
fast    : subs_passive → resolve → brute → perms → tls_pivot → probe → jackpot → takeover → archive → crawl → urls → js → refeed → nuclei → dorks → diff → triage
active  : org → subs_passive → archive → sni → resolve → brute → perms → recursive → tls_pivot → probe → jackpot → takeover → crawl → crawl_headless → urls → js → refeed → params → content → nuclei → shots → dorks → diff → triage
```

### 9.3 Output layout

```text
recon-‹domain›-‹mode›-‹YYYYmmdd-HHMM›/
├── roots.txt  scope.txt  [scope.auto.txt]  run.meta  report.md
├── recon.log  commands.log  errors.log  scope-rejected.txt
├── .done/‹stage›                       # resume markers
├── subs/      subfinder.txt assetfinder.txt findomain.txt crtsh.txt certspotter.txt thc.txt
│              subfinder-rec.txt chaos.txt github-‹d›.txt amass.raw amass.txt bbot.txt
│              from-archive.txt from-tls.txt from-sni.txt  all.raw  all.txt  resolved.txt wildcards.txt
│              brute.txt perms.txt perms-ai.txt subwiz.raw perms2.txt refeed.txt refeed.resolved.txt
├── dns/       records.json ips.txt ips.inscope.txt cnames.txt cname.massdns cnames-all.txt cname-targets-nx.txt
│              nxdomain-cname.txt tls-names.txt tls-names.clean
├── live/      probe-in.txt httpx.json urls.txt summary.tsv [responses/]
├── urls/      gau.txt wayback.txt waymore.txt archive.raw archive.txt crawl-seeds.txt katana.txt all.txt
├── js/        js-urls.txt js-fetch.txt files/ index.txt endpoints.txt sourcemaps.txt
│              secrets.jsluice secrets.trufflehog secrets.regex secrets.txt
├── params/    seeds.txt arjun.txt
├── content/   seeds.txt ‹host›.json hits.txt
├── vulns/     nuclei.jsonl jackpot.raw.json jackpot.txt takeover.txt takeover-nuclei.jsonl cname-3rdparty.txt
├── shots/     in.txt png/ gowitness.sqlite3
├── targets/   priority.txt ‹bucket›.txt params-wordlist.txt   (written by triage.py)
├── osint/     dorks.md org-cidrs.txt sni-hits.txt bbot/
└── new/       subs.txt live.txt                                 (only with --prev)
```

Log files:
- **`recon.log`:** timestamped stage log.
- **`commands.log`:** every command exactly as executed. It is appended, never truncated.
- **`errors.log`:** the stderr of every command.
- **`run.meta`:** mode, start/finish time, rate and headers.
- **`scope-rejected.txt`:** every line the scope gate dropped. This is your audit trail.

### 9.4 Resume, re-run, dry-run, time-boxes

▸ **Resume.** Each finished stage touches `.done/‹stage›`, and a re-run skips it. Because the default directory name includes the minute, **resume by passing the same `-o`**:

```bash
S=~/skills/recon/scripts
$S/recon.sh -m active -d example.com -s scope.txt -o recon-example.com-active-20261205-2210 --yes   # continue
rm recon-example.com-active-20261205-2210/.done/nuclei                                                # redo one stage
$S/recon.sh -m active -d example.com -s scope.txt -o recon-example.com-active-20261205-2210 --yes
```

⚑ `run()` never aborts the pipeline, but any failed or timed-out command flags its stage: the stage keeps its partial output and is **not** marked done, so a resume (same `-o`) re-runs it. The script prints the exact `-o` to resume with at start-up. Benign failures (e.g. a tool finding nothing) can also trigger a re-run; check `errors.log`.
⚑ Markers are keyed by stage name only. A rapid or quick run's `subs_passive` (no amass, BBOT or recursive subfinder; rapid also drops `-all`) would make a later active run *in the same dir* skip the deeper passive sweep. Keep one directory per mode, which the default naming already does.
⚑ Fast mode crawls at depth 2 **without** `-kf` (katana needs depth ≥ 3 for known-file crawling); robots.txt/sitemap.xml are still fetched by the jackpot sweep.
⚑ `diff` is a stage too. To diff the same run against a different `--prev`, delete `.done/diff`.
⚑ `triage.py` always re-runs, so `report.md` always reflects the files currently on disk. You can also run it alone: `python3 scripts/triage.py ‹out› --top 60`.

▸ **Dry-run.**
```bash
$S/recon.sh -m active -d example.com -s scope.txt -r 10 -H 'X-HackerOne-Research: ‹user›' --dry-run
less recon-example.com-active-*/commands.log
```
A dry run prints every command as `DRY:`, logs it to `commands.log`, skips the authorization prompt and writes no `.done` markers, so a real run afterwards starts clean. It still creates the directory tree, and it runs a few local probes (`amass -version`, `arjun -h`).

▸ **Per-mode time-boxes (rapid, quick, fast).** In these modes every command runs under `timeout -k 10 ‹box›`. Passive and active modes have no boxes; stages without a box (`urls`, `dorks`, `diff`) are local and fast.

`RAPID_BOX` — pure passive, verified live at about 129 s:

| Stage | Box (s) |
|---|---|
| subs_passive | 100 |
| archive | 90 |
| resolve (`--resolve` only) | 200 |
| takeover_passive (`--resolve` only) | 30 |

`QUICK_BOX`:

| Stage | Box (s) | Stage | Box (s) |
|---|---|---|---|
| subs_passive | 240 | jackpot | 120 |
| archive | 120 | nuclei | 240 |
| resolve | 180 | takeover_passive (`--no-probe` only) | 60 |
| probe | 180 | | |

`FAST_BOX` (no `ports` stage):

| Stage | Box (s) | Stage | Box (s) |
|---|---|---|---|
| subs_passive | 300 | takeover | 120 |
| resolve | 180 | archive | 180 |
| brute | 300 | crawl | 420 |
| perms | 180 | refeed | 180 |
| tls_pivot | 120 | js | 300 |
| probe | 300 | nuclei | 720 |
| jackpot | 180 | | |

Fast boxes sum to 3,480 s (inside the 60-minute fast budget). Quick boxes sum to 1,080 s with probe and 600 s with `--no-probe`. Rapid boxes sum to 190 s, or 420 s with `--resolve`.

⚑ The box applies **per command**, not per stage. Passive sources run in parallel, each under its own box, so `subs_passive` takes about one box of wall time. A sequential stage with several commands (`resolve`, `js`) can take several boxes. A timed-out command leaves partial output and the stage is left un-done, so a resume re-runs it, with the same box again. Finish long jobs by hand or in an active run.

### 9.5 Scope file (`scope.py`)

```text
example.com            # exact host
*.example.com          # any subdomain, NOT the apex
.example.com           # apex AND any subdomain
203.0.113.0/24         # CIDR (IPv4/IPv6) or single IP
re:^api[0-9]*\.example\.com$
!admin.example.com     # exclusion (any form above)
```

```bash
python3 scripts/scope.py -s scope.txt --check https://dev.example.com/x   # prints IN/OUT, exit 0 = in scope
cat hosts.txt | python3 scripts/scope.py -s scope.txt -x oos.txt --rejected rej.txt > ok.txt
```

⚑ `*.example.com` excludes the apex. Programs often list the apex separately, so add a `example.com` line or use `.example.com`.
⚑ With no in-scope rules, `scope.py` refuses to pass anything (exit 2), and the pipeline produces empty files rather than scanning blind.
⚑ Scope rules are about **hostnames**. A CNAME into a third-party SaaS (Zendesk, Shopify, S3) is in your list because of the hostname, but the backing service may be explicitly out of scope. Re-check before any active test (`08` §I).
⚑ The `sni` stage merges `subs/from-sni.txt` into `subs/all.txt` (scope-filtered) before `resolve`, so SNI-derived names flow through resolve → probe in the same run. The matching cloud IPs in `osint/sni-hits.txt` are leads for origin discovery — only touch them if they are in scope.

### 9.6 Typical invocations

```bash
S=~/skills/recon/scripts
# 0. very fast pure-passive first look (~2–3 min; no scope file, no prompt); add --resolve for DNS validation
$S/recon.sh -m rapid -d example.com
# 1. zero-traffic first look (third-party data only, no DNS)
$S/recon.sh -m passive -d example.com -O "Example Inc" --strict
# 2. quick look with probe, program cap 10 rps, H1 header, explicit exclusions
$S/recon.sh -m quick -d example.com -s scope.txt -x oos.txt -r 10 -H 'X-HackerOne-Research: ‹user›'
# 3. time-boxed broad pass over several roots
$S/recon.sh -m fast -l roots.txt -s scope.txt -r 20 -H 'X-Bug-Bounty: ‹user›' --yes
# 4. full active, deeper DNS, SNI datasets, custom lists
$S/recon.sh -m active -d example.com -s scope.txt --deep --sni -w ~/lists/n0kovo_subdomains.txt -c ~/lists/raft-small-words.txt
# 5. continuous: diff against yesterday and alert on new assets (see 08 §H)
$S/recon.sh -m quick -d example.com -s scope.txt --prev recon-example.com-quick-20261204-0617 --notify --yes
```
