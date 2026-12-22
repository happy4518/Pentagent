#!/usr/bin/env bash
# =============================================================================
#  recon.sh — four-mode web recon orchestrator (authorized targets only)
#
#    rapid    ~2–3 min    VERY FAST, PURE PASSIVE: parallel 3rd-party subdomain sources + archive URLs
#                         + dorks + triage (zero target traffic; --resolve adds DNS-only validation)
#    quick    ~10–15 min  passive subs + resolve + light probe + archive URLs + safe nuclei + triage
#    passive  ~1–3 h      FULL passive: zero HTTP/port traffic to the target
#    fast     ~45–60 min  fast ACTIVE: small brute/perms, TLS pivot, shallow crawl,
#                         high-signal nuclei, takeover
#    active   ~3–12 h     FULL ACTIVE: passive + brute + perms + recursion + TLS/SAN pivot
#                         + crawl + JS/secrets + content & param discovery + nuclei
#
#  NO PORT SCANNING in any mode: HTTP probing is limited to the default web ports (80/443).
#
#  Every stage that touches a target pipes its list through scope.py first.
#  Re-runnable: finished stages are skipped (delete <out>/.done/<stage> to redo).
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ------------------------------------------------------------------ defaults --
MODE=""; DOMAINS=(); DOMAIN_FILE=""; SCOPE=""; OUTSCOPE=""; OUT=""; ORG=""
RATE=""; HEADERS=(); DNS_WL=""; CONTENT_WL=""; RESOLVERS=""; TRUSTED=""
DRY=0; YES=0; NO_PROBE=0; RESOLVE=0; DEEP=0; STRICT=0; SNI=0; PREV=""; NOTIFY=0
THREADS=25; TOPN=""; DNS_QPS=2000

usage() { sed -n '2,15p' "$0"; cat <<'EOF'

Usage: recon.sh -m rapid|quick|passive|fast|active -d example.com [options]

Target:
  -d DOMAIN         root domain (repeatable)          -l FILE   file of root domains
  -s SCOPE          scope rules file (see scope.py).   REQUIRED for quick/fast/active
  -x OUTSCOPE       out-of-scope rules file             -O ORG    org name (ASN / dorks)
Output / control:
  -o DIR            output dir (default ./recon-<domain>-<mode>-<date>)
  -r RPS            max requests/sec per tool (default rapid 30, quick 20, fast 30, active 20) — SET FROM PROGRAM RULES
  -H 'Name: val'    extra header on all HTTP tools (repeatable) e.g. 'X-Bugcrowd-Ninja: you'
  -w FILE           DNS brute wordlist          -c FILE   content-discovery wordlist
  -R FILE           resolvers file              -T FILE   trusted resolvers file
  -n N              cap hosts for crawl/content/param stages (default fast 25, active 100)
  --dns-qps N       cap puredns public-resolver queries/sec (default 2000; 0 = unlimited)
  --deep            active: permutations even above 1500 names + gotator 2nd-order perms
  --no-probe        quick: stay 100% passive (no httpx)
  --resolve         rapid: add DNS-only validation (public resolvers) + dangling-CNAME signal (+~2–3 min)
  --strict          passive: do not even resolve DNS (pure 3rd-party data)
  --sni             passive/active: grep kaeferjaeger cloud SNI datasets (~GBs download)
  --prev DIR        diff against a previous run dir → new/ (+ notify if configured)
  --notify          send new-asset diff via projectdiscovery notify
  --dry-run         print every command, execute nothing
  --yes             skip the authorization prompt for active modes
EOF
  exit 1; }

while [[ $# -gt 0 ]]; do case "$1" in
  -m) MODE="$2"; shift 2;;            -d) DOMAINS+=("$2"); shift 2;;
  -l) DOMAIN_FILE="$2"; shift 2;;     -s) SCOPE="$2"; shift 2;;
  -x) OUTSCOPE="$2"; shift 2;;        -o) OUT="$2"; shift 2;;
  -O) ORG="$2"; shift 2;;             -r) RATE="$2"; shift 2;;
  -H) HEADERS+=("$2"); shift 2;;      -w) DNS_WL="$2"; shift 2;;
  -c) CONTENT_WL="$2"; shift 2;;      -R) RESOLVERS="$2"; shift 2;;
  -T) TRUSTED="$2"; shift 2;;         -n) TOPN="$2"; shift 2;;
  --deep) DEEP=1; shift;;             --resolve) RESOLVE=1; shift;;             --dns-qps) DNS_QPS="$2"; shift 2;;             --no-probe) NO_PROBE=1; shift;;
  --strict) STRICT=1; shift;;         --sni) SNI=1; shift;;
  --prev) PREV="$2"; shift 2;;        --notify) NOTIFY=1; shift;;
  --dry-run) DRY=1; shift;;           --yes) YES=1; shift;;
  -h|--help) usage;;                  *) echo "unknown arg: $1"; usage;;
esac; done

[[ -n "$DOMAIN_FILE" ]] && mapfile -t -O "${#DOMAINS[@]}" DOMAINS < <(grep -vE '^\s*(#|$)' "$DOMAIN_FILE")
[[ ${#DOMAINS[@]} -eq 0 || -z "$MODE" ]] && usage
case "$MODE" in rapid|quick|passive|fast|active) ;; *) echo "bad mode: $MODE"; usage;; esac

case "$MODE" in rapid) : "${RATE:=30}";; quick) : "${RATE:=20}";; fast) : "${RATE:=30}"; : "${TOPN:=25}";;
                active) : "${RATE:=20}"; : "${TOPN:=100}";; passive) : "${RATE:=10}";; esac
: "${TOPN:=25}"

# --------------------------------------------------------------- utilities --
C0=$'\e[0m'; CB=$'\e[1;34m'; CG=$'\e[1;32m'; CY=$'\e[1;33m'; CR=$'\e[1;31m'
log()  { printf '%s[%(%H:%M:%S)T]%s %s\n' "$CB" -1 "$C0" "$*" | tee -a "$OUT/recon.log" >&2; }
ok()   { printf '%s[+]%s %s\n' "$CG" "$C0" "$*" | tee -a "$OUT/recon.log" >&2; }
warn() { printf '%s[!]%s %s\n' "$CY" "$C0" "$*" | tee -a "$OUT/recon.log" >&2; }
die()  { printf '%s[x]%s %s\n' "$CR" "$C0" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
cnt()  { [[ -f "$1" ]] && wc -l < "$1" | tr -d ' ' || echo 0; }
# run CMD... : log and execute (or just print in dry-run). Never aborts the pipeline.
TBOX=0       # per-command time-box in seconds (0 = none); set per stage in fast mode
STAGE_ERR=0  # set when any command in the current stage fails → stage is NOT marked done
run()  { echo "\$ $*" >> "$OUT/commands.log"; if (( DRY )); then echo "  DRY: $*" >&2; return 0; fi
         if (( TBOX > 0 )); then timeout -k 10 "$TBOX" bash -c "$*" 2>>"$OUT/errors.log"
         else bash -c "$*" 2>>"$OUT/errors.log"; fi || { STAGE_ERR=1; warn "stage cmd failed/timed out (see errors.log): ${1:0:60}"; }; }
# stage NAME FUNC : skip if already done, time it, mark done
# fast-mode time-boxes (seconds per command) — cut, don't stall
# per-mode time-boxes (seconds per command); boxes apply per command, so multi-command stages can exceed slightly
declare -A RAPID_BOX=([subs_passive]=100 [archive]=90 [resolve]=200 [takeover_passive]=30)
declare -A QUICK_BOX=([subs_passive]=240 [archive]=120 [resolve]=180 [probe]=180 [jackpot]=120 [nuclei]=240 [takeover_passive]=60)
declare -A FAST_BOX=([subs_passive]=300 [resolve]=180 [brute]=300 [perms]=180 [tls_pivot]=120
                     [probe]=300 [jackpot]=180 [takeover]=120 [archive]=180 [crawl]=420 [refeed]=180 [js]=300 [nuclei]=720)
stage() { local n="$1"; shift; if [[ -f "$OUT/.done/$n" ]]; then ok "skip $n (done)"; return; fi
          TBOX=0
          case "$MODE" in rapid) TBOX="${RAPID_BOX[$n]:-0}";; quick) TBOX="${QUICK_BOX[$n]:-0}";; fast) TBOX="${FAST_BOX[$n]:-0}";; esac
          local bx=""; (( TBOX > 0 )) && bx=" (box ${TBOX}s)"; log "▶ $n$bx"; local t=$SECONDS; STAGE_ERR=0; "$@"
          if (( DRY )); then :; elif (( STAGE_ERR )); then warn "$n had errors/timeouts — partial results kept; it will re-run on resume"
          else touch "$OUT/.done/$n"; fi; ok "✔ $n ($((SECONDS-t))s)"; }
inscope() { python3 "$HERE/scope.py" -s "$SCOPE" ${OUTSCOPE:+-x "$OUTSCOPE"} --rejected "$OUT/scope-rejected.txt"; }
merge() { local dst="$1"; shift; cat "$@" 2>/dev/null | tr 'A-Z' 'a-z' | sed -E 's/^\*\.//; s/\.$//' \
          | grep -E '^[a-z0-9_.-]+\.[a-z]{2,}$' | sort -u > "$dst.tmp"; mv "$dst.tmp" "$dst"; }

# header flags per tool
hdr() { local flag="$1" h out=""; for h in "${HEADERS[@]}"; do out+=" $flag $(printf %q "$h")"; done; echo "$out"; }

# ------------------------------------------------------------------- setup --
D0="${DOMAINS[0]}"
: "${OUT:=./recon-${D0}-${MODE}-$(date +%Y%m%d-%H%M)}"
OUT="$(realpath -m "$OUT")"
mkdir -p "$OUT"/{subs,dns,live,urls,js/files,params,content,vulns,shots,targets,osint,.done}
printf '%s\n' "${DOMAINS[@]}" | sort -u > "$OUT/roots.txt"

if [[ -z "$SCOPE" ]]; then
  if [[ "$MODE" =~ ^(passive|rapid)$ || ( "$MODE" == quick && $NO_PROBE -eq 1 ) ]]; then
    SCOPE="$OUT/scope.auto.txt"; sed 's/^/./' "$OUT/roots.txt" > "$SCOPE"
    warn "no -s given: auto-scope = roots + all subdomains ($SCOPE). Passive mode only."
  else die "mode '$MODE' sends traffic to the target: supply the program scope with -s scope.txt"; fi
fi
cp "$SCOPE" "$OUT/scope.txt" 2>/dev/null || true

if [[ "$MODE" =~ ^(fast|active)$ || ( "$MODE" == quick && $NO_PROBE -eq 0 ) ]] && (( ! YES && ! DRY )); then
  echo -e "${CY}This mode sends traffic to: $(paste -sd' ' "$OUT/roots.txt") (scope: $SCOPE, ${RATE} rps).${C0}"
  echo -e "${CY}Confirm you are AUTHORIZED (in-scope bug bounty / signed engagement / your own lab).${C0}"
  read -r -p "Type YES to continue: " ans; [[ "$ans" == "YES" ]] || die "aborted"
fi

# resolvers: provided → ~/.config/recon → download trickest lists
RCFG="$HOME/.config/recon"; mkdir -p "$RCFG"
if [[ -z "$RESOLVERS" ]]; then
  RESOLVERS="$RCFG/resolvers.txt"
  if [[ ! -s "$RESOLVERS" || -n "$(find "$RESOLVERS" -mtime +3 2>/dev/null)" ]]; then
    run "curl -fsSL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt -o '$RESOLVERS'"
  fi
fi
if [[ -z "$TRUSTED" ]]; then
  TRUSTED="$RCFG/resolvers-trusted.txt"
  [[ -s "$TRUSTED" ]] || run "curl -fsSL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt -o '$TRUSTED'"
fi
SECL=/usr/share/seclists
if [[ -z "$DNS_WL" ]]; then
  if [[ "$MODE" == fast ]]; then DNS_WL="$SECL/Discovery/DNS/subdomains-top1million-20000.txt"
  else DNS_WL="$RCFG/best-dns-wordlist.txt"
       [[ -s "$DNS_WL" ]] || { [[ "$MODE" == active ]] && run "curl -fsSL https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt -o '$DNS_WL'"; }
       [[ -s "$DNS_WL" ]] || (( DRY )) || DNS_WL="$SECL/Discovery/DNS/subdomains-top1million-110000.txt"; fi
fi
: "${CONTENT_WL:=$SECL/Discovery/Web-Content/raft-medium-directories.txt}"

log "mode=$MODE roots=$(paste -sd, "$OUT/roots.txt") out=$OUT rate=${RATE}rps dry=$DRY"
log "resume later with the same command plus: -o '$OUT'"
{ echo "mode=$MODE"; echo "started=$(date -Is)"; echo "rate=$RATE"; printf 'header=%s\n' "${HEADERS[@]}"; } > "$OUT/run.meta"

# =============================================================================
#  STAGES
# =============================================================================

# --- 1. passive subdomain enumeration (no target traffic) --------------------
s_subs_passive() {
  # every source runs in parallel (different 3rd-party providers) → wall time ≈ slowest source
  local R="$OUT/roots.txt" S="$OUT/subs" sfa="-all" sfmt=""
  [[ "$MODE" == rapid ]] && { sfa=""; sfmt="-max-time 1"; }
  have subfinder   && run "subfinder -dL '$R' $sfa $sfmt -silent -o '$S/subfinder.txt'" &
  have assetfinder && run "while read d; do assetfinder --subs-only \"\$d\"; done < '$R' > '$S/assetfinder.txt'" &
  have findomain   && run "findomain -f '$R' -q -u '$S/findomain.txt'" &
  # crt.sh (Postgres-backed JSON) + certspotter: CT logs are the #1 passive source
  run "while read d; do curl -fsS --retry 2 --max-time 90 \"https://crt.sh/?q=%25.\$d&output=json\" \
       | jq -r '.[].name_value' 2>/dev/null; done < '$R' | sed 's/\\*\\.//g' > '$S/crtsh.txt'" &
  run "while read d; do curl -fsS --max-time 60 \"https://api.certspotter.com/v1/issuances?domain=\$d&include_subdomains=true&expand=dns_names\" \
       | jq -r '.[].dns_names[]' 2>/dev/null; done < '$R' > '$S/certspotter.txt'" &
  # ip.thc.org: free 5.6B-record rDNS/subdomain dataset (no key; 0.5 req/s)
  run "while read d; do curl -fsS --max-time 90 \"https://ip.thc.org/api/v1/subdomains/download?domain=\$d&limit=50000&hide_header=true\"; sleep 2; \
       done < '$R' > '$S/thc.txt'" &
  if [[ -n "${PDCP_API_KEY:-${CHAOS_KEY:-}}" ]] && have chaos; then run "chaos -dL '$R' -silent -o '$S/chaos.txt'" & fi
  if [[ -n "${GITHUB_TOKEN:-}" ]] && have github-subdomains; then
    run "while read d; do github-subdomains -d \"\$d\" -t \"\$GITHUB_TOKEN\" -o '$S/github-'\"\$d\".txt; done < '$R'" & fi
  if [[ "$MODE" == passive || "$MODE" == active ]]; then
    have subfinder && run "subfinder -dL '$R' -all -recursive -silent -o '$S/subfinder-rec.txt'" &
    if have amass; then
      if amass -version 2>&1 | grep -qE '^v?[0-4]\.'; then          # v3/v4 syntax
        run "amass enum -passive -df '$R' -timeout 25 -silent -o '$S/amass.raw' && grep -oE '[a-zA-Z0-9_.-]+\\.[a-zA-Z]{2,}' '$S/amass.raw' > '$S/amass.txt'" &
      else                                                          # v5+: passive is default, results live in asset-db
        run "amass enum -df '$R' -timeout 25 -silent; while read d; do amass subs -names -d \"\$d\"; done < '$R' > '$S/amass.txt'" &
      fi
    fi
    # BBOT passive subdomain preset (very wide source coverage); its core resolves DNS → skipped in --strict
    have bbot && (( ! STRICT )) && run "bbot -t $(paste -sd' ' "$R") -p subdomain-enum -rf passive -om subdomains \
                       -o '$OUT/osint/bbot' -n passive -y --silent && cat '$OUT'/osint/bbot/passive/subdomains.txt > '$S/bbot.txt'" &
  fi
  wait
  merge "$S/all.raw" "$S"/*.txt
  inscope < "$S/all.raw" > "$S/all.txt"
  ok "passive subdomains: $(cnt "$S/all.txt") in scope (raw $(cnt "$S/all.raw"))"
}

# --- 2. archive URLs (wayback / commoncrawl / otx / urlscan) — no target traffic
s_archive() {
  local R="$OUT/roots.txt" U="$OUT/urls"
  local prov=""; [[ "$MODE" =~ ^(rapid|quick|fast)$ ]] && prov="--providers wayback,otx,urlscan --timeout 30"
  have gau && run "gau --subs --threads 5 $prov --blacklist png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,mp4 \
                   --o '$U/gau.txt' \$(paste -sd' ' '$R')" &
  if [[ "$MODE" =~ ^(rapid|quick|fast)$ ]]; then
    have waybackurls && run "cat '$R' | waybackurls > '$U/wayback.txt'" &
  else
    have waymore && run "waymore -i '$R' -mode U -oU '$U/waymore.txt' -xvt" &
  fi
  wait
  cat "$U"/{gau,wayback,waymore}.txt 2>/dev/null | inscope > "$U/archive.raw"
  if have uro; then run "uro -i '$U/archive.raw' -o '$U/archive.txt'"; else sort -u "$U/archive.raw" > "$U/archive.txt"; fi
  # archive-only hostnames are subdomain gold (decommissioned/internal names)
  have unfurl && run "unfurl -u domains < '$U/archive.raw' | python3 '$HERE/scope.py' -s '$SCOPE' > '$OUT/subs/from-archive.txt'"
  merge "$OUT/subs/all.raw" "$OUT/subs/all.raw" "$OUT/subs/from-archive.txt"
  inscope < "$OUT/subs/all.raw" > "$OUT/subs/all.txt"
  ok "archive URLs: $(cnt "$U/archive.txt")"
}

# --- 3. DNS resolution (+ record capture for takeover & IP pivots) -----------
s_resolve() {
  local S="$OUT/subs"
  if (( STRICT )); then warn "strict passive: skipping DNS resolution"; cp "$S/all.txt" "$S/resolved.txt"; return; fi
  if have puredns && have massdns && [[ -s "$RESOLVERS" ]]; then
    run "puredns resolve -l $DNS_QPS '$S/all.txt' -r '$RESOLVERS' ${TRUSTED:+--resolvers-trusted '$TRUSTED'} \
         --wildcard-tests 30 -q -w '$S/resolved.txt' --write-wildcards '$S/wildcards.txt'"
  else
    run "dnsx -l '$S/all.txt' -silent -r '$RESOLVERS' -o '$S/resolved.txt'"
  fi
  run "dnsx -l '$S/resolved.txt' -silent -a -aaaa -cname -resp -json -o '$OUT/dns/records.json'"
  run "jq -r 'select(.a) | .a[]' '$OUT/dns/records.json' | sort -u > '$OUT/dns/ips.txt'"
  run "jq -r 'select(.cname) | .host + \" \" + (.cname|join(\",\"))' '$OUT/dns/records.json' > '$OUT/dns/cnames.txt'"
  # dangling-CNAME candidates. Dangling names usually do NOT resolve, so sweep CNAMEs for ALL names
  # (massdns: seconds for 100k names), then NXDOMAIN-check only the unique CNAME targets.
  if have massdns && [[ -s "$RESOLVERS" ]]; then
    run "massdns -r '$RESOLVERS' -t CNAME -o S -q -w '$OUT/dns/cname.massdns' '$S/all.txt'"
    run "awk '\$2==\"CNAME\"{h=\$1; t=\$3; sub(/\\.\$/,\"\",h); sub(/\\.\$/,\"\",t); print tolower(h)\" \"tolower(t)}' '$OUT/dns/cname.massdns' | sort -u > '$OUT/dns/cnames-all.txt'"
  else
    run "head -n 20000 '$S/all.txt' | dnsx -silent -cname -resp-only -r '$RESOLVERS' -t 200 -json | jq -r 'select(.cname) | .host + \" \" + .cname[0]' > '$OUT/dns/cnames-all.txt'"
  fi
  run "cut -d' ' -f2 '$OUT/dns/cnames-all.txt' | sort -u | dnsx -silent -r '$RESOLVERS' -rcode nxdomain -t 100 -retry 2 | cut -d' ' -f1 > '$OUT/dns/cname-targets-nx.txt'"
  run "awk 'NR==FNR{nx[\$1]=1;next} (\$2 in nx){print \$1\" -> \"\$2\" [CNAME target NXDOMAIN]\"}' '$OUT/dns/cname-targets-nx.txt' '$OUT/dns/cnames-all.txt' > '$OUT/dns/nxdomain-cname.txt'"
  ok "resolved: $(cnt "$S/resolved.txt") | IPs: $(cnt "$OUT/dns/ips.txt")"
}

# --- 4. DNS brute force + permutations (active DNS, still no HTTP) ------------
s_brute() {
  local S="$OUT/subs"
  have puredns || { warn "puredns missing - skip brute"; return; }
  [[ -s "$DNS_WL" ]] || (( DRY )) || { warn "no DNS wordlist - skip brute"; return; }
  run "puredns bruteforce -l $DNS_QPS '$DNS_WL' -d '$OUT/roots.txt' -r '$RESOLVERS' ${TRUSTED:+--resolvers-trusted '$TRUSTED'} \
       --wildcard-tests 30 -q -w '$S/brute.txt'"
  cat "$S/brute.txt" 2>/dev/null | inscope >> "$S/resolved.txt"; sort -u -o "$S/resolved.txt" "$S/resolved.txt"
  ok "brute: +$(cnt "$S/brute.txt")"
}
s_perms() {
  local S="$OUT/subs" lim=""
  have alterx || { warn "alterx missing - skip perms"; return; }
  # size guards (reconFTW/Osmedeus practice): full ≤500 names, short ≤1500, skip above
  local n; n=$(cnt "$S/resolved.txt")
  if (( n > 1500 && ! DEEP )); then warn "perms skipped: $n resolved names > 1500 (use --deep to force)"; return; fi
  if (( n > 500 )) || [[ "$MODE" == fast ]]; then lim="-limit 200000"; fi
  run "alterx -l '$S/resolved.txt' -enrich -silent $lim | puredns resolve -l $DNS_QPS -r '$RESOLVERS' \
       ${TRUSTED:+--resolvers-trusted '$TRUSTED'} --wildcard-tests 30 -q -w '$S/perms.txt'"
  if have subwiz && [[ "$MODE" == active ]]; then                 # AI (transformer) subdomain prediction
    run "subwiz -i '$S/resolved.txt' -n 2000 -q -o '$S/subwiz.raw' && puredns resolve -l $DNS_QPS '$S/subwiz.raw' -r '$RESOLVERS' -q -w '$S/perms-ai.txt'"
  fi
  if (( DEEP )) && have gotator; then   # 2nd-order permutations on fresh finds only
    run "gotator -sub '$S/perms.txt' -perm <(cut -d. -f1 '$S/resolved.txt' | sort -u | head -300) -depth 1 -numbers 3 -mindup -adv -md -silent \
         | puredns resolve -l $DNS_QPS -r '$RESOLVERS' -q -w '$S/perms2.txt'"
  fi
  cat "$S"/perms*.txt 2>/dev/null | inscope >> "$S/resolved.txt"; sort -u -o "$S/resolved.txt" "$S/resolved.txt"
  ok "permutations: +$(cat "$S"/perms*.txt 2>/dev/null | wc -l)"
}

# --- 4b. recursive brute on the 10 busiest parent zones (env-recursive: *.dev., *.corp. …)
s_recursive() {
  have puredns || return
  local S="$OUT/subs" wl="$RCFG/recursive-5k.txt"
  [[ -s "$wl" ]] || head -n 5000 "$SECL/Discovery/DNS/subdomains-top1million-5000.txt" > "$wl" 2>/dev/null
  # parent = host minus first label; keep parents that are themselves below a root and not wildcard zones
  awk -F. 'NF>2{ $1=""; sub(/^\./,"",$0); gsub(/ /,".",$0); print substr($0,1) }' "$S/resolved.txt" \
    | sed 's/^\.//' | grep -vxF -f "$OUT/roots.txt" | sort | uniq -c | sort -rn | awk '$1>=3{print $2}' \
    | grep -vxF -f <(sed 's/^\*\.//' "$S/wildcards.txt" 2>/dev/null; echo '#none#') | head -n 10 | inscope > "$S/recursive-parents.txt"
  [[ -s "$S/recursive-parents.txt" ]] || { ok "recursive: no busy non-wildcard parents"; return; }
  run "puredns bruteforce -l $DNS_QPS '$wl' -d '$S/recursive-parents.txt' -r '$RESOLVERS' ${TRUSTED:+--resolvers-trusted '$TRUSTED'} \
       --wildcard-tests 30 -q -w '$S/recursive.txt'"
  cat "$S/recursive.txt" 2>/dev/null | inscope >> "$S/resolved.txt"; sort -u -o "$S/resolved.txt" "$S/resolved.txt"
  ok "recursive brute on $(cnt "$S/recursive-parents.txt") parents: +$(cnt "$S/recursive.txt")"
}

# --- 5. TLS SAN / CN pivot on discovered IPs (finds hosts DNS never showed) ---
s_tls_pivot() {
  have tlsx || return
  inscope < "$OUT/dns/ips.txt" > "$OUT/dns/ips.inscope.txt" 2>/dev/null
  local src="$OUT/subs/resolved.txt"; [[ -s "$OUT/dns/ips.inscope.txt" ]] && src="$OUT/dns/ips.inscope.txt"
  run "tlsx -l '$src' -san -cn -silent -resp-only -p 443 -c 50 -o '$OUT/dns/tls-names.txt'"
  merge "$OUT/dns/tls-names.clean" "$OUT/dns/tls-names.txt"
  inscope < "$OUT/dns/tls-names.clean" | sort -u | comm -23 - <(sort -u "$OUT/subs/resolved.txt") > "$OUT/subs/from-tls.txt"
  cat "$OUT/subs/from-tls.txt" >> "$OUT/subs/resolved.txt"; sort -u -o "$OUT/subs/resolved.txt" "$OUT/subs/resolved.txt"
  ok "TLS SAN pivot: +$(cnt "$OUT/subs/from-tls.txt") new hosts"
}

# --- 6. cloud SNI datasets (kaeferjaeger) — passive, big download -------------
s_sni() {
  (( SNI )) || return
  local dir="$RCFG/sni"; mkdir -p "$dir"
  for c in amazon digitalocean google microsoft oracle; do
    [[ -s "$dir/$c.txt" && -z "$(find "$dir/$c.txt" -mtime +7 2>/dev/null)" ]] || \
      run "curl -fsSL https://kaeferjaeger.gay/sni-ip-ranges/$c/ipv4_merged_sni.txt -o '$dir/$c.txt'"
  done
  local rx; rx=$(sed 's/\./\\./g' "$OUT/roots.txt" | paste -sd'|')
  run "grep -hiE '(\\[|\\.| )($rx)( |\\]|$)' '$dir'/*.txt > '$OUT/osint/sni-hits.txt'"
  run "grep -oE '[a-zA-Z0-9_.-]+' '$OUT/osint/sni-hits.txt' | python3 '$HERE/scope.py' -s '$SCOPE' | sort -u > '$OUT/subs/from-sni.txt'"
  merge "$OUT/subs/all.raw" "$OUT/subs/all.raw" "$OUT/subs/from-sni.txt"
  inscope < "$OUT/subs/all.raw" > "$OUT/subs/all.txt"
  ok "SNI hits: $(cnt "$OUT/osint/sni-hits.txt") (hosts + the cloud IPs serving them) → +$(cnt "$OUT/subs/from-sni.txt") names"
}

# --- 7. org expansion: ASN → CIDR (reference only unless CIDR is in scope) ----
s_org() {
  [[ -n "$ORG" ]] || return
  have asnmap && run "asnmap -org '$ORG' -silent > '$OUT/osint/org-cidrs.txt'"
  warn "org CIDRs saved to osint/org-cidrs.txt — NOT scanned unless they appear in your scope file"
}

# --- 9. HTTP probe + fingerprint ---------------------------------------------
s_probe() {
  local in="$OUT/live/probe-in.txt"
  inscope < "$OUT/subs/resolved.txt" | sort -u > "$in"     # default web ports only — no port scanning
  local extra=""
  [[ "$MODE" == active ]] && extra="-sr -srd '$OUT/live/responses'"            # store every response → offline grep hunting
  run "httpx -l '$in' -silent -json -o '$OUT/live/httpx.json' -sc -title -td -server -ip -cname -cdn \
       -favicon -hash mmh3 -location -cl -ct -rl $RATE -t $THREADS -timeout 10 -retries 1 -fr $extra $(hdr -H)"
  run "jq -r '.url' '$OUT/live/httpx.json' | sort -u > '$OUT/live/urls.txt'"
  run "jq -r '[.url, (.status_code|tostring), (.title//\"\"), ((.tech//[])|join(\";\"))] | @tsv' '$OUT/live/httpx.json' > '$OUT/live/summary.tsv'"
  ok "live web services: $(cnt "$OUT/live/urls.txt")"
}

# --- 10. crawl (JS-aware) -----------------------------------------------------
s_crawl() {
  have katana || return
  local depth=3; [[ "$MODE" == fast ]] && depth=2
  python3 "$HERE/triage.py" "$OUT" --top 1 >/dev/null 2>&1 || true   # produces targets/priority.txt
  local list="$OUT/targets/priority.txt"; [[ -s "$list" ]] || list="$OUT/live/urls.txt"
  head -n "$TOPN" "$list" | inscope > "$OUT/urls/crawl-seeds.txt"
  local kf=""; (( depth >= 3 )) && kf="-kf all"     # katana needs depth ≥3 for known-files
  run "katana -list '$OUT/urls/crawl-seeds.txt' -d $depth -jc $kf -silent -rl $RATE -c 10 -p 5 \
       -ef png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,mp4 -ct 30m $(hdr -H) -o '$OUT/urls/katana.txt'"
  ok "crawled URLs: $(cnt "$OUT/urls/katana.txt")"
}

# --- 10b. headless crawl (SPA / XHR endpoints) on the top-15 ranked hosts ---
s_crawl_headless() {
  have katana || return
  head -n 15 "$OUT/urls/crawl-seeds.txt" 2>/dev/null > "$OUT/urls/headless-seeds.txt"
  run "katana -list '$OUT/urls/headless-seeds.txt' -hl -xhr -d 3 -jc -silent -rl $(( RATE/2 > 1 ? RATE/2 : 1 )) -c 5 -p 3 \
       -ef png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,mp4 -ct 10m $(hdr -H) -o '$OUT/urls/katana-headless.txt'"
  ok "headless crawl URLs: $(cnt "$OUT/urls/katana-headless.txt")"
}

# --- 11. merge URLs ----------------------------------------------------------
s_urls() {
  cat "$OUT"/urls/{archive,katana,katana-headless}.txt 2>/dev/null | inscope | sort -u > "$OUT/urls/all.txt"
  grep -iE '\.(js|mjs)(\?|$)' "$OUT/urls/all.txt" | sort -u > "$OUT/js/js-urls.txt"
  ok "URLs total: $(cnt "$OUT/urls/all.txt") | JS: $(cnt "$OUT/js/js-urls.txt")"
}

# --- 12. JS mining: endpoints, secrets, source maps --------------------------
s_js() {
  local J="$OUT/js" max=400; [[ "$MODE" == fast || "$MODE" == quick ]] && max=150
  head -n "$max" "$J/js-urls.txt" > "$J/js-fetch.txt"
  if [[ "$MODE" == passive ]]; then
    # passive: pull archived copies from the Wayback Machine (raw 'id_' snapshots), never the live host
    run "cat '$J/js-fetch.txt' | xargs -P 4 -I{} sh -c 'f=\$(printf %s \"{}\" | md5sum | cut -c1-16); \
         curl -fsS --max-time 30 \"https://web.archive.org/web/2id_/{}\" -o \"$J/files/\$f.js\" && printf \"%s %s\\n\" \$f \"{}\" >> \"$J/index.txt\"'"
  else
    local hargs="" par=$(( RATE / 5 )); (( par < 1 )) && par=1; (( par > 5 )) && par=5
    for h in "${HEADERS[@]}"; do hargs+=" -H $(printf %q "$h")"; done
    run "cat '$J/js-fetch.txt' | xargs -P $par -I{} sh -c 'f=\$(printf %s \"{}\" | md5sum | cut -c1-16); \
         curl -fsSk --max-time 20 $hargs \"{}\" -o \"$J/files/\$f.js\" && printf \"%s %s\\n\" \$f \"{}\" >> \"$J/index.txt\"; sleep 0.2'"
    # source maps: any .js whose .map is served with sourcesContent = original source disclosure
    run "sed 's/\$/.map/' '$J/js-fetch.txt' | httpx -silent -mc 200 -ms sourcesContent -rl $RATE $(hdr -H) -o '$J/sourcemaps.txt'"
  fi
  if have jsluice; then
    run "find '$J/files' -name '*.js' -size +0 | xargs -r jsluice urls -c 4 2>/dev/null | jq -r '.url' | sort -u > '$J/endpoints.txt'"
    run "find '$J/files' -name '*.js' -size +0 | xargs -r jsluice secrets 2>/dev/null | jq -c '{kind, data}' > '$J/secrets.jsluice'"
  fi
  have trufflehog && run "trufflehog filesystem '$J/files' --no-verification --json 2>/dev/null \
       | jq -r '\"\\(.DetectorName) \\(.Raw[0:80]) \\(.SourceMetadata.Data.Filesystem.file)\"' > '$J/secrets.trufflehog'"
  # high-signal regex sweep (covers formats scanners lag on, e.g. Supabase sb_secret_/sb_publishable_)
  run "grep -rhoE 'AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sb_secret_[A-Za-z0-9_-]{20,}|sb_publishable_[A-Za-z0-9_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|hooks\\.slack\\.com/services/[A-Za-z0-9/]+|ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,}|glpat-[0-9A-Za-z_-]{20}|sk_live_[0-9A-Za-z]{20,}|rk_live_[0-9A-Za-z]{20,}|SG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43}|sk-(proj-|ant-)?[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|https://[a-z0-9-]+\\.supabase\\.co|https://[a-z0-9-]+\\.firebaseio\\.com|[a-z0-9.-]+\\.s3[.-][a-z0-9-]*\\.?amazonaws\\.com|[a-z0-9-]+\\.blob\\.core\\.windows\\.net|storage\\.googleapis\\.com/[a-z0-9._-]+' '$J/files' | sort | uniq -c | sort -rn > '$J/secrets.regex'"
  cat "$J"/secrets.{jsluice,trufflehog,regex} 2>/dev/null | sort -u > "$J/secrets.txt"
  # relative endpoints → absolute against their source host (for crawling / param mining later)
  ok "JS endpoints: $(cnt "$J/endpoints.txt") | secret candidates: $(cnt "$J/secrets.txt") | sourcemaps: $(cnt "$J/sourcemaps.txt")"
}

# --- 13. content discovery on top hosts --------------------------------------
s_content() {
  have ffuf || return
  [[ -s "$CONTENT_WL" ]] || (( DRY )) || { warn "no content wordlist"; return; }
  local cn=$(( TOPN < 30 ? TOPN : 30 ))   # content fuzzing is the slowest stage: cap at 30 hosts × 600 s
  head -n "$cn" "$OUT/targets/priority.txt" 2>/dev/null | inscope > "$OUT/content/seeds.txt"
  local per=$(( RATE > 10 ? RATE / 2 : 5 ))
  run "while read u; do n=\$(echo \"\$u\" | sed 's#[:/]\\+#_#g'); \
       ffuf -u \"\$u/FUZZ\" -w '$CONTENT_WL' -ac -mc all -fc 404,429 -rate $per -t 20 -maxtime 600 -s \
            $(hdr -H) -of json -o \"$OUT/content/\$n.json\" >/dev/null; done < '$OUT/content/seeds.txt'"
  run "cat '$OUT'/content/*.json 2>/dev/null | jq -r '.results[]? | \"\\(.status) \\(.length) \\(.url)\"' | sort -u > '$OUT/content/hits.txt'"
  ok "content hits: $(cnt "$OUT/content/hits.txt")"
}

# --- 14. parameter discovery on top dynamic endpoints ------------------------
s_params() {
  have arjun || return
  grep -viE '\.(js|css|png|jpe?g|gif|svg|ico|woff2?)(\?|$)' "$OUT/urls/all.txt" 2>/dev/null \
    | sed -E 's/\?.*//' | sort -u | grep -E '/(api|v[0-9]|search|user|account|admin|profile|order|export|report)' \
    | head -n "$TOPN" | inscope > "$OUT/params/seeds.txt"
  local hh=""; ((${#HEADERS[@]})) && hh="--headers $(printf %q "$(printf '%s\n' "${HEADERS[@]}")")"
  local rl="--ratelimit"; arjun -h 2>&1 | grep -q -- '--rate-limit' && rl="--rate-limit"   # renamed in newer Arjun
  run "arjun -i '$OUT/params/seeds.txt' -oT '$OUT/params/arjun.txt' -t 5 $rl $RATE --stable -q $hh"
  ok "arjun results: $(cnt "$OUT/params/arjun.txt")"
}

# --- 14b. jackpot sweep: few high-value paths × every live host (meg-style) ---
s_jackpot() {
  [[ -s "$OUT/live/urls.txt" ]] || (( DRY )) || return
  run "httpx -l '$OUT/live/urls.txt' -path '$HERE/data/jackpot-paths.txt' -mc 200,401,403 -silent -json -hash mmh3 -cl -ct \
       -rl $RATE -t $THREADS -timeout 10 $(hdr -H) -o '$OUT/vulns/jackpot.raw.json'"
  run "python3 '$HERE/jackpot_filter.py' '$OUT/vulns/jackpot.raw.json' '$OUT/live/httpx.json' > '$OUT/vulns/jackpot.txt'"
  ok "jackpot hits (catch-all filtered): $(cnt "$OUT/vulns/jackpot.txt")"
}

# --- 14c. re-feed: hostnames first seen in crawl/JS/TLS go back through scope → resolve → probe
s_refeed() {
  have unfurl || return
  cat "$OUT/urls/all.txt" "$OUT/js/endpoints.txt" 2>/dev/null | grep -E '^https?://' | unfurl -u domains \
    | python3 "$HERE/scope.py" -s "$SCOPE" ${OUTSCOPE:+-x "$OUTSCOPE"} | sort -u \
    | comm -23 - <(sort -u "$OUT/subs/resolved.txt") > "$OUT/subs/refeed.txt"
  [[ -s "$OUT/subs/refeed.txt" ]] || { ok "re-feed: no new hostnames"; return; }
  run "dnsx -l '$OUT/subs/refeed.txt' -silent -r '$RESOLVERS' -rl 100 -o '$OUT/subs/refeed.resolved.txt'"
  run "httpx -l '$OUT/subs/refeed.resolved.txt' -silent -json -sc -title -td -server -ip -cname -cdn -favicon -hash mmh3 \
       -location -cl -ct -rl $RATE -t $THREADS -timeout 10 -fr $(hdr -H) >> '$OUT/live/httpx.json'"
  cat "$OUT/subs/refeed.resolved.txt" >> "$OUT/subs/resolved.txt" 2>/dev/null; sort -u -o "$OUT/subs/resolved.txt" "$OUT/subs/resolved.txt"
  run "jq -r '.url' '$OUT/live/httpx.json' | sort -u > '$OUT/live/urls.txt'"
  ok "re-feed: $(cnt "$OUT/subs/refeed.txt") new names → $(cnt "$OUT/subs/refeed.resolved.txt") resolved"
}

# --- 15. vulnerability-signal scan (nuclei) ----------------------------------
s_nuclei() {
  have nuclei || return
  local sel ex="-etags dos,fuzz,intrusive,bruteforce,default-login"
  case "$MODE" in
    quick) sel="-tags exposure,takeover,misconfig,panel -severity medium,high,critical";;
    fast)  sel="-tags exposure,takeover,misconfig,panel,cve,token,config -severity medium,high,critical";;
    active) sel="-severity low,medium,high,critical";;
  esac
  run "nuclei -l '$OUT/live/urls.txt' $sel $ex -rl $RATE -c 20 -bs 20 -mhe 10 -timeout 10 -retries 1 -silent -jsonl \
       $(hdr -H) -o '$OUT/vulns/nuclei.jsonl'"
  ok "nuclei findings: $(cnt "$OUT/vulns/nuclei.jsonl")"
}

# --- 16. subdomain takeover --------------------------------------------------
s_takeover() {
  have subzy && run "subzy run --targets '$OUT/subs/resolved.txt' --concurrency 10 --hide_fails --vuln 2>/dev/null \
       | grep -i 'vulnerable' | sed 's/\x1b\[[0-9;]*m//g' > '$OUT/vulns/takeover.txt'"
  have nuclei && run "nuclei -l '$OUT/subs/all.txt' -tags takeover -silent -rl $RATE $(hdr -H) -jsonl -o '$OUT/vulns/takeover-nuclei.jsonl'; \
       jq -r '\"\\(.\"template-id\") \\(.host)\"' '$OUT/vulns/takeover-nuclei.jsonl' >> '$OUT/vulns/takeover.txt' 2>/dev/null"
  # passive signal from DNS: dangling CNAMEs into takeover-prone services
  cat "$OUT/dns/nxdomain-cname.txt" >> "$OUT/vulns/takeover.txt" 2>/dev/null
  sort -u -o "$OUT/vulns/takeover.txt" "$OUT/vulns/takeover.txt" 2>/dev/null
  ok "takeover candidates: $(cnt "$OUT/vulns/takeover.txt")"
}

# --- 17. passive takeover signal only (CNAME fingerprints, no HTTP) ----------
s_takeover_passive() {
  [[ -s "$OUT/dns/cnames-all.txt" ]] || return
  grep -iE 'amazonaws\.com|cloudfront\.net|azurewebsites\.net|cloudapp\.net|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net|herokuapp\.com|herokudns\.com|github\.io|gitlab\.io|netlify\.app|vercel\.app|pantheonsite\.io|zendesk\.com|shopify\.com|myshopify\.com|fastly\.net|ghost\.io|readme\.io|surge\.sh|bitbucket\.io|wpengine\.com|helpscoutdocs\.com|statuspage\.io|uservoice\.com|freshdesk\.com|teamwork\.com|tilda\.ws|webflow\.io|unbounce\.com|cargocollective\.com|smartling\.com|agilecrm\.com|launchrock\.com|helpjuice\.com|strikingly\.com|kinsta\.cloud|fly\.dev|onrender\.com|pages\.dev|firebaseapp\.com|web\.app' \
    "$OUT/dns/cnames-all.txt" > "$OUT/vulns/cname-3rdparty.txt"
  cat "$OUT/dns/nxdomain-cname.txt" "$OUT/vulns/cname-3rdparty.txt" 2>/dev/null | sort -u > "$OUT/vulns/takeover.txt"
  ok "3rd-party CNAMEs to review: $(cnt "$OUT/vulns/cname-3rdparty.txt") (dangling: $(cnt "$OUT/dns/nxdomain-cname.txt"))"
}

# --- 18. screenshots ---------------------------------------------------------
s_shots() {
  have gowitness || return
  local ch=""; for h in "${HEADERS[@]}"; do ch+=" --chrome-header $(printf %q "$h")"; done
  head -n 500 "$OUT/targets/priority.txt" 2>/dev/null > "$OUT/shots/in.txt"
  run "cd '$OUT/shots' && gowitness scan file -f in.txt -s ./png --write-db -t 6 -T 20 $ch"
  ok "screenshots → $OUT/shots  (view: cd '$OUT/shots' && gowitness report server --db-uri sqlite://gowitness.sqlite3 --screenshot-path ./png)"
}

# --- 19. dorks + OSINT query pack -------------------------------------------
s_dorks() {
  local args=""; while read -r d; do args+=" -d $d"; done < "$OUT/roots.txt"
  run "python3 '$HERE/dorks.py' $args ${ORG:+-o $(printf %q "$ORG")} --out '$OUT/osint/dorks.md'"
}

# --- 20. diff vs previous run (continuous recon) -----------------------------
s_diff() {
  [[ -n "$PREV" && -d "$PREV" ]] || return
  mkdir -p "$OUT/new"
  comm -13 <(sort -u "$PREV/subs/all.txt" 2>/dev/null) "$OUT/subs/all.txt" > "$OUT/new/subs.txt"
  comm -13 <(sort -u "$PREV/live/urls.txt" 2>/dev/null) <(sort -u "$OUT/live/urls.txt" 2>/dev/null) > "$OUT/new/live.txt"
  ok "NEW since last run: subs $(cnt "$OUT/new/subs.txt"), live $(cnt "$OUT/new/live.txt")  ← hunt these first"
  (( NOTIFY )) && have notify && run "cat '$OUT/new/subs.txt' '$OUT/new/live.txt' | notify -bulk -silent"
}

s_triage() { run "python3 '$HERE/triage.py' '$OUT' --top 40"; }

# =============================================================================
#  MODE PIPELINES
# =============================================================================
case "$MODE" in
  rapid)   # pure passive: no probing, no port scanning; --resolve adds L1 DNS validation
    stage subs_passive s_subs_passive
    stage archive      s_archive
    if (( RESOLVE )); then stage resolve s_resolve; stage takeover_passive s_takeover_passive; fi
    stage urls         s_urls
    stage dorks        s_dorks
    ;;
  quick)
    stage subs_passive s_subs_passive
    stage archive      s_archive
    stage resolve      s_resolve
    if (( NO_PROBE )); then stage takeover_passive s_takeover_passive
    else stage probe s_probe; stage jackpot s_jackpot; stage nuclei s_nuclei; fi
    stage urls   s_urls
    stage dorks  s_dorks
    ;;
  passive)
    stage org          s_org
    stage subs_passive s_subs_passive
    stage archive      s_archive
    stage sni          s_sni
    stage resolve      s_resolve
    stage takeover_passive s_takeover_passive
    stage urls         s_urls
    stage js           s_js
    stage dorks        s_dorks
    ;;
  fast)
    stage subs_passive s_subs_passive
    stage resolve      s_resolve
    stage brute        s_brute
    stage perms        s_perms
    stage tls_pivot    s_tls_pivot
    stage probe        s_probe
    stage jackpot      s_jackpot
    stage takeover     s_takeover
    stage archive      s_archive
    stage crawl        s_crawl
    stage urls         s_urls
    stage js           s_js
    stage refeed       s_refeed
    stage nuclei       s_nuclei
    stage dorks        s_dorks
    ;;
  active)
    stage org          s_org
    stage subs_passive s_subs_passive
    stage archive      s_archive
    stage sni          s_sni
    stage resolve      s_resolve
    stage brute        s_brute
    stage perms        s_perms
    stage recursive    s_recursive
    stage tls_pivot    s_tls_pivot
    stage probe        s_probe
    stage jackpot      s_jackpot
    stage takeover     s_takeover
    stage crawl        s_crawl
    stage crawl_headless s_crawl_headless
    stage urls         s_urls
    stage js           s_js
    stage refeed       s_refeed
    stage params       s_params
    stage content      s_content
    stage nuclei       s_nuclei
    stage shots        s_shots
    stage dorks        s_dorks
    ;;
esac
stage diff   s_diff
s_triage
echo "finished=$(date -Is)" >> "$OUT/run.meta"
ok "DONE → $OUT/report.md"
