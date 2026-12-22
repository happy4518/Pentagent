# Methodology & Tooling

A repeatable workflow for finding LDAP injection in a single app or across a wide scope,
plus the tools for each step. LDAP injection has no "sqlmap" — detection and exploitation
are largely manual, so a disciplined method matters more here than in SQLi.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or ZAP/Caido). Browse logged-in and logged-out.
- Flag every input that could feed a directory: **login/SSO**, **user/people/colleague
  search**, **address book / GAL**, **group/role membership**, **password-reset "find my
  account"**, **admin provisioning**, and any **`?searchby=`/`?fields=`** attribute
  selectors.
- Note likely identity attributes by platform: `uid`/`cn`/`mail` (OpenLDAP),
  `sAMAccountName`/`userPrincipalName` (AD).

### 2. Fingerprint the directory
- Trigger an error (`(`), read the message/stack for server type/version.
- AD tells: `sAMAccountName`, `objectClass=user/group/computer`, `objectCategory`,
  NetBIOS/domain naming. OpenLDAP/389-DS tells: `inetOrgPerson`, `{SSHA}` hashes, `~=`
  support. This decides which secrets are readable (`01` §6).

### 3. Probe for injection (one metachar at a time)
- Send `*` in search fields → more rows = injectable (`03` A1).
- Send `(` then `)` → parse error/500 = parens reach the filter (`03` A2/A3).
- Send `\`, `%00` → escape/truncation behaviour.
- Distinguish **filter vs DN**: `*` inert but `,`/`)` break → DN context (`02` §4).

### 4. Classify feedback channel
- Rows/attributes render → **in-band** → enumerate (`03` §E, `04`).
- Only login ok/fail, count, or length differs → **blind boolean** (`05`).
- Nothing but latency → **time-based** (`05` §8).

### 5. Build the minimal breakout, then weaponize
- Model the filter template; get the **parenthesis count** right (`04` §3).
- Auth bypass: `03` §C. Enumeration: `03` §E. Blind read: `05`.
- Blocked? climb the WAF ladder (`04` §6).

### 6. Escalate & document
- Highest demonstrated impact (`06`), minimal PoC, exact payload + balancing, directory
  fingerprint, remediation (`06` checklist).

---

## Tools

### Proxies / manual (primary)
- **Burp Suite** — Repeater for hand-tuning breakouts; **Intruder** for the blind
  char-walk (cluster-bomb over position × candidate char, grep-match the TRUE marker);
  Comparer for TRUE/FALSE length diffs; match/replace for header-based injection points.
- **Caido / ZAP** — same role; ZAP's fuzzer + the community **LDAP injection** add-on/
  scan rules give automated metachar probing.

### Directory clients (confirmation / lab)
- **`ldapsearch`** (OpenLDAP client) — reproduce the filter server-side to confirm what a
  payload matches (`07` §10).
- **`ldapdomaindump`, `windapsearch`, `ldapsearch-ad`, BloodHound/SharpHound** — AD
  enumeration once you have (even low-priv) directory access; validate what the injected
  filters expose and pivot (SPNs, nested groups, UAC flags).
- **Apache Directory Studio / JXplorer** — GUI browsing of a lab directory to learn the
  schema and craft precise attribute payloads.

### Scanners / fuzzers
- **Nuclei** — templated checks for known LDAP-injection patterns and specific CVEs; good
  for wide-scope first passes.
- **ZAP active scan / Burp scanner** — will flag some LDAP-injection candidates (metachar
  error signatures); always manually confirm.
- **`ffuf` / Burp Intruder** — spray the fuzz list (`07` §9) across params, diff
  responses for error/row-count changes.
- **Custom Python/Ruby** — the blind extractor (`05` §9); LDAP injection almost always
  needs a small bespoke script for value extraction.

### Payload / reference sources
- [OWASP WSTG – Testing for LDAP Injection](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/06-Testing_for_LDAP_Injection/)
- [PayloadsAllTheThings – LDAP Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/LDAP%20Injection)
  (login-bypass list, attribute list, blind scripts)
- [OWASP LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)
- [ldap.com – Understanding and Defending Against LDAP Injection](https://ldap.com/2018/05/04/understanding-and-defending-against-ldap-injection-attacks/)
- [RFC 4515 (filters)](https://www.rfc-editor.org/rfc/rfc4515) · [RFC 4514 (DNs)](https://www.rfc-editor.org/rfc/rfc4514)
- Chema Alonso & José Parada, *LDAP Injection & Blind LDAP Injection* (Black Hat Europe
  2008) — the blind-extraction foundation; **LDAP Blind Explorer** tool.
- SecLists (`Fuzzing/LDAP.Fuzzing.txt`) for metachar fuzz input.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → find auth/search/directory endpoints (login, people-search,
   address book, password-reset "find account", group checks)
   → metachar-probe each param (*  (  )  \  %00) → bucket by error/row-count change
   → fingerprint directory (AD vs OpenLDAP) on the hits
   → manual breakout: auth-bypass on logins, enumeration on searches
   → blind char-walk only where a clean oracle exists (throttled)
```

**Where to look first:** intranet/SSO portals, "employee/colleague finder", customer
directories, VoIP/printer/room directories, and any `GET` param named `user`, `uid`, `cn`,
`search`, `q`, `filter`, `group`, `searchby`, or `fields`.

> ⚑ A scanner "LDAP injection" hit or a metachar error is a lead, not a finding — confirm
> with a real breakout (auth bypass, enumeration, or a working boolean oracle) before
> reporting. Blind extraction is request-heavy: throttle it, prove it on one char/your own
> account, and respect program rate limits and out-of-scope lists.
