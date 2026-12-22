# Methodology & Tooling

A repeatable end-to-end workflow for hunting insecure deserialization, plus the tools
that make each step fast. Works for a single app or a wide bug-bounty scope. Legend:
`‹…›` placeholder · `▸` · `⚑` · `★`.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and logged-out; let
  history build.
- **Collect every serialized candidate:** cookies, hidden fields (`__VIEWSTATE`!), params
  (`data`/`state`/`payload`/`redirect`/`o`), custom headers, JSON/XML bodies with type
  hints, JWTs, WebSocket frames, file uploads, and anything that reaches a **cache**
  (Redis/Memcached) or **queue** (RabbitMQ/Kafka/Celery).
- **White-box (if you have code/config):** grep for sinks — `unserialize(`, `readObject`,
  `ObjectInputStream`, `BinaryFormatter`/`LosFormatter`/`ObjectStateFormatter`,
  `TypeNameHandling`, `enableDefaultTyping`, `yaml.load`/`unsafe_load`, `pickle.loads`,
  `Marshal.load`, `YAML.load`, `node-serialize`, `fromXML`, `Hessian`. Then read
  dependency manifests (`composer.json`/`pom.xml`/`*.csproj`/`requirements.txt`/
  `Gemfile`/`package.json`) to inventory gadget libraries.

### 2. Recognize the blobs
- Decode wrappers (URL → base64 → gzip/zlib → hex) and fingerprint by magic bytes/opcodes
  (`01`/`07` signature tables). Burp **Inspector**, `base64 -d | xxd`, CyberChef.
- Flag high-entropy = encrypted/signed (note the key-leak pivot); structured = native.

### 3. Confirm server-side deserialization
- One-byte corruption, benign type-swap, harmless-object injection → look for divergence
  (`07`).
- If silent, go straight to a **blind OOB gadget** (`URLDNS`, phar-stat, DNS pickle) —
  confirm with zero impact (`07`).

### 4. Inventory gadgets
- Black-box Java: **GadgetProbe** (DNS-based class presence) + **Freddy** (auto-detect/
  test many Java & .NET serializers in Burp).
- Error-message oracle for versions/classes; framework fingerprints for .NET (Telerik
  resource URLs) / PHP (framework cookies) / Ruby (Rails).

### 5. Weaponize
- Generate with the matching tool (`09`): `ysoserial` / `phpggc` / `ysoserial.net` /
  pickle / Marshal / node-serialize. Match the app's exact encoding wrapper.
- Re-encode to the transport (base64/gzip/URL) and deliver via the original vector.
- If signed: forge only with a leaked/default key (`04`/`07`); else pivot to leaking it.

### 6. Escalate & document
- Climb the impact ladder (`08`); state the highest demonstrated rung with a safe PoC.
- Minimal reproducible PoC: decoded original blob, the exact generating command, the
  delivering request, and the proof (callback hit / safe command output / tamper effect).

---

## Tools

### Gadget generators
- **ysoserial** (`frohoff/ysoserial`) — Java native gadget chains (CommonsCollections1–7,
  Spring, Groovy, ROME, URLDNS, JRMP, …) + `exploit.JRMPListener`/`RMIRegistryExploit`.
- **phpggc** (`ambionics/phpggc`) — PHP chains (Laravel/Symfony/Monolog/Guzzle/Doctrine/
  SwiftMailer/WordPress/…), PHAR/polyglot builder (`-p`/`-pj`), `--fast-destruct`,
  encoders (`-b`/`-s`/`-u`/`-n`), `--test-payload`, `test-gc-compatibility.py`.
- **ysoserial.net** (`pwntester/ysoserial.net`) — .NET gadgets (TypeConfuseDelegate,
  ObjectDataProvider, …), formatters, and the **ViewState** plugin (`-p ViewState`).
- **marshalsec** (`mbechler/marshalsec`) — JNDI reference servers (LDAP/RMI) and library
  gadgets (SnakeYAML, Hessian, Kryo, Jackson, XStream helpers).
- **artsploit/yaml-payload** — JAR scaffold for SnakeYAML `ScriptEngineManager` RCE.

### Detection / probing
- **GadgetProbe** (BishopFox, Burp) — DNS-based classpath enumeration (which libraries the
  sink can touch).
- **Freddy** (NCC Group, Burp) — detects & actively tests Java/.NET deserialization in
  requests; integrates with Collaborator.
- **Java Deserialization Scanner** (federicodotta, Burp) — active/passive native-Java
  detection with ysoserial integration.
- **SerializationDumper** (NCC Group) — print a Java serialized stream in human-readable
  form (and rebuild it) to understand/edit a blob.
- **ysoserial `URLDNS`** / **Burp Collaborator** / **interactsh** — OOB confirmation.

### Inspection / decode
- **CyberChef** — layered decode (base64/gzip/hex) + magic detection.
- **pickletools** (`python3 -I -m pickletools file.pkl`) — disassemble pickle **without
  executing**.
- **viewgen** / **blacklist3r** — ASP.NET ViewState MachineKey recovery/verification &
  payload generation from known keys.
- **phpggc `-i`** / Burp **Inspector** / **Hackvertor** (Burp, for custom encode chains).

### Nuclei / CVE checks
- **Nuclei** templates for specific deserialization CVEs (Telerik CVE-2019-18935, various
  Java/`.NET` endpoints, log4shell `${jndi:}`).

---

## Scaling across a wide scope (bug bounty)

```
crawl + historical URLs → extract cookies/params/hidden fields
  → decode-and-fingerprint every candidate (base64/gzip/hex + magic bytes)
  → bucket by language (PHP / Java / .NET / Python / Ruby / Node)
  → blind-safe probe each bucket (URLDNS / phar-stat / DNS pickle, unique OOB marker)
  → GadgetProbe the Java hits to learn the classpath
  → weaponize confirmed sinks with the matching generator
  → second-order: plant markers in stored fields/caches/queues and wait
```

**▸ Blob-sweep glue (illustrative — triage every hit manually):**
```bash
# pull cookies/params, try to base64-decode, grep for native magic prefixes
cat urls.txt | while read u; do
  curl -skI "$u" | tr ';,' '\n' | grep -ioE '[A-Za-z0-9+/=]{24,}' \
  | while read b; do d=$(echo "$b" | base64 -d 2>/dev/null | head -c4 | xxd -p);
      case "$d" in aced*) echo "JAVA  $u $b";; 4f3a*|613a*) echo "PHP   $u $b";;
      8004*|8005*) echo "PICKLE $u $b";; 0408*) echo "RUBY  $u $b";; esac; done
done
```
⚑ A decoded magic prefix is a **lead**, not a vuln — confirm live deserialization and get
an execution proof before reporting. Respect program scope, rate limits, and out-of-scope
lists; keep callbacks on your own infrastructure.

> ⚑ Gadget chains are **version-brittle**. Before reporting RCE, verify the exact library
> version (error leaks, `/vendor`, resource URLs) or reproduce locally — a generated
> payload that doesn't fire wastes a report and burns credibility.

## Key references

- [PortSwigger — Insecure deserialization (labs + methodology)](https://portswigger.net/web-security/deserialization)
- [BishopFox — GadgetProbe](https://bishopfox.com/blog/gadgetprobe) · [NCC Group — Freddy](https://github.com/nccgroup/freddy)
- [NCC Group — SerializationDumper](https://github.com/NickstaDB/SerializationDumper)
- [0xacb / blacklist3r — ViewState MachineKey tooling](https://github.com/NotSoSecure/Blacklist3r)
