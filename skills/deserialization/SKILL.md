---
name: deserialization
description: >-
  Deep reference for finding and exploiting Insecure Deserialization (object
  injection) in web apps during authorized testing. Covers every major
  language/format — PHP (serialize/unserialize, phar://), Java (native
  ObjectInputStream, XStream, SnakeYAML, Jackson/polymorphic, Hessian, Kryo,
  JNDI), .NET (BinaryFormatter/LosFormatter/ObjectStateFormatter, ViewState +
  MachineKey, Json.NET TypeNameHandling, Telerik), Python (pickle __reduce__,
  PyYAML, jsonpickle, torch/numpy), Ruby (Marshal, YAML/Psych, Oj, ERB), and
  Node/JS (node-serialize, funcster). Includes recognizing serialized blobs by
  magic bytes/opcodes, where they appear (cookies, hidden fields, params,
  caches, queues, APIs, ViewState, JWT), POP/gadget-chain construction, a
  catalog of 60+ techniques, blind/OOB detection (URLDNS/Collaborator), filter
  and look-ahead (JEP290) bypass, tooling (ysoserial, phpggc, ysoserial.net,
  GadgetProbe, Freddy), copy-paste payload recipes, and RCE/impact escalation.
  Use for deserialization hunting, gadget selection, payload crafting, blind
  detection, and writeups on in-scope / signed-engagement / lab / CTF targets.
---

# Insecure Deserialization (Object Injection)

> **Authorization first.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Gadget chains that reach RCE are marked for **lab/authorized**
> use; demonstrate with a safe, scoped PoC (own-infra DNS/HTTP callback, `id`,
> `sleep`) rather than a destructive command.

Serialization turns an in-memory object graph into a byte stream (to store it in a
cookie, send it over a wire, or cache it). **Deserialization is insecure when an app
rebuilds attacker-controlled bytes into live objects without validating the type or
the data.** The bug is always the same shape: **untrusted bytes → a native
deserializer → object instantiation that invokes code the attacker chose.** The
language supplies "magic" lifecycle callbacks (PHP `__destruct`, Java `readObject`,
.NET `OnDeserialized`, Python `__reduce__`, Ruby `_load`); the attacker chains
already-loaded classes ("gadgets") so that rebuilding the graph runs a useful side
effect — usually command execution.

Mastering it is 20% payloads and 80% two questions: **is attacker input reaching a
native deserializer, and which gadgets are on the classpath/autoload path?**

## When to use this skill

Reach for it on an authorized target when you need to:
- recognize a **serialized blob** in a cookie / param / header / body / ViewState / cache,
- confirm it is deserialized **server-side** and that you control it,
- pick the right **gadget chain** for the language and the libraries present,
- build a **POP chain** by hand when no public gadget fits,
- detect it **blind** (no reflection, no error) via an OOB callback,
- bypass a **type filter / allow-list / JEP290 look-ahead**,
- escalate a proof-of-concept into **RCE / file write / SSRF / auth bypass** for a report.

## The one mental model

```
ATTACKER BYTES  →  [transport: cookie / param / hidden field / header / JWT / ViewState
                    / cache / queue / upload / API body / WebSocket]
                →  NATIVE DESERIALIZER  (unserialize | readObject | BinaryFormatter
                    | pickle.loads | Marshal.load | yaml.load | unserialize())
                →  OBJECT GRAPH REBUILT  →  MAGIC CALLBACK FIRES
                →  GADGET CHAIN  (method A calls B calls C … → sink)
                →  SINK  (Runtime.exec | proc_open | os.system | eval | file op | JNDI)
```

Your job at each stage: *is the input type-checked, is the deserializer a safe one,
and what gadgets does rebuilding the graph reach?* A blob that is merely base64 or
JSON is harmless; the same blob fed to a **polymorphic / type-permissive** deserializer
is lethal. **The deserializer and the classpath are everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-concepts-and-detection.md` | How each language serializes, magic methods, and **recognizing blobs** (PHP `O:`/`a:`, Java `ac ed`/`rO0`, .NET `AAEAAAD`/`__VIEWSTATE`, pickle opcodes, Ruby `\x04\x08`, Node, YAML/JSON) + every place they appear |
| `references/02-php.md` | `serialize` format, `__wakeup`/`__destruct`/`__toString` POP chains, `phar://`, phpggc, framework gadgets, type-juggling adjacency |
| `references/03-java.md` | Native `readObject`, ysoserial gadget families, `rO0` detection, JEP290/look-ahead bypass, XStream, SnakeYAML, Jackson/polymorphic, Hessian, Kryo, JNDI/log4shell link |
| `references/04-dotnet.md` | `BinaryFormatter` & friends, **ViewState + MachineKey / MAC-disabled**, Json.NET `TypeNameHandling`, ysoserial.net gadgets, Telerik, DataContract |
| `references/05-python-ruby-node.md` | Python `pickle` `__reduce__`, PyYAML, jsonpickle, torch/numpy; Ruby `Marshal`/YAML/Oj universal gadget, ERB; Node `node-serialize` IIFE, funcster; proto-pollution cross-ref |
| `references/06-techniques-catalog.md` | **The enumerated 60+ technique catalog** across all languages — the core of this skill |
| `references/07-detection-and-blind.md` | Passive blob recognition, active OOB/time gadgets (URLDNS/Collaborator), error-based, length/entropy, gadget-probing |
| `references/08-exploitation-and-impact.md` | RCE chains per language, file ops, SSRF, auth bypass via forged objects, DoS, reporting checklist |
| `references/09-payloads-and-cheatsheet.md` | Copy-paste ysoserial / phpggc / ysoserial.net / pickle / Marshal / node-serialize recipes with `‹placeholders›` |
| `references/10-methodology-and-tools.md` | End-to-end workflow + tooling (ysoserial(.net), phpggc, GadgetProbe, Freddy, SerializationDumper, pickletools) |

## Fast triage decision tree

1. **Find the blob.** Decode every cookie / hidden field / `redirect`/`state`/`data`
   param / custom header / cache key / queue message. Try base64, URL-decode, gzip.
   Match the first bytes against the signature table (`01`):
   - `O:`…/`a:`… (or `Tzo`/`YTo` base64) → **PHP** (`02`).
   - `ac ed 00 05` / `rO0AB` → **Java native** (`03`).
   - `AAEAAAD/////` → **.NET BinaryFormatter**; `__VIEWSTATE=/wE…` → **ViewState** (`04`).
   - `\x80\x04`/`\x80\x05` opcodes, base64 `gASV`/`gAWV`/`gAN` → **Python pickle** (`05`).
   - `\x04\x08` / base64 `BAh` → **Ruby Marshal** (`05`).
   - `{"@type":`/`{"$type":`/`!!python/`/`!ruby/` / `_$$ND_FUNC$$_` → **polymorphic
     JSON / YAML / Node** (`03`/`04`/`05`).
2. **Confirm server-side deserialization & your control.** Tamper one byte; does the
   app error differently (type error, stack trace) vs a clean value? Can you re-sign /
   is it unsigned? (See `07`.)
3. **Inventory gadgets.** White-box: read `composer.json` / `pom.xml` / `*.csproj` /
   `requirements.txt` / `Gemfile`. Black-box: **GadgetProbe** (Java), error leaks,
   known-framework fingerprints.
4. **Pick the minimal proof** → a blind **DNS/URLDNS** or a **sleep/time** gadget first
   (safe, confirms execution) → then weaponize to RCE/impact (`08`).

## Core principles that save requests

- **Decode before you judge.** A random-looking string is often base64(gzip(serialized)).
  Peel every layer before deciding it's inert.
- **Confirm blind-safe first.** `URLDNS` (Java) / a `phar://` file-stat / `pg_sleep`-style
  time gadget / a DNS-only pickle proves deserialization **without** running a command —
  do this before firing an RCE chain at a client box.
- **No public gadget ≠ no bug.** Build a **POP chain** from the app's own classes
  (`02`/`03`) or probe for libraries one at a time (`07`).
- **JSON/YAML can be as dangerous as native.** Polymorphic typing (`@type`,
  `TypeNameHandling`, YAML tags) re-enables arbitrary instantiation (`03`/`04`/`05`).
- **Signing only helps if the key is secret.** ViewState MAC / signed cookies fall the
  moment the key leaks or MAC is disabled (`04`).
- **A filter/allow-list is a lead, not a wall.** Look-ahead (JEP290), class allow-lists,
  and `O:[0-9]` regexes all have documented bypasses (`06`/`07`).

## Impact ladder (what to aim for in a report)

```
tampered object / changed value (privesc, auth bypass via forged object)
 → arbitrary file read / write / delete (PHP phar, Doctrine FW chains)
 → SSRF / OOB (URLDNS, UTL_HTTP, JNDI lookup)
 → denial of service (billion-laughs, hash-collision, recursive object)
 → REMOTE CODE EXECUTION (ysoserial / phpggc / ysoserial.net gadget → shell)
 → post-exploitation: internal pivot, secrets, lateral movement
```

Always state the **highest demonstrated** rung with a minimal, safe PoC.

> Keep PoCs scoped: own-infra callback hosts, `id`/`hostname`/`nslookup ‹your-host›`
> instead of destructive commands, and never pivot to systems outside the engagement.
> Mark any RCE gadget run as lab/authorized.
