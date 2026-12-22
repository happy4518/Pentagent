# Concepts & Blob Detection

What deserialization is, the "magic" callbacks each language fires, how to **recognize
a serialized blob on sight**, and **everywhere** it hides in a web app. Legend: `‹…›`
placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## Why it's dangerous

Serialization = object graph → bytes. Deserialization = bytes → object graph. The
danger is not the data; it's that **rebuilding the graph executes code**:

1. The deserializer must *instantiate* classes named in the stream and *populate* their
   fields — so the attacker chooses which classes exist in the rebuilt graph.
2. Languages fire **lifecycle callbacks** automatically during/after rebuild
   (`__wakeup`, `readObject`, `OnDeserialized`, `__reduce__`). Those callbacks run
   *before* any application-level validation.
3. A **gadget chain** (a.k.a. POP chain — Property-Oriented Programming) stitches
   together methods of already-loaded classes so the callbacks cascade into a dangerous
   **sink** (`exec`, `eval`, a file op, a network call). The attacker writes no code on
   the target — they reuse the code that's already there.

So three conditions must hold: **(a)** you control bytes that reach a native
deserializer, **(b)** the deserializer instantiates arbitrary/declared types, and
**(c)** a usable gadget is on the classpath/autoload path. (a)+(b) alone already give
DoS, SSRF, and object-tampering impact even with no RCE gadget.

---

## Magic / lifecycle callbacks per language (the gadget entry points)

| Language | Fires automatically on deserialize | Other hot methods gadgets reach |
|----------|-----------------------------------|---------------------------------|
| **PHP** | `__wakeup()`, then later `__destruct()` | `__toString()` (object used as string), `__call`/`__get`/`__set`/`__isset`, `__invoke()`, `offsetGet` (ArrayAccess) |
| **Java** | `readObject()`, `readResolve()`, `readExternal()`, `validateObject()` | `finalize()`, `hashCode()`/`equals()` (put in a Map/Set), `compareTo()`, `toString()` (logged), `invoke()` via dynamic Proxy, bean setters/getters |
| **.NET** | `[OnDeserializing]`/`[OnDeserialized]`, `ISerializable` ctor, `IObjectReference.GetRealObject`, `IDeserializationCallback` | property setters (during XML/JSON), `TypeConverter`, delegate invocation |
| **Python** | `__reduce__()` / `__reduce_ex__()` (defines `(callable, args)` run on load), `__setstate__()` | `__wakeup`-like `__setstate__`, `find_class` (GLOBAL opcode) |
| **Ruby** | `_load` (user class), `marshal_load`, `init_with` (YAML) | `method_missing`, `to_s`, `hash`/`eql?` (Hash key), `respond_to?` |
| **Node/JS** | nothing native in JSON; library *revivers* run functions (`node-serialize` IIFE, `funcster`) | `toJSON`, getters, prototype-pollution gadgets |

⚑ **The callback that fires first is your trigger; the sink is where you want to land.**
A chain is just "how do I get from the trigger to the sink using classes that are
present?" `__destruct`/`readObject`/`__reduce__` are the most reliable triggers.

---

## Recognizing serialized blobs — the signature table ★

Decode transports first (**URL-decode → base64 → gzip/zlib → hex**), then match the
first bytes. This is the single most valuable detection skill.

| Format | Raw first bytes (hex / ascii) | Base64 starts with | Tell |
|--------|------------------------------|--------------------|------|
| **PHP `serialize`** | `O:` `a:` `s:` `i:` `b:` (ascii) | `Tzo` (`O:`), `YTo` (`a:`), `czo` (`s:`) | `O:4:"User":2:{…}` object; `a:2:{…}` array |
| **Java native** | `AC ED 00 05` | `rO0AB` (`rO0` = `AC ED`) | fixed `STREAM_MAGIC 0xACED` + version `0x0005` |
| **.NET BinaryFormatter** | `00 01 00 00 00 FF FF FF FF` | `AAEAAAD/////` | `SerializationHeaderRecord` |
| **.NET SOAP/NetDataContract** | `<SOAP-ENV:` / `<` XML | — | XML with CLR type attrs (`z:Type`, assembly names) |
| **ASP.NET ViewState** | `__VIEWSTATE=` param | `/wEP…` / `/wE…` | LosFormatter/ObjectStateFormatter base64; `__VIEWSTATEGENERATOR` nearby |
| **Python pickle** | `80 04 95` (p4), `80 05` (p5), `80 03` (p2/3), `(` `c` `.` opcodes | `gASV` (p4), `gAWV` (p5), `gAN` (p2/3) | ends in `.` (STOP); opcodes `c`(GLOBAL) `R`(REDUCE) |
| **Ruby Marshal** | `04 08` | `BAh` | version `4.8`; then type byte (`o`=object, `[`=array, `{`=hash, `U`=user) |
| **Ruby/Python/Java YAML** | `!!python/`, `!ruby/object:`, `!!javax.` tags | — | explicit language-type tags |
| **Polymorphic JSON** | `{"@type":` `{"$type":` `{"@class":` `{"py/object":` | `eyJAdHlwZ`/`eyJ…` | type discriminator keys (Jackson/fastjson `@type`, Json.NET `$type`, jsonpickle `py/object`) |
| **node-serialize** | `_$$ND_FUNC$$_` inside JSON | — | function marker string |
| **Kryo** | varies (binary, class-id header) | — | often length-prefixed, class registration ids |
| **Hessian/Burlap** | `c` `H` (Hessian 2 `H\x02\x00`), Burlap XML | — | binary web-service RPC bodies |

⚑ Common wrappers to peel: **base64** (`[A-Za-z0-9+/=]`), **base64url** (`-_`),
**gzip** (`1f 8b` / base64 `H4sI`), **zlib** (`78 9c`), **hex**, and
**URL-encoding** (`%3A`→`:`, `O%3A4%3A…`). Cookies frequently stack two: e.g.
`base64(gzip(php_serialize))`.

⚑ A base64 string beginning `eyJ` is usually **JSON/JWT** (`{"`), not a native blob —
but a JWT whose claims feed a server-side deserializer, or a `typ`/`kid` pointing at a
Java/`.NET` object, is still in scope.

---

## Where serialized data appears (map every one)

**▸ Cookies / sessions.** PHP sessions are `serialize()`d by default (and the
`php`/`php_serialize`/`php_binary` handler mismatch is its own bug class — §02).
"Remember me", locale, cart, and framework session cookies (`laravel_session`,
Rails `_session`, `ASP.NET_SessionId` backing store) are prime targets.

**▸ Hidden form fields & ViewState.** ASP.NET `__VIEWSTATE` is the canonical web
deserialization sink. Also wizard state, `returnState`, serialized "continuation" tokens.

**▸ Request parameters / bodies.** `data=`, `state=`, `payload=`, `redirect=`,
`continue=`, a `?o=<base64>` object param, multipart fields. REST/RPC bodies in JSON or
XML with **type hints**.

**▸ HTTP headers.** Custom `X-*` headers carrying state, `User-Agent`/`Referer` logged
then deserialized downstream, RMI/JMX over HTTP, SOAP action bodies.

**▸ JWT / tokens.** A token whose payload is fed to a native deserializer, or whose
`kid`/`jku` steers class loading.

**▸ Caches & session stores.** **Redis / Memcached** values are often language-native
serialized (pickle, PHP serialize, Java). If you can write a cache key (cache
poisoning, SSRF to the cache, another injection), you control what gets deserialized on
read — a huge, frequently-missed sink.

**▸ Message queues / brokers.** RabbitMQ/AMQP, Kafka, ActiveMQ, SQS consumers routinely
`pickle.loads`/`readObject` message bodies. Celery (Python) historically defaulted to
pickle. JMS `ObjectMessage` is native Java deserialization.

**▸ RMI / JMX / JNDI / RPC.** Java RMI registries, JMX, Hessian/Burlap endpoints, and
JNDI lookups (`log4shell` family) are native-deserialization or remote-classloading
sinks.

**▸ File uploads.** **PHAR** files trigger PHP deserialization on *any* file operation
touching a `phar://` path (§02). Uploaded `.ser`, `.pickle`, `.rdata`, model files
(PyTorch `.pt`, `joblib`, `numpy .npy` with `allow_pickle`).

**▸ APIs with polymorphic serializers.** Jackson `enableDefaultTyping`, fastjson,
Json.NET `TypeNameHandling`, Spring HTTP invokers.

**▸ Databases (second-order).** A serialized blob stored in a column and deserialized by
a *different* code path later (report generator, admin console, cron). Classic
blind/stored deserialization.

**▸ WebSocket / SSE frames.** Long-lived channels that carry serialized state objects.

---

## Confirming it's actually deserialized (not just stored)

1. **Type/structure tamper.** Change a length prefix (PHP `s:5:"admin"` → `s:4:"admin"`),
   flip a Java/.NET byte, or change a pickle opcode. A *clean* value and a *corrupt* one
   should diverge: a parse/stack trace, a `500`, a class-not-found, or a different page.
2. **Benign type swap.** PHP: swap a string for a bool (`b:1;`) or int and watch for
   loose-comparison behaviour changes (`02` type juggling). Confirms the value is
   `unserialize`d, not compared as a string.
3. **Harmless object injection.** Inject an object of a class you know exists
   (`O:8:"stdClass":0:{}` in PHP; a `java.lang.String` wrapper) — no error where a bad
   type errors = the deserializer is accepting arbitrary types.
4. **Blind callback.** If nothing is visible, go straight to an OOB gadget
   (`07-detection-and-blind.md`): `URLDNS` for Java, a `phar://` stat for PHP, a
   DNS-only pickle, ViewState probe — these confirm execution with zero reflection.

> Full passive+active detection methodology, entropy/length heuristics, and
> per-language probes are in `07-detection-and-blind.md`.

## Key references

- [PortSwigger — Insecure deserialization](https://portswigger.net/web-security/deserialization)
- [OWASP — Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [HackTricks — Deserialization](https://book.hacktricks.xyz/pentesting-web/deserialization)
- [grrrdog — Java Deserialization Cheat Sheet](https://github.com/grrrdog/java-deserialization-cheat-sheet)
