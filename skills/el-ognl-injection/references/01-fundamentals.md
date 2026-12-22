# Fundamentals — EL vs SpEL vs OGNL vs MVEL, and where each lives

Four Java expression languages, four sandboxes, four syntaxes. Detection is a two-step
funnel: **(1) does *any* expression evaluate?** then **(2) which engine?** Guessing the
engine wastes requests and trips WAFs. Legend: `‹…›` placeholder · `▸` technique · `⚑`
gotcha · `★` high-signal.

---

## The four engines at a glance

| Engine | Full name | Wrapper syntax | Primary home | Sandbox |
|--------|-----------|----------------|--------------|---------|
| **OGNL** | Object-Graph Navigation Language | `%{ … }` (forced eval), `${ … }` (legacy) | Apache Struts2, MyBatis, older frameworks | `_memberAccess` + excluded packages/classes (version-dependent) |
| **SpEL** | Spring Expression Language | `#{ … }` (template), bare in many sinks | Spring Framework / Boot / Security / Data / Cloud | `EvaluationContext` (`StandardEvaluationContext` = no sandbox; `SimpleEvaluationContext` = locked) |
| **JSP-EL / Jakarta EL** | Unified Expression Language (JSP/JSTL/JSF) | `${ … }` (immediate), `#{ … }` (deferred) | JSP pages, JSTL tags, JSF/Jakarta Faces | `ImportHandler` + no method calls pre-EL 2.2; EL 3.0 allows method invocation |
| **MVEL** | MVFLEX Expression Language | bare string (often `script::…` in apps) | Rule engines (Drools, easy-rules), Apache Unomi, OpenHAB | `SecureFilteringClassLoader` / optional sandbox — usually **none** |

⚑ **OGNL and SpEL are the RCE heavyweights.** JSP-EL is mostly an info-leak primitive
(method calls were historically restricted); MVEL is rare but when present it is usually
*unsandboxed* and trivially RCE.

---

## Where each engine appears (the sink inventory)

### OGNL — Apache Struts2 is the dominant sink
- **Action/request parameters** mapped onto the ValueStack: `name`, `id`, deep property
  paths like `user.address.city`. Historically `%{...}` in a param was re-evaluated.
- **`%{...}` in JSP/Struts tag attributes** (`<s:property value="%{...}"/>`,
  `<s:a href>`, `<s:url>`, `<s:textfield>`) — **forced OGNL evaluation**. Double-eval
  bugs (S2-029/S2-036/S2-061/S2-062) arise when a tag attribute value that already
  contains user input is OGNL-evaluated *again*.
- **The `Content-Type`/`Content-Disposition`/`Content-Length` headers** parsed by the
  Jakarta Multipart interceptor (S2-045/S2-046) — error-message building evals OGNL.
- **The URL namespace / action name** when no namespace is configured (S2-057).
- **Prefixed parameters** `action:`, `redirect:`, `redirectAction:` (S2-013/S2-016).
- **Other OGNL hosts:** MyBatis `${}` in mappers, older Confluence/WebWork,
  Spring's legacy `webwork`, some JSF components.

### SpEL — anywhere Spring evaluates a string as an expression
- **`@Value("#{ … }")`** when the `#{...}` content is attacker-influenced via properties.
- **Spring Data `@Query` / `@Aggregation`** with SpEL placeholders `?#{...}`, `:#{...}`
  — if a method argument is interpolated into the SpEL, not bound (MongoDB
  CVE-2024-38807, Elasticsearch, JPA).
- **Spring Security annotations** `@PreAuthorize`, `@PostAuthorize`, `@PreFilter`,
  `ELRequestMatcher` — SpEL built from a request value (CVE-2026-59273).
- **`SpelExpressionParser().parseExpression(userInput).getValue()`** anywhere in app code.
- **Spring Cloud Function** routing header `spring.cloud.function.routing-expression`
  (CVE-2022-22963); **Spring Cloud Gateway** actuator `spring.cloud.gateway.routes[...]`
  filter (CVE-2022-22947, CVE-2025-41253); **Spring AI** vector store (CVE-2026-22738).
- **Thymeleaf expression preprocessing `__${ … }__`** and `th:*` attributes evaluate
  SpEL (engine detail in `../ssti/05-java-engines.md`; SpEL payloads in `04`).

### JSP-EL / Jakarta EL — JSP and tag libraries
- **`${ … }` in a JSP page** reflecting a request value into EL context. Classic when a
  parameter is echoed *inside* an EL expression rather than as text.
- **JSTL `<c:out>`/`<c:set>`/`<sql:query>`**, Spring form taglib (CVE-2011-2730 did
  double-evaluation of a value already containing `${}`).
- **JSF/Jakarta Faces** `#{bean.method(param)}` where `param` reaches the EL.
- **Double evaluation:** a value containing `${...}` gets re-parsed by a second EL pass
  (taglib attribute `rtexprvalue`, JSF immediate/deferred mismatch).

### MVEL — rule engines and content/personalization platforms
- **Apache Unomi** `script::` prefix in condition/segment values (CVE-2020-13942).
- **easy-rules-mvel** `MVELRule` condition/action (CVE-2023-50571).
- **Drools / jBPM / OptaPlanner** rule conditions, **OpenHAB** scripts, JBoss RTGov.
- Any app calling `MVEL.eval(userInput)` / `MVEL.executeExpression(...)`.

---

## Detection probes — the polyglot funnel

**Step 1 — does anything evaluate?** Send each wrapper and read the *raw* response:

```
${7*7}      %{7*7}      #{7*7}      ${{7*7}}      *{7*7}      @{7*7}
```

| Probe | `49` back means | `${7*7}` back (verbatim) means |
|-------|-----------------|-------------------------------|
| `${7*7}` | JSP-EL **or** SpEL (`${}` context) | no immediate-EL eval here |
| `%{7*7}` | **OGNL** (Struts2) | `%{}` not treated as OGNL |
| `#{7*7}` | SpEL template **or** deferred JSP-EL / JSF | not an EL context |
| `${{7*7}}` | double-eval EL (SpEL `${{...}}`) | single-pass only |
| `*{7*7}` | SpEL selection/projection context (Thymeleaf `*{}`) | — |

⚑ Put probes in the context's native wrapper. A Struts param often needs the *raw* value
(the framework wraps it), a tag attribute needs `%{7*7}`, a SpEL `@Value` needs `#{7*7}`.

**Step 2 — which engine?** Disambiguate `${}`/`#{}` collisions:

- **`${7*'7'}`** → OGNL/SpEL coerce `'7'`→7 and return `49`; Jinja2/Twig would return
  `7777777` (string repeat). This separates **Java EL from template-engine SSTI**.
- **`#{T(java.lang.Math).random()}`** evaluates → SpEL (the `T(...)` type operator is
  SpEL-only). An OGNL engine errors on `T(...)`.
- **`%{#context}`** dumps/accepts the OGNL context map → OGNL confirmed.
- **`${pageContext}`** or `${applicationScope}` returns a non-empty object → JSP-EL.
- **`script::1+1`** → `2` or an MVEL error class → MVEL (Unomi-style).

**Step 3 — read the error class** (most reliable single tell):

| Error substring in response/logs | Engine |
|-----------------------------------|--------|
| `ognl.`, `OgnlException`, `MethodFailedException`, `NoSuchPropertyException` | **OGNL** |
| `org.springframework.expression.spel.SpelEvaluationException`, `SpelParseException` | **SpEL** |
| `javax.el.ELException`, `jakarta.el.ELException`, `PropertyNotFoundException` | **JSP/Jakarta EL** |
| `org.mvel2.CompileException`, `PropertyAccessException` (mvel2) | **MVEL** |
| `freemarker.`, `velocity`, `Jinja`, `Twig` | → this is **SSTI**, see `../ssti` |

---

## EL injection vs SSTI vs XSS — telling them apart

- **`7*7 → 49` on the server** = server-side expression eval → **EL injection or SSTI**.
  Decide by engine (above). If it's a template engine (`../ssti`), if it's OGNL/SpEL/EL/
  MVEL, stay here.
- **`7*7` echoed verbatim but `<svg onload>` executes in the browser** = **XSS**, not EL.
- **`${7*7}` → `49` *and* the value is also HTML-reflected** = you may have **both**: EL
  injection server-side plus an XSS sink. Report the higher-impact one (EL → RCE) and note
  the XSS.
- ⚑ **A value can be EL-evaluated with no visible reflection** (e.g. a Struts error path,
  a Spring Data query filter, an MVEL rule). Treat *silent* behaviour changes and
  time/OOB signals as positive — see `07` (blind).

> Next: `02-ognl-struts.md` for the OGNL/Struts machinery and CVE arc, or jump straight to
> the `03-techniques-catalog.md`. Engine confirmed non-Java-EL? → `../ssti`.
