# GraphQL Fundamentals (for attackers)

What you need to model before attacking: the **schema** (the map), the **operations**
(queries/mutations/subscriptions), the **resolvers** (the sinks), the **endpoints** and
**transports** (how you reach them), and the **engine** (which defaults and CVEs apply).
Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## Schema, types, fields

A GraphQL service is one strongly-typed schema. Everything you can touch is a field on a
type; your query is a *tree* of field selections the server resolves node-by-node.

- **Object types** — `User`, `Product`, `Order`; have fields (scalars + links to other types).
- **Scalars** — `Int Float String Boolean ID`, plus custom (`DateTime`, `JSON`, `Upload`).
  ⚑ **Scalars are injection carriers** — whatever the resolver does with the string is the sink.
- **Root types** — `Query` (reads), `Mutation` (writes), `Subscription` (streams). Their
  presence/names come from `__schema{queryType mutationType subscriptionType}`.
- **Input types** — `input CreateUserInput{...}`; the argument shape for mutations. Extra
  input fields the UI never sets = **mass-assignment / BOPLA** candidates (role, isAdmin).
- **Interfaces & unions** — `node(id:ID!): Node` returns the `Node` interface; `... on User`
  inline fragments pick concrete type fields. Central to relay-style IDOR.
- **Enums, directives** — `@include(if:)`, `@skip(if:)`, `@deprecated`; custom directives
  (`@auth`) sometimes gate fields and can be probed/overloaded.

```graphql
type Query { me: User, user(id: ID!): User, products(first: Int): [Product!]!, node(id: ID!): Node }
type Mutation { login(user:String!,password:String!): AuthPayload, deleteUser(id: ID!): Boolean }
type User { id: ID!, name: String, email: String, isAdmin: Boolean, orders: [Order!]! }
```

## Operations

**Query** (read):
```graphql
query { me { id name email } products(first: 3) { id name } }
```
**Mutation** (write — the BFLA surface):
```graphql
mutation { login(user:"‹you›", password:"‹pw›") { token } }
```
**Subscription** (stream, usually over WebSocket — `graphql-ws`/`subscriptions-transport-ws`):
```graphql
subscription { newMessage(room:"‹id›") { body } }
```

**Operation anatomy you will abuse:**
- **Aliases** — `a: user(id:1){name}  b: user(id:2){name}` — rename fields so the *same*
  field appears many times in one request (→ rate-limit/DoS/brute, `03` §D/§E).
- **Variables** — `query($id:ID!){user(id:$id){email}}` with `{"id":"3"}` — move your
  payload into the JSON `variables` object (WAF evasion + typed injection, `06`).
- **Fragments** — `fragment F on User{email} ...F` — reuse selections; self/mutual
  reference → circular-fragment DoS (`05`).
- **Directives** — `field @include(if:true)` — repeat/overload to stress the parser (`05`).
- **operationName** — picks which named operation in a multi-operation document runs (`06`).

## Resolvers — the sinks

Each field has a resolver: a server function that produces the field's value. It may run a
**DB query** (→ SQLi/NoSQLi, `../sqli`), make an **HTTP request** (→ SSRF, `../ssrf`),
**shell out** (→ OS command injection, `../command-injection`), **read a file** (→ LFI),
or **check authorization**. Two truths drive almost every GraphQL bug:

1. **Authorization is per-resolver and often missing on nested/by-id resolvers.** The
   server may authorize `me` but resolve `user(id:‹other›)` or `me{orders{...}}` without
   re-checking ownership (→ BOLA, `04`).
2. **The resolver trusts its argument.** A `where`/`id`/`filter`/`url` argument flows into
   the backend verbatim unless the dev parameterized/validated it (→ injection, `06`).

## Endpoints

Sweep these (POST `{"query":"{__typename}"}`):

```
/graphql            /graphql/            /api/graphql        /graphql/api
/api                /v1/graphql          /v2/graphql         /query
/graphql/console    /graphql/v1          /gql                /index.php?graphql
/graphiql           /graphql/graphiql    /playground         /altair
/subscriptions      /v1/graphql (Hasura) /console (Hasura)   /.netlify/functions/graphql
```
⚑ If a path 404s, retry with a `/v1` (or `/v2`) suffix. ⚑ Non-GraphQL endpoints can
return a "query not present" error that *looks* GraphQL-ish — confirm with a real
`__typename` response, not just a non-404.

**IDE/console surfaces** (often unauthenticated, huge recon win): **GraphiQL**,
**GraphQL Playground**, **Apollo Sandbox**, **Altair**, **Hasura Console**, **Banana Cake
Pop** (HotChocolate). These usually auto-run introspection — load the explorer and read
the schema for free.

## Transports

| Transport | Shape | Why it matters |
|-----------|-------|----------------|
| **POST JSON** ★ | `{"query":"...","variables":{...},"operationName":"..."}` | the default; `Content-Type: application/json` |
| **GET** | `?query=‹urlenc›&variables=‹urlenc›` | bypasses POST-only introspection blocks; enables **CSRF** & cache poisoning |
| **form-urlencoded POST** | `Content-Type: application/x-www-form-urlencoded`, body `query=...` | browser can send cross-site → **CSRF**; dodges JSON-only filters |
| **multipart** | `graphql-multipart-request` (file uploads) | `map`/`operations` fields; upload-scalar abuse |
| **WebSocket** | `graphql-ws` / `subscriptions-transport-ws` | subscriptions; auth sometimes only at connection init |
| **Array batch** | `[{"query":...},{"query":...}]` | N operations, 1 request → rate-limit/WAF bypass (`05`) |

⚑ A server that accepts GET or form-urlencoded for *mutations/state-changing* ops is
CSRF-able and often introspection-bypassable. Always test all three methods.

## Common engines (fingerprint first — `02` §A)

| Engine | Lang | Tells / defaults | Attacker notes |
|--------|------|------------------|----------------|
| **Apollo Server** | JS/TS | `"Did you mean"` suggestions; `PersistedQueryNotFound`; `@apollo/*` | suggestions leak schema even with introspection off; APQ (`extensions.persistedQuery`); v4 batching off by default; CVE-2025-32032 router nested-fragment DoS |
| **GraphQL Yoga / Envelop** | JS/TS | Yoga error format; GraphiQL at `/graphql` | plugin-based limits; often lax defaults |
| **graphql-ruby** | Ruby | `"Field '‹x›' doesn't exist on type"` | max_depth/max_complexity opt-in; common in Rails apps |
| **graphene** | Python | Django/Flask integration; specific `"Cannot query field"` wording | introspection on by default; Relay `node(id:)` global IDs |
| **graphql-java** | Java | `"Validation error of type FieldUndefined"` | Spring; instrumentation-based cost limits opt-in |
| **Hasura** ★ | Haskell | `/v1/graphql`, `/console`; `x-hasura-*` headers; `_eq/_like/_regex` filter args | auto-generated CRUD + rich filter operators = boolean oracles & auto BFLA (`03` §H) |
| **PostGraphile** | JS | PostgreSQL-backed; `nodeId` relay IDs; `condition`/`filter` plugin | auto-generated mutations; RLS-dependent authz |
| **HotChocolate** | .NET | Banana Cake Pop; `/graphql` | filtering/sorting middleware → oracle-style filters |
| **Ariadne / Strawberry** | Python | schema-first / code-first Python | check introspection + suggestion defaults |
| **AWS AppSync** | managed | `x-api-key`; `.appsync-api.*.amazonaws.com` | API-key vs Cognito/IAM authz confusion; resolver VTL injection |
| **WPGraphQL** | PHP | WordPress; `/graphql` | known BFLA/disclosure CVEs; mutation access for read-only users |

See `02` for turning these tells into a confirmed fingerprint with `graphw00f`.
