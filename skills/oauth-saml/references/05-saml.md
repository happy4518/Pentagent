# SAML 2.0 — Signature Validation & Assertion Attacks

SAML is XML-based SSO: an **IdP** issues a **signed XML assertion** of identity; the **SP**
consumes it at its **Assertion Consumer Service (ACS)**. Almost every SAML bug is the same
shape: **a gap between the element whose signature is verified and the element whose identity
is read.** Foundation: the XSW taxonomy in
[Somorovsky et al., *On Breaking SAML: Be Whoever You Want to Be* (USENIX 2012)](https://www.usenix.org/system/files/conference/usenixsecurity12/sec12-final91.pdf),
[HackTricks SAML](https://book.hacktricks.xyz/pentesting-web/saml-attacks), and recent
library CVEs in [PortSwigger "The Fragile Lock"](https://portswigger.net/research/the-fragile-lock).
Legend: `‹…›` placeholder · `▸` · `⚑` · `★`. Use your **own** test IdP/SP.

---

## §1 — The flow (SP-initiated, HTTP-POST binding)

```
1. User → SP: GET /protected
2. SP → User: 302 to IdP with ?SAMLRequest=‹deflate+b64 AuthnRequest›&RelayState=‹return›
3. User authenticates at IdP
4. IdP → User: auto-POST form to SP ACS:  SAMLResponse=‹base64 XML›  RelayState=‹return›
5. SP validates signature + conditions, reads <NameID>, logs the user in
```
**IdP-initiated** skips 1–2: the IdP POSTs an unsolicited `SAMLResponse` to the ACS (no
`InResponseTo`). This is the weaker mode — see §9.

**Decode a `SAMLResponse`:** it is base64 (POST binding) or deflate+base64 (redirect binding).
```bash
echo '‹SAMLResponse›' | base64 -d | xmllint --format -        # POST binding
echo '‹SAMLRequest›'  | base64 -d | python3 -c 'import sys,zlib;sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read(),-15))'  # redirect (deflate)
```

**Response anatomy (what to target):**
```xml
<samlp:Response ID="_resp" Destination="https://sp/acs" InResponseTo="_req">
  <saml:Issuer>https://idp</saml:Issuer>
  <ds:Signature>…over Response or Assertion…</ds:Signature>   ← what is signed?
  <samlp:Status><samlp:StatusCode Value="…:Success"/></samlp:Status>
  <saml:Assertion ID="_asrt">
    <saml:Issuer>https://idp</saml:Issuer>
    <saml:Subject>
      <saml:NameID>victim@‹target›</saml:NameID>              ← the identity you want to change
      <saml:SubjectConfirmationData Recipient="https://sp/acs" NotOnOrAfter="…" InResponseTo="_req"/>
    </saml:Subject>
    <saml:Conditions NotBefore="…" NotOnOrAfter="…">
      <saml:AudienceRestriction><saml:Audience>https://sp/entityid</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement .../>
  </saml:Assertion>
</samlp:Response>
```

---

## §2 — Always test these first (cheapest → costliest)

1. **Signature exclusion** — delete `<ds:Signature>`, edit `<NameID>`, resubmit. If accepted,
   done. (§3)
2. **Unsigned-assertion acceptance** — sign only the Response, swap an unsigned Assertion. (§3)
3. **Comment injection** — valid signature, lie about the `NameID` via a comment. (§6)
4. **XSW1–8** — keep a valid signature, make the SP read a forged element. (§4)
5. **Key/algorithm confusion** — re-sign with your own cert the SP doesn't pin. (§5)
6. **XXE / parser abuse** — if XML is parsed before/without signature enforcement. (§7)
7. **Logic** — Recipient/Audience/time/InResponseTo/replay not enforced. (§8–§9)

---

## §3 — Signature exclusion & unsigned assertions

**▸ Signature exclusion ★.** Remove the entire `<ds:Signature>` node. Many SPs only *validate*
a signature if one is present (`if (sig) verify(sig)`), so **no signature = no check**. Edit
`<NameID>` to the victim, re-base64, POST.
```xml
<saml:Assertion ID="_asrt"><saml:Subject>
  <saml:NameID>admin@‹target›</saml:NameID></saml:Subject> ... </saml:Assertion>
<!-- no <ds:Signature> anywhere -->
```
SAML Raider's **"Remove Signatures"** does this in one click. CVE class e.g.
[CVE-2020-12676 FusionAuth](https://www.redfoxsec.com/blog/saml-raider-exploiting-and-securing-saml-authentication).

**▸ Unsigned-assertion acceptance.** The SP verifies the **Response** signature (or a stale
cached one) but then reads an **unsigned inner Assertion** — or is happy with an assertion
signed by *no one*. Replace/add an unsigned `<Assertion>` with your `NameID`. This is the
root cause behind node-saml **CVE-2025-54369** (valid signature existed but didn't cover the
processed assertion) and samlify **CVE-2025-47949**.

---

## §4 — XML Signature Wrapping (XSW1–XSW8)

XSW keeps a **genuinely valid** signature in the document but restructures the XML so the
**signature-verification** code and the **identity-extraction** code look at *different*
elements. The verifier resolves the signed element by `ID`/reference and says "valid"; the SP
then reads the *first* `<Assertion>`/`<NameID>` it finds (or a different XPath) — which is
your forged one.

**Where each XSW puts the forged vs. signed element:**

| XSW | Signed element | Forged element placement |
|-----|----------------|---------------------------|
| **XSW1** | Response | forged **Response** added; signature wraps the original (Response-level sig) |
| **XSW2** | Response | XSW1 with the signature **detached** (reference-only), forged Response processed |
| **XSW3** | Assertion | forged `<Assertion>` as a **preceding sibling** of the signed one |
| **XSW4** | Assertion | like XSW3 but the signed assertion is a **child** of the forged one |
| **XSW5** | Assertion | signed assertion's referenced copy moved; forged assertion holds the real identity, original hidden in `<Extensions>` |
| **XSW6** | Assertion | original signed assertion relocated into the `<ds:Object>` of the signature inside the forged assertion |
| **XSW7** | Assertion | forged assertion placed in an `<Extensions>` block (schema loophole) carrying the valid ID |
| **XSW8** | Assertion | original assertion pushed into the `<ds:Object>` of the *original* signature; forged read as top-level |

**XSW3 template (most common win — assertion-level signing):**
```xml
<samlp:Response>
  <saml:Assertion ID="_forged">                         <!-- FORGED, read by SP, no sig -->
    <saml:Subject><saml:NameID>admin@‹target›</saml:NameID></saml:Subject>
    <saml:Conditions/><saml:AuthnStatement/>
  </saml:Assertion>
  <saml:Assertion ID="_orig">                            <!-- ORIGINAL, satisfies verifier -->
    <saml:Subject><saml:NameID>attacker@‹target›</saml:NameID></saml:Subject>
    <ds:Signature><ds:SignedInfo><ds:Reference URI="#_orig">…</ds:Reference></ds:SignedInfo>…</ds:Signature>
  </saml:Assertion>
</samlp:Response>
```
⚑ The forged assertion must be **schema-valid** and use an ID the SP's extractor selects
(usually the first match). Keep the original's `<ds:Signature>` byte-for-byte intact. Swap
which assertion comes first / nesting depth to hit different SP parsers.

**How to run it:** intercept the `SAMLResponse`, open **SAML Raider** → it auto-generates all
8 XSW variants from the captured document; send each, watch for a successful login as the
forged `NameID`. One of the eight usually lands because libraries differ in ID resolution vs.
DOM traversal. Modern parser-differential CVEs (ruby-saml **CVE-2024-45409** XPath flaw,
**CVE-2025-25291** two-parser mismatch, GitHub Enterprise **CVE-2025-23369** libxml2 caching)
are XSW's conceptual descendants — [PortSwigger "The Fragile Lock"](https://portswigger.net/research/the-fragile-lock)
bypassed signature validation in multiple popular libraries this way (demo vs GitLab EE 17.8.4).

---

## §5 — Signature algorithm / key confusion

**▸ Self-signed / unpinned key ★.** Generate your own cert+key, re-sign the modified assertion
with it, and replace the `<ds:KeyInfo>`/`<X509Certificate>` with yours. If the SP trusts any
embedded certificate instead of **pinning the IdP's** cert/thumbprint from metadata, it
validates against *your* key. SAML Raider: "Send Certificate" / self-sign then re-sign.

**▸ XML-signature HMAC confusion.** Some libraries that support HMAC `SignatureMethod` can be
tricked into verifying an HMAC "signature" using the IdP's **public** certificate bytes as the
shared secret (the SAML analogue of JWT HS/RS confusion). Downgrade `SignatureMethod` to
`hmac-sha1`/`hmac-sha256`.

**▸ Algorithm downgrade / weak digest.** Force `SignatureMethod`/`DigestMethod` to a broken
algorithm the SP still accepts; or strip `<ds:Transforms>` to change what's canonicalized.

---

## §6 — XML-comment (canonicalization) injection

Exclusive canonicalization **drops comments** before the signature is computed, so inserting a
comment inside a signed `<NameID>` **does not break the signature**. But a text-extraction
routine (e.g. `getTextContent` that stops at the first text node, or concatenates oddly) reads
a **different** value than the signer intended.
```xml
<!-- signed assertion unchanged; only NameID edited: -->
<saml:NameID>admin@‹target›<!---->.attacker@evil</saml:NameID>
<!-- canonicalized-for-signature: "admin@‹target›.attacker@evil" (still valid sig if it was over this) -->
<!-- but many SPs' text reader returns only "admin@‹target›" (stops at comment) → you become admin -->
```
To impersonate `admin@‹target›` when you legitimately hold `admin@‹target›.attacker@evil`,
split at the boundary with a comment. The Duo/CERT **VU#475445 (2018)** class; still recurs.
([SSOJet comment injection](https://ssojet.com/blog/saml-comment-injection-nameid).)
⚑ Exact split behavior depends on the parser's text-node handling — try the comment at
different positions (`ad<!---->min`, `admin<!---->@...`).

---

## §7 — XXE & parser abuse in SAML

The SP parses attacker-supplied XML, often **before** (or regardless of) signature
enforcement, so classic XXE applies — full detail in **`../xxe`**.
```xml
<?xml version="1.0"?>
<!DOCTYPE samlp:Response [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<samlp:Response>...<saml:NameID>&xxe;</saml:NameID>...</samlp:Response>
```
- **File read / SSRF** via SYSTEM/parameter entities (`http://169.254.169.254/...`,
  `file:///`). Out-of-band exfil via a parameter-entity DTD on your host.
- **Billion-laughs / entity-expansion DoS** (note, don't fire, on live targets).
- **DTD processing should be disabled**; its presence is the bug. Combine with signature
  stripping (§3) when signatures would otherwise be enforced after parse.

---

## §8 — Assertion-condition & binding validation (logic bugs)

Each of these is an *absent* check:
- **▸ Recipient / Destination / ACS not validated.** `SubjectConfirmationData@Recipient` or
  `Response@Destination` ignored → replay an assertion captured for SP-A against SP-B.
- **▸ Audience (`<AudienceRestriction>`) not validated.** SP doesn't confirm the `<Audience>`
  equals its own entityID → cross-SP assertion reuse.
- **▸ `NotBefore` / `NotOnOrAfter` not enforced.** Replay stale assertions long after issuance.
- **▸ `InResponseTo` missing / not matched.** No binding to the SP's `AuthnRequest` ID →
  inject an unsolicited/replayed response (IdP-initiated forgery). Conversely, requiring it
  blocks replay.
- **▸ Status / `StatusCode` not checked.** A failed authn with a forged `Success` status.
- **▸ `RelayState` open redirect / injection.** `RelayState` echoed into a redirect → open
  redirect, or XSS if reflected into HTML.

---

## §9 — Replay & IdP-initiated abuse

- **▸ No assertion-ID replay cache ★.** The SP doesn't remember used assertion IDs → **replay
  the same signed assertion** repeatedly (fresh sessions without the IdP). Devastating when
  combined with a captured assertion.
- **▸ IdP-initiated SSO accepted unsolicited.** If enabled, POST a crafted/replayed
  `SAMLResponse` to the ACS with no prior request — removes the `InResponseTo` defense and
  widens XSW/exclusion attacks.
- **▸ Issuer / entityID spoofing & IdP confusion.** The SP over-trusts the `<Issuer>` entityID
  or accepts assertions from any configured IdP → present an assertion from a weaker/attacker
  IdP for a victim at a stronger one.
- **▸ Metadata-URL SSRF.** SPs that fetch IdP metadata from a configurable URL → SSRF
  (collaborator → internal), and metadata poisoning swaps the trusted signing cert for yours.

---

## SAML test checklist

1. Decode `SAMLResponse`; identify **what is signed** (Response vs Assertion vs nothing) and
   **what carries identity** (`NameID`, attributes).
2. Signature exclusion → unsigned assertion → comment injection.
3. XSW1–8 via SAML Raider (fire all eight).
4. Key/algorithm confusion (self-signed re-sign; HMAC downgrade).
5. XXE / DTD (→`../xxe`).
6. Logic: Recipient, Audience, NotBefore/NotOnOrAfter, InResponseTo, replay-cache, Status.
7. IdP-initiated, issuer spoof, metadata SSRF.

> Forge an assertion for your **own** second test user and show the SP logs you in as them.
> Don't replay a real user's assertion; route any SSRF/XXE callout to your collaborator.
