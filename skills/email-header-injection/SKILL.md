---
name: email-header-injection
description: >-
  Deep reference for finding and exploiting email injection in web apps during
  authorized testing. Covers mail header injection (inject Bcc/Cc/extra
  recipients for silent spam relay, override To/From/Reply-To/Return-Path/Sender
  for spoofing and phishing), body injection via double-CRLF, MIME/multipart and
  attachment injection, Subject and RFC 2047 encoded-word tricks, SMTP command
  injection (web-to-SMTP: MAIL FROM/RCPT TO/DATA), IMAP command injection in
  webmail (mailbox/search/auth, pre-auth bypass), and mailer argument injection
  to file-write/RCE (PHP mail() 5th parameter → sendmail -X logfile webshell,
  -C altconfig, -O/-OQueueDirectory, plus PHPMailer CVE-2016-10033/10045,
  SwiftMailer CVE-2016-10074, zend-mail CVE-2016-10034 "PwnScriptum"). Includes
  every injection point (contact/feedback/signup/reset/invite/newsletter forms,
  name/subject/reply-to fields, mail() params, webmail IMAP), a catalog of 60+
  techniques, WAF/validation-bypass (lone LF, double-encode, folding, RFC 2047,
  FILTER_VALIDATE_EMAIL bypass), payload libraries, tooling, and impact
  escalation with a reporting checklist. Cross-references crlf-injection for
  shared CR/LF mechanics. Use for email/SMTP/IMAP-injection hunting, payload
  crafting, filter bypass, triage, and writeups on in-scope / lab / CTF targets.
---

# Email Header Injection (Mail / SMTP / IMAP Injection)

> **Authorization.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab,
> CTF). Use your own addresses and collaborator host; keep PoCs scoped and
> non-destructive — **demonstrate the injection; never blast real recipients**.
> Anything that could actually relay spam or send real mail is marked
> lab/authorized-only.

Email injection is CRLF injection aimed at a **mail protocol**. A web app takes
untrusted input (a name, a subject, a "from" address, a mailbox name) and writes
it into an **RFC 5322 message**, into the arguments of the local `sendmail`
binary, or into a live **SMTP**/**IMAP** command stream — **without stripping
CR/LF or validating the value**. Because `\r\n` is the structural delimiter that
ends a header line (and `\r\n\r\n` ends the header block and starts the body),
one injected newline lets you forge headers, add silent recipients, rewrite the
sender, replace the body, attach files, inject protocol commands, or — through
the local MTA's command line — write a file and get **RCE**. The bug is always
the same shape: **untrusted input reaches a line-delimited mail sink without
CR/LF neutralization or value validation.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- add a silent **Bcc/Cc** or extra **To** recipient to a server-sent mail
  (contact form, invite, password reset, newsletter) → **spam/phish relay**,
- **override From / Reply-To / Return-Path / Sender** → sender **spoofing** and
  phishing from the victim's own trusted domain/IP,
- inject the **message body** (double-CRLF) or a **MIME multipart +
  attachment** into a transactional email,
- smuggle commands into a **web-to-SMTP** flow (`MAIL FROM`/`RCPT TO`/`DATA`),
- inject **IMAP** commands in a webmail client (mailbox/search/auth, pre-auth),
- turn PHP `mail()`'s 5th parameter (or a vulnerable PHPMailer/SwiftMailer/
  zend-mail version) into a **sendmail argument injection → file write / RCE**,
- bypass a filter that strips one newline form or a weak address validator.

## The one mental model

```
INPUT (name · subject · email addr · mailbox · search)
   →  [app builds a mail artifact]
   →  SINK one of:
        • RFC 5322 header/body passed to mail() / an SMTP lib        (header/body/MIME injection)
        • the 5th arg (additional_parameters) of mail() → sendmail   (argument injection → file write/RCE)
        • a live SMTP command stream to an MTA                       (SMTP command injection)
        • a live IMAP command stream to a mail store (webmail)       (IMAP command injection)
   →  PARSER splits on CR / LF / CRLF  →  forged header · extra recipient · new body · injected protocol command · extra sendmail flag
```

Your job: *does the sink preserve `\r` and/or `\n` (or accept dangerous
argument/metacharacters), and does the downstream parser treat them as a
delimiter?* A value that is inert in an HTML field is lethal the moment it lands
un-neutralized in a `To:` header or an `RCPT TO` command. **The delimiter (and
the address validator) is everything.**

> **Shared mechanics live in `../crlf-injection`.** CR/LF byte semantics, the
> line-break-form ladder (`%0d%0a` → lone `%0a` → `%0d` → `%250d%250a` →
> unicode `%E5%98%8A`), folding, and decode-order bypasses are identical here.
> This skill does **not** re-derive them — it applies them to the mail context.
> ⚑ In mail, a **lone LF (`\n` / `%0a`) is usually enough** and often more
> reliable than full CRLF: PHP's `mail()` and many MTAs terminate header lines
> on bare `\n`. Test `%0a` first in mail contexts.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | RFC 5322 header/body structure, how apps build mail (`mail()`/sendmail/SMTP libs/API), where user input hits headers, CR/LF in the mail context, SMTP vs IMAP injection, the six variants |
| `references/02-injection-points.md` | Every sink: contact/feedback/signup/reset/invite/newsletter forms, name/subject/reply-to fields, `mail()` parameters, webmail IMAP params — how to find each |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-header-and-body-injection.md` | Bcc/Cc/extra-To, From/Reply-To/Return-Path/Sender override, arbitrary headers, double-CRLF body injection, MIME/multipart & attachment injection, Subject + RFC 2047 encoded-word tricks |
| `references/05-smtp-imap-and-mailer-arg-injection.md` | SMTP command injection (RCPT/MAIL/DATA), IMAP command injection in webmail (mailbox/search/auth, pre-auth), PHP `mail()` 5th-arg / sendmail `-X`/`-C`/`-O` → file write/RCE, PHPMailer/SwiftMailer/zend-mail CVE mechanics |
| `references/06-exploitation-and-impact.md` | Spam/phishing relay, sender spoofing, body/content injection, attachment delivery, sendmail-arg → RCE/webshell, data exfil, reporting checklist + severity |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste payload library |
| `references/08-methodology-and-tools.md` | Detection workflow + tooling (Burp, swaks, a Python SMTP/IMAP test harness, nuclei/gf) |

## Fast triage decision tree

1. **Does the app send mail on my input, or talk to IMAP?** Contact/feedback,
   "email this to a friend", invite, signup confirmation, password reset,
   newsletter subscribe, report/export-by-email → **mail-building** sink.
   Webmail (read/search/move messages) → **IMAP** sink. A multi-field flow that
   hits a remote MTA directly → **SMTP** sink.
2. **Plant a canary line break + marker** into each field. Use **lone LF first**:
   `name=John%0aX-Canary-zqxj9:1` (header), `subject=hi%0aBcc:‹you›@oast.site`
   (recipient), `email=a@a.test%0d%0aRCPT TO:<‹you›@oast.site>` (SMTP),
   `mailbox=INBOX%0d%0aV1 CAPABILITY%0d%0a` (IMAP). **Receive on your own
   mailbox / collaborator**, not the raw HTTP response — most impact is only
   visible in the delivered message or the MTA/IMAP reply.
3. **Which delimiter form survives?** Probe `%0a` → `%0d%0a` → `%0d` →
   `%250d%250a` → unicode (`../crlf-injection` `05`) one at a time.
4. **What kind of sink is it?** If a forged header/recipient appears →
   header/recipient injection (`04`). If an injected SMTP/IMAP command executes
   → command injection (`05`). If the app is PHP `mail()` with a user-influenced
   `-f`/5th param, or a pre-2017 PHPMailer/SwiftMailer/zend-mail → try **argument
   injection → file write/RCE** (`05`, lab/authorized-only).
5. **Minimal forged artifact → then weaponize + escalate** (`06`).

## Core principles that save requests

- **Receive, don't just reflect.** The delivered email (full source/headers) and
  the SMTP/IMAP server reply are your oracle — set the destination to an inbox or
  OAST host you control and read the raw message.
- **Lone `\n` beats `\r\n` in mail.** Always try `%0a` alone first.
- **Recipient injection ≠ body injection ≠ command injection.** Adding one
  `Bcc:` is already a reportable spam-relay / spoofing bug — you don't need the
  full body split for impact. Reach for `\n\n` only when you want to control the
  body/MIME.
- **A weak address validator is the real bug.** `FILTER_VALIDATE_EMAIL` and
  naive regexes pass quotes, spaces, and backslashes that let you reach sendmail
  args — see `05`/`03` §I.
- **Blind is normal here.** You rarely see the email in the HTTP response; route
  it to your inbox/collaborator and treat silence in HTTP as expected.
- **Mark anything live.** Demonstrate the injected header/recipient with a single
  self-targeted message; never configure a payload that fans out to real
  recipients.

## Impact ladder (what to aim for in a report)

reflected `%0a` in a mail field (info) → **inject one header** → **silent
Bcc/Cc / extra recipient** (spam & phishing relay from a trusted sender) →
**override From/Reply-To/Return-Path** (sender **spoofing**, reply hijack) →
**body / MIME / attachment injection** (deliver attacker content & malware from
the victim's domain, defeating SPF/DKIM alignment because the server signs it) →
**SMTP command injection** (arbitrary mail, open-relay-like abuse) → **IMAP
command injection** (read/alter other mailboxes, auth bypass) → **sendmail
argument injection → arbitrary file write → webshell / RCE** (the top rung).
Always state the *highest demonstrated* rung with a safe, self-targeted PoC.

### Symbols legend (used across all files)

- `‹…›` — placeholder you replace with a real value (`‹you›@oast.site`, `‹CANARY›`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-quirk note.
- `★` — high-signal / frequently-works-in-the-wild.
