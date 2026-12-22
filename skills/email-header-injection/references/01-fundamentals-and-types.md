# Fundamentals & Types

Email injection is the mail-protocol branch of CR/LF injection. To exploit it you
need three things straight: **how an RFC 5322 message is laid out**, **how a web
app actually turns your input into mail (or an IMAP command)**, and **which of
the six variants you are looking at**. CR/LF byte semantics and the delimiter-
form ladder are shared with `../crlf-injection` (`01`, `05`) — read those once;
this file is the mail-specific layer on top. Legend: `‹…›` · `▸` · `⚑` · `★`.

---

## 1. RFC 5322 message structure (the thing you are forging)

An Internet message is **headers**, then **one blank line**, then the **body**:

```
From: App <noreply@app.test>\r\n
To: user@victim.test\r\n
Subject: Welcome\r\n
\r\n                          <-- the blank line (CRLF CRLF) ends the header block
This is the body.\r\n
```

Rules that matter for injection:

- **Each header is `Name: value` terminated by CRLF.** Inject a CRLF into a value
  and everything after it becomes a **new header line** (or, after a second CRLF,
  the **body**).
- **Header field names** are case-insensitive, letters/digits/`-` only, no space
  before the colon.
- **Folding (obs-fold):** a header value may continue on the next line if that
  line starts with SP or HT (`\r\n `). Legacy parsers honor it; it is also a
  filter-bypass primitive (`03` §I).
- **The body is opaque** unless MIME structure says otherwise. `Content-Type:
  multipart/...; boundary="X"` turns the body into parts delimited by `--X`,
  which is what lets you inject **attachments** (`04`).
- **Envelope vs header.** The SMTP *envelope* (`MAIL FROM`, `RCPT TO`) decides
  who actually receives the mail and is **separate** from the visible
  `From:`/`To:` *headers*. This split is why a hidden `Bcc:` works (added as an
  envelope recipient, invisible in the delivered headers) and why spoofing the
  `From:` header is independent of the envelope sender (`Return-Path`).

⚑ **CR vs LF in mail.** The spec says CRLF, but real stacks are lenient. PHP
`mail()` joins additional headers and many Unix MTAs terminate header lines on a
**bare LF (`\n`)**. So **lone `%0a` is the primary mail injection byte** — test
it before `%0d%0a`.

---

## 2. How web apps build mail (every sink class)

### a) PHP `mail()` (the classic) ★
```php
mail(string $to, string $subject, string $message,
     string $additional_headers = "", string $additional_params = "");
```
- `$to`, `$subject`, **`$additional_headers`** are written into the message —
  CR/LF in any of them → **header/body injection**.
- **`$additional_params`** (5th arg) is appended to the **`sendmail` command
  line**. User input here → **argument injection** (sendmail `-X`/`-C`/`-O`) →
  file write / RCE. PHP runs the command through `escapeshellcmd()` (blocks
  shell metacharacters) but that does **not** stop adding new `sendmail` flags
  (`05`). [Sonar: *Why mail() is dangerous in PHP*](https://www.sonarsource.com/blog/why-mail-is-dangerous-in-php/)

### b) sendmail / qmail-inject / `popen("sendmail ...")`
Apps that shell out to the MTA directly. Same two risks: CR/LF into the piped
message (header/body) and metacharacter/flag injection into the argv.

### c) SMTP libraries / direct SMTP sockets
`PHPMailer`, `SwiftMailer`/`symfony/mailer`, `Nodemailer`, Python `smtplib`,
Java `JavaMail`, Rails `ActionMailer`, `.NET SmtpClient`. These speak SMTP to an
MTA. Two risk surfaces:
- **Field → header** (From/Reply-To/Subject/custom) written into the DATA block →
  header/body injection if the lib doesn't sanitize.
- **Field → SMTP command** (envelope address) → **SMTP command injection** if
  CR/LF reaches the live command stream.
- Pre-2017 `PHPMailer`/`SwiftMailer`/`zend-mail` that use the **sendmail**
  transport pass the sender into `mail()`'s 5th arg → the CVE-class RCE (`05`).

### d) Transactional email APIs (SendGrid, Mailgun, SES, Postmark)
JSON/HTTP, so classic CRLF rarely frames a new header. But **template-variable
injection**, extra JSON recipient fields, and header-override fields
(`h:Reply-To`, custom headers) can still inject headers/recipients if the app
forwards user input into them unvalidated (`02`).

### e) Webmail front-ends → IMAP/POP3 back-end
SquirrelMail-style apps build **IMAP commands** from `mailbox`, `uid`, search,
sort, and auth parameters. CR/LF there → **IMAP command injection** (`05`).

---

## 3. Where user input reaches a header / command

The recurring pattern: a field the user "obviously" controls (their name, their
email, a subject, a message) is concatenated into a header or command:

```php
$headers = "From: " . $_POST['email'] . "\r\n";      // email → From header
mail($to, $subject, $msg, $headers);                 // CRLF in email = extra headers
```
```php
mail($admin, "Contact from ".$_POST['name'], $_POST['msg']);  // name → Subject
```

Any of `name`, `email`, `subject`, `reply-to`, `phone`, `company`, even a
`display name` rendered into `From: "‹name›" <addr>` is a candidate. See `02`
for the full inventory.

---

## 4. CR/LF in the mail context vs the HTTP context

| | HTTP (`../crlf-injection`) | Mail (here) |
|---|---|---|
| Delimiter | `\r\n` ends a header; `\r\n\r\n` ends headers | same |
| Preferred byte | often needs full `\r\n` | **lone `\n` usually enough** ★ |
| Primary impact | split response / forge HTTP header | extra recipient, spoof sender, new body, protocol command, sendmail flag |
| Oracle | raw HTTP response headers | **the delivered email + SMTP/IMAP server reply** |
| Reflection | usually reflected in HTTP | usually **blind** (seen only in the inbox) |

---

## 5. The six variants (what this skill enumerates)

1. **Header injection** — add/override arbitrary headers (`04`): the umbrella
   that contains the next two.
2. **Recipient injection** — a *kind* of header injection that adds
   `Bcc`/`Cc`/extra `To` → silent recipients, spam & phishing relay (`04`/`06`).
3. **Body (content) injection** — `\n\n` jumps into the body; replace or append
   content, inject phishing text/links (`04`).
4. **MIME / attachment injection** — inject `Content-Type: multipart` + a
   boundary + a new part → attach files / HTML parts the app never intended
   (`04`).
5. **SMTP command injection** — CR/LF into a live SMTP stream executes
   `MAIL FROM`/`RCPT TO`/`DATA` you supply (`05`).
6. **IMAP command injection** — CR/LF into a webmail→IMAP command runs arbitrary
   IMAP (mailbox/search/auth, pre-auth bypass) (`05`).

Plus the escalation special case that sits beside them:
7. **Mailer argument injection → RCE** — not a header at all, but injection into
   the MTA's **command-line arguments** (PHP `mail()` 5th param; PHPMailer/
   SwiftMailer/zend-mail CVEs) → sendmail `-X` logfile write → webshell (`05`).

---

## 6. Standards, IDs & background (for the report)

- **OWASP WSTG-INPV-10** — *Testing for IMAP/SMTP Injection* (old ID
  OTG-INPVAL-011). [owasp.org](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection_Testing/10-Testing_for_IMAP_SMTP_Injection)
- **CWE-93** Improper Neutralization of CRLF Sequences · **CWE-147** Improper
  Neutralization of Input Terminators · **CWE-88** Argument Injection (the
  sendmail/`mail()` 5th-arg class) · **CWE-77** Command Injection.
- **CAPEC-183** — *IMAP/SMTP Command Injection* (usually assumes an
  authenticated user for webmail IMAP). [capec.mitre.org](https://capec.mitre.org/data/definitions/183.html)
- RFC 5322 (message format), RFC 5321 (SMTP), RFC 3501 (IMAP4rev1), RFC 2045–2047
  (MIME + encoded-word). These define the exact delimiters you abuse.
