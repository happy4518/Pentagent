# Injection Points

Email injection lives wherever a web app turns a user-supplied value into a mail
message, a `sendmail` command line, or a live SMTP/IMAP command. This file is the
inventory: *where* to look, *which field* carries the payload, and *what you
should receive* if it worked. Map every one of these before firing payloads.
Legend: `‹…›` · `▸` · `⚑` · `★`.

---

## 1. Mail-sending web features (header/body/recipient/MIME injection)

Every feature below causes the **server** to send an email built partly from your
input. Each is a candidate for recipient/header/body/MIME injection.

- **▸ Contact / feedback / "report a problem" forms ★.** The archetype. Fields:
  `name`, `email`, `subject`, `message`, `phone`, `company`. The `email` and
  `subject` fields almost always land in a header (`From:`/`Reply-To:`/
  `Subject:`). Highest hit-rate target.
- **▸ "Email this to a friend" / share / refer-a-friend ★.** User supplies
  recipient *and* a note — often both reach headers/body with little validation;
  purpose-built to send mail to an arbitrary address (spam relay by design, so
  injection widens it to many).
- **▸ Signup / account confirmation.** Your `name` and `email` echo into the
  welcome/verify mail. Display-name → `From: "‹name›" <...>`.
- **▸ Password reset / forgot-password.** The `email` (and sometimes a `username`
  or `Host`/`X-Forwarded-Host` header) builds the reset mail; a reset is a
  high-value target (host-header injection overlaps here — see
  `recon-info-disclosure`/`auth` skills).
- **▸ Invite / "add a teammate" / organization invite ★.** Invitee address +
  personal message; frequently a thin wrapper over `mail()`/an API with the
  inviter's name in `From`.
- **▸ Newsletter / mailing-list subscribe & unsubscribe.** `email` + sometimes
  `name`/`preferences`; bulk senders make injected Bcc/body especially impactful.
- **▸ Order/booking/shipping confirmations & receipts.** Name, address, order
  note fields rendered into a transactional template.
- **▸ Comment / review / support-ticket notifications.** Your content is emailed
  to staff/admin — a blind path into an internal inbox (plant markers).
- **▸ "Send report/export by email", calendar invites (ICS), e-signature
  requests.** Subject/recipient/body from user input.

**What to receive:** set the recipient (or Reply-To/your note) to an inbox or OAST
host you control and read the **full source** of the delivered message for forged
headers / extra recipients / injected body / attachments.

---

## 2. The specific fields that reach a header

Rank fields by how directly they hit a header and how weakly they're validated:

- **▸ Email-address fields** (`email`, `from`, `replyTo`, `cc`, `sender`) ★ —
  land in `From:`/`Reply-To:`/`Return-Path:` or the SMTP envelope. Weak
  validators (`FILTER_VALIDATE_EMAIL`, naive regex) pass quotes/spaces/backslash
  → also the gateway to **sendmail-arg injection** (`05`).
- **▸ Display-name / full-name fields** ★ — rendered into
  `From: "‹name›" <addr>` or `To: "‹name›" <addr>`; usually the *least* validated
  of all, and a CRLF here is pure header injection.
- **▸ Subject fields** ★ — written straight into `Subject:`; CRLF → new header;
  also the RFC 2047 encoded-word surface (`04`).
- **▸ Message/body fields** — already in the body, but a `\n\n` + MIME boundary
  can still inject a new MIME part/attachment (`04`).
- **▸ Phone / company / address / "how did you hear about us"** — secondary
  free-text fields that get concatenated into headers surprisingly often.

---

## 3. PHP `mail()` parameter positions

For a PHP target, identify which `mail()` argument your input reaches — it decides
the exploit class (`01` §2a, `05`):

- **▸ `$to` (arg 1)** — CRLF → inject headers/extra recipients ahead of the
  subject.
- **▸ `$subject` (arg 2)** — CRLF → header injection.
- **▸ `$additional_headers` (arg 4) ★** — the normal header-injection sink; CRLF
  adds Bcc/Cc/From/etc.
- **▸ `$additional_params` (arg 5) ★** — the **RCE** sink. If a `from`/`sender`
  value is concatenated into `"-f".$input` (or any user value reaches arg 5),
  you can inject `sendmail` flags `-X`/`-C`/`-O` → file write (`05`).

---

## 4. SMTP-sinks (web-to-SMTP command injection)

Apps that open an SMTP session to an MTA and place user input into a command:

- **▸ Envelope sender / recipient fields** that become `MAIL FROM:<...>` /
  `RCPT TO:<...>` — CRLF here injects extra `RCPT TO` (silent recipients) or a
  whole `DATA` block.
- **▸ "From name"/address passed to the lib's `setFrom`/`addAddress`** on an
  unsanitized version → header or command injection depending on the lib.
- **▸ Legacy / custom SMTP clients** and IoT/appliance mail config pages that
  build the SMTP conversation by string concatenation.

**What to receive:** the **SMTP server's reply codes** (250/550/503) in the app
response or logs, and a message delivered to your injected `RCPT TO`.

---

## 5. IMAP/POP3-sinks (webmail command injection)

Webmail front-ends that build IMAP commands from request parameters. The classic
SquirrelMail-style surface:

- **▸ `mailbox` / folder parameter ★** — reaches `SELECT`/`LIST`/`EXAMINE`
  (e.g. `read_body.php?mailbox=INBOX&...`). The canonical OWASP example sink.
- **▸ Message `uid`/`passed_id`/`startMessage`** — reach `FETCH`.
- **▸ Search / sort parameters** — reach `SEARCH`/`SORT` with a user string.
- **▸ Folder create/rename/delete/subscribe** — reach `CREATE`/`RENAME`/
  `DELETE`/`SUBSCRIBE` with a user-named mailbox.
- **▸ Auth parameters (user/pass) pre-auth ★** — on login forms that build
  `LOGIN "user" "pass"`; CRLF may inject commands **before authentication**
  (the pre-auth IMAP injection class). (`05`)

**What to receive:** an IMAP **tagged response** (`* CAPABILITY ...`, `A1 OK`,
`A1 BAD`) echoed into an error/debug message tells you the command executed.

---

## 6. Email-API sinks (SendGrid/Mailgun/SES/Postmark/Nodemailer)

JSON/HTTP, so raw CRLF rarely frames a header — but these still inject:

- **▸ Template variable injection** — user input substituted into a server-side
  template/subject can smuggle extra header-like content or break the template.
- **▸ Extra recipient fields** — if the app forwards a user-controlled `cc`/`bcc`
  array or a comma/semicolon-joined recipient string, you add recipients.
- **▸ Custom-header pass-through** — fields mapped to `h:X-...`/`headers{}` /
  `Reply-To` let you set arbitrary headers without CRLF.
- **▸ Newer Nodemailer/SMTP libs** — generally reject `\n` in addresses now, but
  the **display-name** and **subject** paths and `headers` object have had
  injection bugs; fingerprint the version.

---

## 7. Blind / second-order surfaces

Mail injection is usually blind — the message isn't in the HTTP response. Plant
**unique markers per field** and watch your inbox/OAST:

- Fields stored now, emailed later (profile name → later notification email).
- Admin/staff notification mails (support tickets, new-signup alerts, abuse
  reports) — your payload fires in an **internal** inbox.
- Values that feed scheduled digests/newsletters.
- `User-Agent`/`Referer`/`X-Forwarded-*` headers echoed into alert emails.

Use a distinct marker like `X-Loc-support-subject:1` / `+supportsubj@oast.site`
so a delivered message tells you exactly which field was vulnerable.

---

## Finding them fast

1. Walk every "we'll email you / email someone" feature; catalog each field.
2. For each field send a **lone-LF** canary that adds a marker header **and** a
   Bcc to your OAST (`%0aBcc:‹you›@oast.site%0aX-Canary-zqxj9:1`).
3. Check: did a marker header / extra recipient appear in the delivered mail? Did
   the SMTP/IMAP reply echo? → confirmed; go to `04`/`05`.
4. For PHP targets, probe whether a `from`/`email` value reaches the 5th
   `mail()` arg (error messages, `-f` echoes) → `05` RCE path.
