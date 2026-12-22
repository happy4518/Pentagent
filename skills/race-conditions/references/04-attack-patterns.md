# Attack Patterns — Every Race-Prone Surface, Worked

The catalog (`03`) names the techniques; this file walks the real surfaces end-to-end:
what the flow looks like, where the check-then-act gap is, how to fire it, and what
confirms it. Synchronization detail is in `05`; Turbo Intruder scripts in `07`. Legend:
`‹…›` placeholder · `▸` · `⚑` · `★`. **Every pattern mutates live state — throwaway/own
account, minimum burst, stop at the proof ceiling.**

---

## 1. Limit-overrun: coupon / gift-card / voucher multi-redeem ★

**Flow.** `POST /cart/apply-coupon {code}` → server: *check `code.used == false`* →
apply discount → *set `code.used = true`*. The gap between the check and the write is
the window.
**Attack.** Send 20× the apply-coupon request for one single-use code in parallel
(single-packet). All 20 read `used==false`; all 20 apply.
**Confirm.** Cart total drops by 20× the discount (→ free/negative). Minimize to 2 to
prove the race, then report "single-use discount applied N times".
**Variants.** Gift card (`redeem-giftcard`), voucher, store credit, "claim $N promo
credit", referral/invite code — identical shape, swap the endpoint. Reverb.com's
gift-card multi-redeem and the Starbucks gift-card case are this pattern.

## 2. Balance / withdrawal / transfer double-spend ★★

**Flow.** `POST /transfer {to, amount}` → *check `sender.balance >= amount`* → debit
sender → credit recipient. Read-modify-write without a row lock/transaction.
**Attack.** Fire 2–5 identical transfers (or withdrawals) of (near) the full balance in
parallel. Each reads the original balance, each passes the check, each commits.
**Confirm.** Recipient balance = N× amount while sender debited once, or sender goes
**negative**. This is the money shot — demonstrate with the *smallest* amount on your
own two accounts (A→B), one extra unit is enough. Never do this with real third-party
funds.
**Variants.** Cash withdrawal, refund re-claim (`refund` an order twice), wallet top-up
duplication, in-app currency purchase, crypto withdrawal. All are "edit a stored value
under check-then-act" (§C).

## 3. Points / loyalty / rewards

**Flow.** "Claim daily reward" / "redeem points" decrements a points balance or sets a
`claimed_today` flag.
**Attack.** Parallel-claim before the flag/decrement lands → claim many times for one
cost, or redeem a reward repeatedly.
**Confirm.** Points balance or reward count off by N. Same engine as §1, different
currency.

## 4. Vote / like / follow / rating inflation

**Flow.** One-per-user counter guarded by a `has_voted`/unique check that is
check-then-insert.
**Attack.** Parallel toggle/submit → counter increments multiple times for one user, or
multiple ratings bypass "one review per order".
**Confirm.** Public count/score moves by >1 for a single account. Lower severity alone;
note integrity impact (manipulated rankings, fake social proof).

## 5. OTP / 2FA / password brute via no-lock race ★

**Flow.** `POST /2fa/verify {code}` → *increment attempt counter* / *check counter <
limit* → compare `code` to stored OTP. If the counter is check-then-increment, a
parallel burst all reads the same low count.
**Attack.** Send a batch of OTP verify requests with **different candidate codes** in
parallel (Turbo Intruder, varying the body per request). The rate limit that should cap
you at 3–5 tries is bypassed; you can sweep large chunks of a 4–6 digit space.
**Confirm.** One request returns success/session for a code you didn't legitimately get,
or the attempt counter rises by far less than the number of guesses sent.
**Cross-ref:** this *is* the `../auth` skill's OTP/2FA-bypass and rate-limit-bypass
material (`auth/05-otp-2fa-mfa-bypass.md`, `auth/08-rate-limit-bypass.md`) — the race is
one bullet in that skill's "a limit is a design, not a wall" principle. Use this skill
for the synchronization, that skill for the full OTP/reset state-machine.

## 6. Single-use / one-time token reuse

**Flow.** Reset token / email-confirm token / magic link / nonce: *validate token* →
perform action → *mark token consumed*.
**Attack.** Submit the same token N× in parallel → the action runs N times (e.g. a
single reset link consumed for two state changes), or the "consumed" write loses the
race.
**Confirm.** The protected action committed more than once for one token.

## 7. Email / username uniqueness race ★

**Flow.** Registration: *`SELECT … WHERE email = ?`* (none found) → `INSERT`. No DB
`UNIQUE` constraint, or it's enforced only in app code.
**Attack.** Register the same email/username twice simultaneously. Both selects return
"free", both insert.
**Confirm.** Two accounts with the same identifier (query the profile/login), or an
overwrite of an existing account. Impact: identity collision, account takeover of the
"taken" handle, downstream authz confusion.

## 8. Account-creation dupes / multi-account from one invite

**Flow.** Invite/referral single-use → "create account" grants a bonus / consumes the
invite.
**Attack.** Race creation so one invite yields multiple rewarded accounts (§B12 + §D10).
**Confirm.** N accounts created / N bonuses from one single-use invite.

## 9. 2FA enable / disable race

**Enable.** Race the "confirm 2FA setup" step so the secret binds without a verified
code, or two secrets register — leaving a factor you control or an inconsistent state.
**Disable.** Race "disable 2FA" against the step-up/auth guard so protection is removed
without satisfying it. On a victim account (via another bug to reach the endpoint) this
strips MFA. **Demo on your own account.**
**MFA skip (sub-state).** Login sets the session, then sets "require 2FA" separately —
race a sensitive-page request against login to be served after auth but before step-up
(§D4). Cross-ref `../auth` 2FA section.

## 10. Cart / price / quantity race ★

**Flow (multi-endpoint).** Price is validated at one endpoint; charge happens at
another; quantity/price is mutable in between.
**Attack.** Race a quantity/price/currency change (or add-item) against checkout so you
pay the stale/lower amount, or oversell stock by racing `stock > 0` from multiple
sessions.
**Confirm.** Charged ≠ delivered (paid cheap basket, received expensive one) or stock
sold beyond availability. Align windows with connection warming / rate-limit stagger
(§A6/A7).

## 11. Invite / referral multi-use & trial reset

**Referral self-abuse.** Redeem one referral code across many parallel signups to stack
referrer bonuses or self-refer.
**Trial reset.** Race "reset/extend trial" or re-claim free credit so a per-account trial
is granted repeatedly.
**Confirm.** Multiple bonuses / multiple trials from one eligibility.

## 12. Approval / moderation race

**Flow.** Submit content → moderator/auto-check approves the *checked* version → publish.
**Attack.** Race an edit against the approval so the **published** version differs from
the **approved** one (approve benign, publish malicious), or run an action while status
is transiently "approved".
**Confirm.** Approved-state action reflects unapproved content. Chains to stored XSS /
policy bypass.

## 13. File upload-then-scan TOCTOU ★

**Flow.** Upload → AV/content scan → move to served location / mark safe.
**Attack.** Upload a benign file that passes the scan, then **overwrite/swap** it (or
race the move) in the window before it is served/executed, so malicious content is
served past the scan. Symlink variant: swap the path for a symlink between check and
file op.
**Confirm.** Malicious file served/executed although the scan passed. Chains to the
`file-upload` skill for the payload side.

## 14. Rate-limit overrun (general)

**Flow.** Any `check counter < limit` → `increment counter` guard (login, OTP, API
quota, invites-left, downloads).
**Attack.** Parallel burst all reads the same pre-increment count → act far more than
the limit allows. Underpins §5/§8/§11 and the `../auth` rate-limit-bypass material.
**Confirm.** Counter rises by far less than the number of accepted actions.

## 15. Session fixation / concurrent-session race

**Fixation.** Plant a known anonymous session on the victim, race their login so auth
binds to the attacker-known session → hijack. Session-based reset variant: two resets in
one session cross-wire token↔username (reset the victim with a token minted for you).
**Concurrent-session.** Race session issuance past a "max N sessions/devices" cap, or
race logout/invalidation so a session survives.
**Confirm.** Attacker-known session becomes authenticated as victim / more sessions than
the cap. Cross-ref `../auth` session section.

## 16. Multi-endpoint partial-construction (Kettle) ★

**Flow.** An object is created across several writes (`INSERT user` → later `UPDATE SET
password_hash`, `SET role`, `SET owner`). A window exists where a field is null/default.
**Attack.** Race an action that reads the half-built object: authenticate with a value
matching the uninitialized field (`{"password":null}` / `[]`), or claim/read the object
before ownership/ACL is set (§E3/E4).
**Confirm.** Login/action succeeds against the half-built state. This is the deepest
variant — pure sub-state exploitation.

## 17. Time-sensitive state (predictable timestamp)

**Flow.** A "random" token/password/OTP is seeded from the current time (seconds).
**Attack.** Trigger two token-generating requests in the same second (parallel) → tokens
collide or become predictable; derive the victim's secret from your own same-second
token.
**Confirm.** Two identical/predictable tokens from simultaneous requests.

---

## Cross-references (don't reinvent these)

- **OTP / 2FA / rate-limit / reset races →** `../auth` (the race is one bypass among many
  in that skill's state-machine treatment).
- **Pricing / workflow / coupon-logic races →** `../business-logic` (race is the timing
  vector; business-logic covers the flaw class and non-timing variants).
- **Single-packet / last-byte / HTTP/2 framing concepts →** `../request-smuggling`
  (shares the HTTP/2-framing and Turbo Intruder single-connection machinery; smuggling
  is a different bug but the low-level send primitives overlap).
- **Payload side of upload-scan TOCTOU →** `../file-upload`.
