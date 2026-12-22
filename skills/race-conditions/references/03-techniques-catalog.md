# Race-Condition Technique Catalog (55+)

The core of this skill. Each entry (`▸`) is a distinct technique: a concrete attack and
when to use it. Grouped §A–§E. Foundation is PortSwigger / James Kettle's
["Smashing the state machine"](https://portswigger.net/research/smashing-the-state-machine);
advanced entries draw on HackTricks, PayloadsAllTheThings, CVEs, and bounty writeups.
The catalog enumerates the **business-action × race-pattern matrix** plus every
detection/synchronization technique and sub-state class. Legend: `‹…›` placeholder ·
`▸` technique · `⚑` gotcha · `★` high-signal.

> **Count check:** §A 12 · §B 12 · §C 10 · §D 13 · §E 10 = **57** distinct techniques.
> Pick synchronization from §A; pick the attack from §B–§E by what the endpoint does.
> Worked end-to-end in `04`; synchronization detail in `05`.

> **⚑ Safety:** every entry below mutates real shared state when run live. Use a
> throwaway/own account and the minimum burst (2–3 requests) that proves the bug. A
> failed concurrency test can still overdraw a balance or corrupt a row.

---

## §A — Synchronization & detection primitives (*how* you fire)

**▸ A1. Serial baseline benchmark ★.** Send the group **in sequence (separate
connections)** first and record status/body/timing/side-effects. Without this control
you cannot recognize the race. *Use always, before any parallel send.*

**▸ A2. Burp Repeater "send group in parallel" ★.** Group tabs → *Send group in
parallel*; Burp auto-picks single-packet (HTTP/2) or last-byte sync (HTTP/1). *Use for
fast manual confirmation of limit-overrun/double-spend.*

**▸ A3. HTTP/2 single-packet attack ★.** Withhold the final frame of 20–30 requests,
then release all final frames in one TCP packet → arrival spread ~1ms, jitter
eliminated. *Use whenever the target speaks HTTP/2 (`05`).*

**▸ A4. HTTP/1.1 last-byte synchronization.** Pre-send all but the last byte of each
request over one connection, then flush the last bytes together. *Use when the target
is HTTP/1-only (single-packet is HTTP/2-only).*

**▸ A5. Turbo Intruder gated queue ★.** `engine=Engine.BURP2`, `concurrentConnections=1`,
queue N requests with `gate='race1'`, then `openGate('race1')`. *Use for retries,
large volumes, staggering, or varying each request (`07`).*

**▸ A6. Connection warming.** Send a few harmless requests on the connection first
(Burp: *send group in sequence (single connection)*) so the first real request isn't
penalized by TLS/routing setup. *Use for multi-endpoint alignment and flaky first-hit.*

**▸ A7. Server-side latency alignment (abuse rate/resource limits).** Use a leaky-bucket
rate limit or a deliberately slow endpoint to push one request's processing later,
staggering a single-packet burst *inside the server*. *Use for multi-endpoint races
whose windows don't line up.*

**▸ A8. Client-side stagger (delayed send).** Insert a fixed per-request delay so
requests reach differently-timed sub-states together. ⚑ Incompatible with the
single-packet attack (which sends everything at once). *Use when one endpoint needs a
measured head-start.*

**▸ A9. PHP session-lock evasion ★.** Give each request a **distinct session**
(different `PHPSESSID`, or unauthenticated) so PHP's exclusive session lock doesn't
serialize them. *Use whenever a single-endpoint PHP race looks "fixed" — the lock is
masking it.*

**▸ A10. Processing-time anomaly probe.** Compare per-request timing in the parallel
burst: unusually **short** = work handed to another thread (sub-state exposed);
unusually **long** = a lock/limit engaged. *Use to confirm a sub-state exists even
without a visible response diff.*

**▸ A11. Second-order clue detection ★.** When all responses look identical, read the
**side effects**: duplicate emails (Burp Collaborator / mailbox), duplicate rows,
balance deltas, duplicate accounts. *Use for single-endpoint/deferred races where the
HTTP response lies.*

**▸ A12. Minimize-and-retry confirmation.** Reduce the winning burst to 2 requests and
automate many attempts to measure success rate. *Use to prove it is the race (not
volume) and to make the PoC reliable (`02` prove step).*

---

## §B — Limit-overrun actions (redeem/consume once → make it N)

One endpoint fired N× in parallel; N succeed instead of 1. Each is a distinct business
action over the same check-then-decrement/mark-used pattern.

**▸ B1. Coupon / discount-code multi-apply ★.** Apply a single-use promo repeatedly in
the window before `used=true` is written → stack the discount to ~100% off.
```
POST /cart/apply-coupon   code=‹ONETIME›     ×N in parallel
```

**▸ B2. Gift-card redemption overrun ★.** Redeem a gift card balance into your
wallet/order multiple times before it is marked spent → multiply the credit. (Classic
Reverb.com / Starbucks pattern.)
```
POST /account/redeem-giftcard   card=‹CODE›   ×N
```

**▸ B3. Voucher / store-credit / promo-balance claim.** Same as gift cards for
single-claim vouchers or "claim your credit" links.

**▸ B4. Loyalty / reward-points claim overrun.** "Claim daily points" / "redeem points
for X" fired in parallel → claim the reward many times for one point-cost.

**▸ B5. Product rating / review multi-submit.** Submit the rating N× to inflate (or
tank) a score past the "one review per user/order" limit.

**▸ B6. Vote / poll-answer inflation.** Cast a one-per-user vote many times in the
window before the "has voted" flag lands.

**▸ B7. Like / follow / reaction inflation.** Toggle like/follow concurrently so the
counter increments multiple times for one user (counter read-modify-write without a
unique edge).

**▸ B8. Free-trial / free-credit claim overrun.** "Start free trial" / "claim $N credit"
granted multiple times to one account/device in parallel.

**▸ B9. Download / quota / API-key limit overrun.** Consume a capped resource (N
downloads, N API calls, N invites left) more times than the cap by racing the
decrement.

**▸ B10. CAPTCHA / challenge-solution reuse.** Submit one solved CAPTCHA token to
multiple protected actions before it is invalidated → defeat the one-use guarantee.

**▸ B11. Anti-brute-force rate-limit overrun ★.** The rate-limit counter is itself
check-then-increment; a parallel burst of login/OTP attempts all read "0 attempts used"
and proceed → send far more guesses than the limit allows (feeds §D1/§D2).

**▸ B12. Invite / referral multi-redeem.** Redeem a single-use invite or referral code N
times → create N rewarded accounts / stack referral bonuses (feeds §D multi-account).

---

## §C — Financial double-spend & commerce

Editing a stored value under check-then-act; the jackpot category for impact.

**▸ C1. Balance check-then-debit double-spend ★.** Two parallel purchases/debits both
pass `balance >= amount` and both commit → spend the same funds twice; overdraw.
```
POST /api/pay   amount=‹BAL›   ×2   → balance goes negative or buys 2 items for 1
```

**▸ C2. Withdrawal / cash-out double-spend ★.** Two concurrent withdrawals of the full
balance each read the pre-withdrawal amount → withdraw 2× the balance.

**▸ C3. Transfer-between-accounts duplication ★.** Fire the same A→B transfer N× in
parallel; each reads A's pre-transfer balance → B receives N× while A is debited once
(or goes negative). (Starbucks two-simultaneous-$5-transfers → $15 pattern.)

**▸ C4. Refund double-claim.** Request a refund for one order N× before `refunded=true`
is set → receive the refund multiple times.

**▸ C5. Wallet top-up / deposit duplication.** A deposit-confirmation or voucher-to-wallet
endpoint credited multiple times for one underlying payment/voucher.

**▸ C6. In-app / virtual-currency purchase duplication.** Buy virtual goods/currency so
the grant commits multiple times but the fiat/credit is deducted once.

**▸ C7. Inventory / stock oversell (quantity overrun) ★.** Order the last unit (or more
than stock) from multiple sessions in parallel; each passes `stock > 0` → sell more
than exists (useful for scarce drops / overselling impact).

**▸ C8. Cart quantity / price-tier race.** Race a quantity update against checkout, or
apply a bulk-discount tier then revert quantity, so you pay the discounted price for a
different cart (TOCTOU between price calculation and charge).

**▸ C9. Time-of-check pricing TOCTOU.** Change the item/price/currency in the window
between "price validated" and "charge executed" (or between add-to-cart and pay) →
charged the stale/cheaper amount. (Multi-endpoint; see §E.)

**▸ C10. Subscription / plan upgrade race.** Race an upgrade/entitlement grant against
the payment check, or downgrade-then-use, so you receive the higher tier without (full)
payment, or stack plan benefits.

---

## §D — Auth & account state-machine races

Attacking sub-states in login/registration/MFA/token flows.

**▸ D1. OTP / 2FA brute via no-lock race ★.** No per-code attempt lock → fire many OTP
guesses in parallel; each reads "0 attempts" and is checked against the stored code →
brute a 4–6 digit code far under the rate limit. Combine with §B11.
```
POST /2fa/verify   code=‹0000..9999 across the burst›
```

**▸ D2. Login / password brute via rate-limit race.** Same mechanism against the
password check when lockout is a check-then-increment counter (§B11).

**▸ D3. Single-use / one-time token reuse ★.** A reset/verification/magic-link/nonce
token is validated then marked consumed non-atomically → submit it N× in parallel to
perform the protected action multiple times (e.g. consume one reset link for two state
changes).

**▸ D4. 2FA sub-state bypass (MFA skip) ★.** Login sets the authenticated session, then
*separately* sets the "require 2FA" flag. Race a request to a sensitive/post-login page
against the login so it is served after the session is set but before the step-up flag
→ skip 2FA entirely.

**▸ D5. 2FA enable race.** Race the "enable 2FA" confirmation so the secret is bound
inconsistently (e.g. enabled without a verified code, or two secrets registered) →
weaken or control the victim's second factor.

**▸ D6. 2FA disable race.** Race "disable 2FA" against an auth/step-up check so 2FA is
removed without satisfying the guard → strip the victim's protection.

**▸ D7. Email-verification race.** Race the "confirm email" action against the value
being set so verification applies to an attacker-controlled or unintended address, or a
pending-change is confirmed before validation completes.

**▸ D8. Email/phone-change recipient↔body misroute ★.** Two simultaneous change
requests make the confirmation email's **recipient** and **body/token** come from
different sources → the victim's confirmation link lands on the attacker's address
(single-endpoint, GitLab [CVE-2022-4037](https://nvd.nist.gov/vuln/detail/CVE-2022-4037)).

**▸ D9. Username / email uniqueness race ★.** The "is this handle/email taken?" check is
check-then-insert without a DB `UNIQUE` → register the same username/email twice in
parallel → duplicate accounts, identity collision, or overwrite of an existing record.

**▸ D10. Account-creation / registration dupe.** Race signup so one invite/email/phone
yields multiple accounts, or two accounts share a key the app assumed unique
(→ authz confusion downstream).

**▸ D11. Session fixation / session-swap race.** Force a known anonymous session cookie
onto the victim, then race the victim's login so their authenticated state binds to the
attacker-known session → hijack (and the session-based reset cross-wire variant: two
resets in one session swap token↔username).

**▸ D12. Concurrent role / permission change (privesc) ★.** Race a role/permission edit
against an action that reads the role, so the action executes while the elevated role is
transiently set — or two edits leave the account with an unintended merged privilege.

**▸ D13. Concurrent-session / device-limit abuse.** Race session issuance against a
"max N sessions/devices" check so more sessions are minted than allowed, or so a
logout/invalidate is skipped → persistent access.

---

## §E — Structural: multi-endpoint, partial-construction, time-sensitive, TOCTOU

**▸ E1. Multi-endpoint collision (writer vs reader) ★.** Endpoint A mutates shared state
while endpoint B reads/acts on it mid-mutation. Fire A and B together (align windows per
§A6/A7). *The general form of C9, D4, and basket races.*

**▸ E2. Basket/checkout workflow race (add-after-pay) ★.** Add an item (or change the
basket) in the window **after payment is authorized but before order finalization** →
receive goods you didn't pay for. (PortSwigger insufficient-workflow-validation pattern.)

**▸ E3. Partial-construction null-field auth ★.** An object is built over several writes;
in the gap a field (password hash, owner, role) is null/empty. Authenticate/act by
sending a value that *matches the uninitialized state*:
```json
{"password": null}          // matches a not-yet-set hash → login succeeds
{"password": []}            // empty PHP array → hash()==null comparison
```

**▸ E4. Partial-construction privilege window.** Act on the object (assign it to
yourself, read its secret, bind an owner) during the window before access control /
ownership is populated.

**▸ E5. Deferred / batch-job collision.** The collision happens later when a cron/queue
processes items; send colliding requests seconds-to-minutes apart and detect via
second-order clues (two emails to one address, duplicate batch output). *No precise
timing needed.*

**▸ E6. Time-sensitive predictable-token collision ★.** Two requests processed in the
same second seed a "random" token/password/OTP from the timestamp → tokens collide or
are predictable. Trigger both together and derive/guess the secret.

**▸ E7. File upload-then-scan TOCTOU ★.** Upload a benign file that passes AV/content
scanning, then **swap/overwrite** it (or race the "move to final location") in the
window before it is served/executed → serve malicious content past the scan. (Chains to
`file-upload` skill.)

**▸ E8. Filesystem symlink / path TOCTOU.** Between a path/permission check and the file
operation, swap a path for a symlink to a sensitive target (classic OS TOCTOU surfacing
in upload/extract/import features).

**▸ E9. Approval / moderation state race.** Submit content, then race an edit/action
against the approval check so the *approved* version differs from the *checked* version,
or so an action runs while status is transiently "approved".

**▸ E10. Idempotency-key / duplicate-submission race.** A "process once" guard keyed on a
request/idempotency ID is check-then-store non-atomically → submit the same keyed
request twice in parallel and have both processed (payments, orders, webhooks).

---

## Choosing fast

- **Pick synchronization (§A):** HTTP/2 target → A3 single-packet; HTTP/1 → A4 last-byte;
  retries/stagger/vary-per-request → A5 Turbo Intruder; windows misaligned → A6/A7.
- **Pick the attack by what the endpoint does:**
  - Redeem/consume a one-time thing → **§B**.
  - Move or hold a balance/stock/price → **§C**.
  - Login / OTP / 2FA / token / uniqueness / role → **§D**.
  - Two endpoints, a half-built object, or timestamp-seeded secret → **§E**.
- **Response looks identical on every request?** → A11 second-order clues; the effect is
  the oracle, not the status line.
- **Looks "fixed" on an authenticated PHP flow?** → A9 session-lock evasion first.
- **Confirmed?** → minimize to 2 requests (A12), re-confirm, escalate (`06`).
