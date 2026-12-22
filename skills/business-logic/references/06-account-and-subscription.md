# Account & Subscription Abuse

The second great logic surface after commerce: the rules that govern **who gets what
access, for how long, and how often**. Trials, subscriptions, referrals, invites, quotas,
and verification/eligibility gates are all *limited or earned* benefits — and limited/
earned things are exactly what logic flaws unlock. This file maps each to its abuse.
Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha. Technique IDs point to `03`.

> **Safety.** Use **your own accounts and your own aliases** only. Prove a trial reset,
> self-referral, or tier bypass once to demonstrate the broken rule; do not farm real
> credit, create abuse at scale, or touch another real user's account. Quantify the
> reachable abuse; don't run it (`07`).

---

## 1. Referral self-abuse ★

`03` F53. Referral programs assume the referrer and referee are *distinct people*.

- **Self-refer:** create account B (email alias / disposable address / second device) via
  account A's referral link; collect both the referrer and referee rewards. Loop for free
  credit/points/discount.
- **Reward-timing abuse:** if the reward pays on *signup* rather than after a *real
  qualifying purchase*, no spend is ever needed.
- **Ring:** many accounts via one link (describe the scale; don't create it).

**Tell:** rewards aren't deduped by device/payment-instrument/normalized-identity, or pay
before a purchase settles ([ReferralCandy](https://referralcandy.com/blog/referral-fraud)).
**Confirm:** one self-referral that credits both sides on accounts you control.
**Quantify:** reward value × achievable account rate.

## 2. Trial reset / stacking via email alias ★

`03` F54. Free-trial eligibility usually keys on the **email string**, not a normalized
identity or a payment instrument.

- `you+1@gmail.com`, `you+2@gmail.com`, `y.o.u@gmail.com` (Gmail dot/`+` tricks) all deliver
  to one inbox but register as distinct "new" users → unlimited fresh trials.
- Disposable/catch-all domains for arbitrarily many trials.
- **Reset in place:** delete and re-create the resource/workspace, or flip a stored
  `trial_used`/`trial_started_at` the client can influence, to restart on the same account.

**Tell:** no credit card required for trial, and eligibility is per-email. **Confirm:**
two trials from aliases of one inbox, or one in-place reset. ⚑ Also test whether changing
a client-supplied `trial_expires_at`/date extends the current trial (time-based, `02` §9).

## 3. Subscription tier bypass / downgrade-but-keep-features ★

`03` F55. Entitlements are often **flags set at upgrade** and not **re-derived on plan
change**.

- **Downgrade-keep:** set `plan=free`/cancel, but `isPremium`/`entitlements`/`features[]`
  stay true → keep paid features for free.
- **Direct tier set:** mass-assign `plan=enterprise`/`tier=premium` on a profile/billing
  update (E45) without paying.
- **Feature-flag flip:** toggle a client-visible `features.pro=true` the server trusts.
- **Grace-period abuse:** cancel inside a grace/refund window repeatedly while retaining
  access each cycle.

**Confirm:** access a premium-only action while on the free plan. **Quantify:** plan price
delta × duration retained.

## 4. Free-tier / quota abuse (reset the counter) ★

`03` F56. Any free-tier cap (API calls, messages, exports, builds, seats, storage, projects)
assumes the counter only goes up and is server-owned.

- **Reset by re-provisioning:** delete+recreate the resource/workspace/project to zero the
  quota.
- **Client-signal reset:** a `usage`/`count` the client can send or influence.
- **New-identity reset:** combine with trial aliasing (F54) for a fresh quota per alias.

**Confirm:** exceed the intended total usage across resets on your own account. ⚑
Concurrency can also *exceed* a quota in one burst → `../race-conditions`.

## 5. Invite / seat abuse

`03` F57. Team/seat and invite systems cap how many you can add.

- Replay `POST /invite` beyond the cap, or self-invite aliases to gain seats/credits.
- Accept your own invite to inflate a referral/seat bonus (overlaps F53).
- Downgrade a plan but keep the extra seats provisioned (overlaps F55).

**Confirm:** more active seats/invites than the plan permits.

## 6. Verification / approval bypass ★

`03` F58/D42. Activation gates (email/phone verification, manual approval, KYC) assume the
gate must pass before the benefit.

- **Flag at signup:** `POST /register { ..., "verified":true, "approved":true, "active":true }`
  (mass assignment, E45).
- **Skip the step:** forced-browse past `/verify-email` straight to the gated area (D34).
- **Self-approve:** reach the approving transition without being an authorized approver
  (D42, → `../access-control`).
- **Email-parser discrepancy:** pass domain validation but route verification elsewhere
  (`03` E49, "Splitting the Email Atom") to verify on a restricted/privileged domain.

**Confirm:** use a gated feature on an unverified/unapproved account you control.

## 7. Role self-grant at signup ★

`03` F59. Registration that mass-assigns roles.

```
POST /register { "email":"‹me›", "password":"...", "role":"admin",
                 "account_type":"staff", "group":"admins" }
```
**Confirm:** the account comes back with the elevated role; perform one role-gated read.
**Full privilege treatment: `../access-control`.** ⚑ Also try a privileged `role` on the
*first* request of an SSO/OAuth account-creation flow, where defaults are set.

## 8. Age / eligibility / region bypass

`03` F60. Self-asserted eligibility that isn't verified against an authority.

- `dob`/`age` for age-gated goods/content/pricing.
- `region`/`country` for geo-restricted catalog, pricing, or availability.
- `student=true`/`.edu` claims for student pricing; `employee`/`partner` for internal rates.

**Confirm:** access the gated catalog/price with a falsified attribute on your account.

## 9. Pre-account-takeover (register before the victim)

`03` F61, → `../auth`. If accounts activate **before** verification, or an SSO login
**merges** into a pre-existing unverified account, register on an address you don't own
(unverified) so that when the real owner later signs up / SSO-links, you share or retain
access.

**Confirm:** on two accounts you control, show that a pre-created unverified account
persists and is reachable after the "owner" joins via SSO. ⚑ This straddles auth; see
`../auth` for the reset/verification state-machine details.

## 10. Account-state & lifecycle logic

- **Status flip:** set `status`/`state` directly (`suspended`→`active`, `pending`→`approved`)
  (D41/E45).
- **Reactivation abuse:** re-trigger signup bonuses by deleting and recreating, or by
  reactivating a cancelled account (overlaps D36/F56).
- **Merge/transfer abuse:** account/workspace merge or ownership-transfer flows that move
  entitlements or credit without re-checking eligibility.

---

## Account/subscription quick hit-list

```
□ referral link                    → self-refer with an alias, both sides paid?   [F53]
□ free trial                       → +alias / dot-trick / in-place reset?         [F54]
□ paid plan                        → downgrade/cancel but keep features?          [F55]
□ direct plan/tier field           → mass-assign enterprise/premium?              [F55/E45]
□ free-tier quota                  → reset via re-provision / client signal?      [F56]
□ invites/seats                    → exceed cap / self-invite?                    [F57]
□ verify/approve gate              → flag true at signup / skip step?             [F58/D34]
□ role at registration             → role=admin accepted?                         [F59]
□ age/region/student eligibility   → falsify self-asserted attribute?             [F60]
□ pre-verification account         → register on victim email, persists?          [F61]
```

> Prove each on your own accounts/aliases, once, to demonstrate the broken rule. Report the
> **rule** (how eligibility/limits are meant to work), the **break** (the exact request and
> the state it reaches), and the **quantified impact** — free paid-tier access, reset
> quotas, farmed referral/credit value, or escalated privilege (`07`).
