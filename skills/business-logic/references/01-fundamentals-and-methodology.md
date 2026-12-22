# Fundamentals & Methodology — the logic-flaw mindset

Business logic flaws are not a payload class; they are a **reasoning class**. There is
no character to escape and no sink to reach — only a sequence of legitimate requests
that leaves the application in a state it was never designed to allow. This file is
the mental toolkit: what these bugs are, why automation can't find them, and the
repeatable method for surfacing and attacking the assumptions a developer baked into
the code. Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha.

---

## 1. What a logic flaw actually is

> A business logic vulnerability is a flaw in the **design and implementation** of an
> application that allows an attacker to elicit unintended behavior, by using
> legitimate functionality in a way the designer did not anticipate
> ([PortSwigger](https://portswigger.net/web-security/logic-flaws)).

Three properties follow, and they define the whole class:

- **The inputs are valid.** `amount=-1000`, `quantity=0`, `currency=INR`,
  `step=confirm` are all *syntactically* fine. The server rejects nothing. The harm
  is in the *meaning*, not the form.
- **The flaw is an assumption, not a bug in a line.** Somewhere the code assumed a
  value, an order, an identity, or a count that it never re-verified against reality.
  "The price is the one we rendered." "Users complete steps in order." "A transfer
  amount is positive." Each assumption is a trust boundary the attacker sits on.
- **The exploit is a legal path the designer forgot to forbid.** You are not
  *breaking in*; you are *walking through a door that should have been locked*.

The six PortSwigger example categories ([examples](https://portswigger.net/web-security/logic-flaws/examples))
are a good taxonomy of *where the assumption lives*:

1. **Excessive trust in client-side controls** — "the client enforced it, so the
   server needn't." (Price/quantity/role sent by the browser and trusted.)
2. **Failing to handle unconventional input** — "values stay within business norms."
   (Negative, zero, decimal, huge, overlong, wrong-type, empty.)
3. **Flawed assumptions about user behavior** — users complete flows in order,
   always send mandatory fields, and stay honest after an early trust check.
4. **Domain-specific flaws** — the rule is wrong for the business (discount survives
   cart changes; "buy N get margin" invertible).
5. **Providing an encryption oracle** — user-controllable input is encrypted and
   returned, then accepted elsewhere as the same algorithm/key.
6. **Email address parser discrepancies** — one component validates an address, a
   different one parses it differently ("Splitting the Email Atom", Gareth Heyes).

## 2. Why scanners miss them ★

- **No signature.** DAST tools fire known-bad strings and watch for known-bad
  responses (errors, reflections, delays). A logic flaw produces a *valid* response
  in a *wrong* state — a `200 OK` that ships a $1400 jacket for $0.01.
- **No oracle.** The tool has no model of "correct." It cannot know that
  `total=-49999.50` is wrong, because arithmetic succeeded. Only a human who knows the
  jacket costs $1400 sees the bug.
- **State is invisible to crawlers.** Multi-step workflows, carts, and balances are
  *state machines*; a stateless fuzzer can't reason about "I skipped step 3."
- **The domain is external.** Margins, tiers, eligibility rules, and promo terms live
  in the business, not the HTTP traffic. You must *import* that model.

Consequence: logic flaws are among the **highest-value bug-bounty findings** precisely
because tooling can't commoditize them. Your edge is understanding the business.

## 3. The core mindset: challenge every assumption

For each state-changing feature, write the rule the app *intends*, then list the
assumptions that rule silently depends on, then try to falsify each one.

```
Feature: checkout
  Intended rule:  charge = Σ(unit_price × quantity) + shipping + tax − discount
  Hidden assumptions:
    • unit_price comes from our catalog        → can I send my own price?            [03 A1]
    • quantity is a positive integer           → negative? decimal? huge→overflow?   [03 A2–A5]
    • discount ≤ subtotal and earned           → negative discount? stacked? reused? [03 B]
    • currency is USD                          → swap to a weaker currency?          [03 C25]
    • total is recomputed server-side          → can I send the total directly?      [03 A8]
    • payment precedes fulfilment              → skip/replay the payment step?       [03 C26/C27]
```

Every `→` is a test. The discipline is mechanical once the assumptions are written
down — the skill is in *seeing* them.

## 4. Map the business rules & the state machine ★

Before tampering, build two artifacts:

**(a) The rule inventory.** For each feature, one line: *inputs → rule → outputs →
money/state effect*. Note every value the server must get right (prices, totals,
balances, roles, flags, limits, counts) and **where each value originates** — catalog,
session, or *the client* (the last is the target).

**(b) The state machine.** Draw the legitimate workflow as states and transitions.
Capture every request of a clean run in your proxy, in order, logged in as a real
account. Then annotate each transition with the guard the server *should* enforce:

```
[cart] --add/remove--> [cart] --checkout--> [address] --> [shipping] --> [payment]
       --payment ok--> [confirm] --> [fulfil/ship]

Guards that should exist (and that you will test are missing):
  • can't reach [confirm] without a successful [payment]            → step-skip   [03 D34]
  • can't re-enter [payment] after [confirm]                        → replay      [03 D37]
  • can't mutate [cart] after [payment]                             → add-after-pay[03 C/A11]
  • each transition re-validates identity + prior state             → state m/c   [03 D41]
```

A transition with **no guard, a client-supplied guard, or a guard only on the happy
path** is a candidate. Attacks are then just: *take a transition out of order, twice,
backwards, or with a field removed.*

## 5. Surfacing implicit assumptions (where to dig)

- **Diff two runs.** Capture the same flow as two different account types (free vs
  paid, user vs admin, buyer vs seller) and diff the requests. Fields that differ
  between roles are exactly the logic levers (`plan`, `tier`, `isPremium`, `role`,
  `price`, `discount`).
- **Read the client.** Hidden form fields, disabled inputs, and JS that computes
  totals or hides buttons reveal values the server may trust (`02`). `if(user.isPaid)`
  in JS hints at an `isPaid` the server might accept.
- **Watch for client-side math.** If the browser computes the price/total/discount and
  posts it, the server probably trusts it — the highest-yield pattern.
- **Note every "mandatory" field and every step.** Each is an assumption ("they'll
  send it", "they'll do it in order") you can falsify by omission or reordering.
- **List everything counted or limited.** Coupons, invites, trials, quotas, rate
  limits, seats, points, balances — anything with a cap is a race/replay candidate
  (→ `../race-conditions`).

## 6. The method in one loop

```
1. MAP     — rule inventory + state machine of the feature (clean run captured).
2. ASSUME  — write the hidden assumptions behind each rule/transition.
3. BASELINE— capture the legitimate "expected" request/response (your success oracle).
4. FALSIFY — tamper one assumption at a time: value, order, count, identity, presence.
5. OBSERVE — did the app reach an illegal end-state (wrong price/balance/role/access)?
6. QUANTIFY— express the result as money lost or control bypassed; prove on your own
             accounts; document rule + break + impact (07).
```

⚑ **One variable at a time.** Logic flows are stateful and noisy; change a single
assumption per request so a success is unambiguous and reproducible. ⚑ **Keep a clean
baseline tab open** — the "what should happen" run is what makes the triager believe
"what did." ⚑ **Mind side effects** — some probes (place order, redeem coupon, send
money) are irreversible; use your own accounts/test cards and stop before the
real-world effect (`07`).

---

## Cross-references

- Concurrency/TOCTOU versions of coupon/limit/balance abuse → **`../race-conditions`**.
- Mass-assignment of `role`/`isAdmin` and step-skip that crosses an authz boundary →
  **`../access-control`**.
- Swapping an object id to reach another user's resource → **`../idor`**.
- Password-reset / 2FA / registration state-machine flaws → **`../auth`**.
