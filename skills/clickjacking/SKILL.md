---
name: clickjacking
description: >-
  Deep reference for finding and exploiting Clickjacking / UI-redress attacks in
  web apps (and tapjacking on mobile) during authorized testing. Covers every
  variant (classic transparent-overlay, z-index/pointer-events, iframe
  zoom/scale, scroll/positioning, drag-and-drop data exfil & injection,
  cursorjacking, filljacking/prefilled-form, keystroke redirection, multi-step
  wizard, nested-frame, likejacking/sharejacking, cookiejacking, mobile
  tapjacking/swipejacking, and the 2024/2025 double-clickjacking / cross-window
  forgery that defeats X-Frame-Options AND frame-ancestors), a catalog of 50+
  techniques, every framing defense and its bypass (missing/weak XFO, legacy
  ALLOW-FROM, multiple/space-joined values, path-specific gaps, frame-ancestors
  typos/broad allowlists, SAMEORIGIN+subdomain-takeover, meta-vs-header, JS
  framebuster bypass via sandbox/204/onbeforeunload/double-framing/restyle/
  top.location-clobber/XSS-filter), when an action is actually exploitable in a
  frame, a copy-paste PoC-HTML library + Clickbandit/tooling, and impact
  escalation (OAuth consent grant, account/email change, 1-click delete/disable,
  fund transfer, self-XSS delivery). Use for clickjacking hunting, PoC building,
  framebuster/header bypass, triage, and writeups on in-scope / lab / CTF targets.
---

# Clickjacking / UI Redress

> **Authorization:** for systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab,
> CTF). Keep every PoC scoped to your own test accounts and your own host.

Clickjacking makes a victim **perform a UI action they did not intend** — a click,
double-click, drag, keypress, or tap — by rendering a trusted target invisibly and
tricking the victim into interacting with it while they think they are interacting
with something else (a game, a CAPTCHA, a video). The bug is always the same shape:
a **sensitive, state-changing action is reachable inside an attacker-controlled
frame (or a swapped tab), the victim's ambient session is attached, and nothing in
the UI proves the user meant to act on the real target.** It is CSRF-with-a-click:
where a CSRF token or `SameSite` cookie would stop a forged *request*, clickjacking
makes the victim's own browser issue the request **on-origin, with cookies intact**,
so those defenses do not apply (see `../csrf`). Mastering it is 20% CSS positioning
and 80% knowing *which action is worth framing and whether it is actually frameable*.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- decide whether a sensitive action is **exploitable in a frame** at all (reachable,
  single/low-interaction, session-authenticated),
- build a working **overlay / drag / double-click** PoC,
- bypass a **framing defense** (missing/weak `X-Frame-Options`, `frame-ancestors`
  gap, JS framebuster),
- defeat **both** XFO and `frame-ancestors` with **double-clickjacking** (no iframe),
- escalate a framing-PoC into real **impact** (OAuth grant, ATO, 1-click delete),
- deliver a **self-XSS** or other interaction-gated bug via UI redress (`../xss`).

## The one mental model

```
ATTACKER PAGE
  decoy UI (lure: game / captcha / video / cursor)      ← what the victim SEES
  + TARGET surface positioned under the pointer         ← what the victim HITS
      ├─ iframe(target)  — classic: needs target to be FRAMEABLE
      └─ swapped tab/window (double-clickjacking) — NO iframe, ignores framing headers
  + victim's ambient session (cookies auto-attached, on-origin)
  → victim's intended gesture lands on the real control → state change as the victim
```

Your job: (1) find a **worth-stealing action** reachable with one low-complexity
gesture, (2) confirm the surface is **reachable** (frameable, or swap-able via
double-click), (3) align the hidden control under a believable lure, (4) **escalate**
and prove impact with a minimal, scoped PoC.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | Framing model, XFO vs CSP `frame-ancestors`, `SameSite` interplay (why clickjacking survives CSRF defenses), when an action is *actually* exploitable, severity framing |
| `references/02-techniques-catalog.md` | **The enumerated 50+ technique catalog** — the core of this skill |
| `references/03-attack-variants.md` | Every variant in depth: overlay, drag&drop, cursorjacking, double-clickjacking, filljacking, keystroke, multi-step, likejacking, tapjacking/swipejacking |
| `references/04-defense-bypass.md` | Every framing defense and its bypass (XFO, `frame-ancestors`, JS framebusters) |
| `references/05-exploitation-and-impact.md` | Impact ladder, OAuth/ATO/delete chains, self-XSS delivery, reporting checklist |
| `references/06-poc-and-tooling.md` | Copy-paste PoC-HTML templates per variant, Burp Clickbandit, framing-test one-liners, XFO/`frame-ancestors` audit script |

## Fast triage decision tree

1. **Is there a sensitive action worth framing?** Account/email/password change, OAuth
   "Allow", delete/disable, add 2FA/email, transfer funds, role change, revoke. A page
   with no state-changing one-/two-gesture action is usually **informational-only** and
   not worth a clickjacking report.
2. **Is the target frameable?** Load it in a bare `<iframe>` (`06`) and look for the
   `X-Frame-Options` / CSP `frame-ancestors` response headers.
   - Renders in the frame, no headers → **classic clickjacking candidate.**
   - Headers present → try the **defense bypasses** (`04`), or pivot to
     **double-clickjacking** (`03` §double-click), which needs **no iframe**.
   - Only a **JS framebuster** (no header) → it is almost always bypassable (`04`).
3. **What gesture does the action need?** One click → classic overlay. Two clicks →
   double-clickjacking or multi-step. A drag → drag-and-drop exfil/inject. Typing →
   keystroke redirection. Mobile → tapjacking/swipejacking.
4. **Align + lure + escalate.** Position the hidden control under a believable decoy,
   prove it fires on *your own test account*, then state the **highest demonstrated
   impact** (`05`).

## Core principles that save time

- **No sensitive action ⇒ no bug.** A frameable marketing page is informational, not a
  clickjacking finding. Always tie the PoC to a concrete state change.
- **Test framing in a real browser**, not just by reading headers — a JS framebuster,
  a `meta` tag, or a quirk can change the picture (and most framebusters are bypassable).
- **Headers beat script.** `X-Frame-Options`/`frame-ancestors` are the only reliable
  defense; a JavaScript framebuster is a bypass exercise (`04` §F).
- **`frame-ancestors` only counts as a header** — in a `<meta>` tag it is ignored (`04`).
- **Double-clickjacking ignores framing headers entirely** — it swaps the top-level tab
  rather than framing, so XFO/`frame-ancestors`/`SameSite` do not stop it (`03`).
- **One gesture is strong, two is often fine, three+ is fragile.** Severity tracks the
  interaction cost and the value of the action.

## Impact ladder (what to aim for in a report)

`framed page` (informational) → **single sensitive click** (toggle a setting) →
**OAuth consent grant / add attacker email / disable 2FA** → **account takeover** →
**fund transfer / destructive 1-click (delete, revoke, deactivate)** → if the victim
is **admin/staff**, tenant-wide actions. Always state the *highest demonstrated* impact
with a framing PoC that proves the control fires.

> Keep every demonstration on your own test accounts and your own host. Prove the
> control *can* be triggered through the frame; do not fire destructive actions against
> real users or other tenants to "prove" it.
