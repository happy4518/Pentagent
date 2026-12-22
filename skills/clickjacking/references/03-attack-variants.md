# Attack Variants (in depth)

Each variant catalogued in `02` explained with mechanism, requirements, and the gotchas
that make it work or fail. Legend: `‹…›` placeholder · `▸` · `⚑` gotcha · `★`.
Copy-paste PoC HTML for all of these is in `06-poc-and-tooling.md`.

---

## §A. Classic transparent-overlay clickjacking ★

The archetype. Load the target in an iframe, make it (near-)invisible, lay a decoy under
it, align the hidden sensitive control over a believable decoy element.

- **Opacity:** `opacity:0.0001` (not `visibility:hidden`/`display:none` — those also
  disable clicks). Some browsers flag `opacity:0` cross-origin frames; use a tiny nonzero
  value or the `pointer-events:none` inverse model (`02` A3, A9).
- **Stacking:** the control the victim must hit has to be the **topmost** element at that
  pixel, unless you use `pointer-events:none` to pass clicks through a top decoy.
- **Alignment:** absolute+relative positioning keeps the overlap stable across viewports
  (`02` A4). Tune `top/left` (or the oversized-crop offset, `02` A6) to the button.
- **Session:** the framed page must render **authenticated** — confirm it is not showing a
  login screen (if it is, `SameSite` or no session is blocking you; see `01` §4).

⚑ CSRF tokens on the target do **not** help the defender here: the genuine framed page
carries its own valid token (`01` §2).

---

## §B. z-index, pointer-events & positioning tricks

- **z-index stack (`02` A2):** decoy below, iframe above — simplest.
- **pointer-events pass-through (`02` A3):** fully opaque, convincing decoy on top; clicks
  fall through to the invisible iframe beneath. Best when you want a *believable* visible
  lure rather than a faint one.
- **transform/scale (`02` A5):** blow up a small control for reliable clicking.
- **oversized-iframe crop (`02` A6):** isolate one control out of a busy page by framing a
  huge iframe inside a tiny `overflow:hidden` window, negative-offset to the button.
- **scroll-positioning (`02` A7):** `#fragment` anchor or JS scroll to bring a
  far-down control into the crop; `scrolling="no"` to lock it.
- **follow-the-cursor (`02` A10):** reposition the hidden control under the pointer on
  `mousemove` so any click on the decoy hits the target.

---

## §C. Interaction-specific variants

### §C1. Single-click hijack
One invisible click → one state change. Strongest and most-accepted case. Pair A1/A6 +
B5 (CAPTCHA) + a §D impact.

### §C2. Double-clickjacking (Yibelo, 2024/2025) ★★
The headline modern technique. **It uses no iframe at all**, so it bypasses
`X-Frame-Options`, CSP `frame-ancestors`, and `SameSite` cookies — the entire classic
defense stack is irrelevant (`04` §E10).

Mechanism (a double-click is two `mousedown`/`mouseup` pairs with a gap):
1. The attacker page opens a **popup/new window** (`window.open`) showing a decoy that
   invites a **double-click** ("double-click to verify you're human" / a fake CAPTCHA).
2. On the **first** `mousedown` (inside the popup), JS swaps the **opener** (the original
   tab) to the sensitive page via `window.opener.location = 'https://‹target›/authorize?…'`
   — a **top-level, same-site navigation** that carries the victim's cookies.
3. The popup **closes itself** (`window.close()`) just before/at the second click, so the
   victim's **second** click lands on the now-focused opener tab — exactly on the sensitive
   page's **"Allow"/"Confirm"** button, which the attacker positioned the swap to land under.
4. The genuine action fires as the victim, in their real session.

Why it defeats everything:
- **No framing** → XFO and `frame-ancestors` never apply.
- **Top-level same-site navigation** → the session cookie *is* sent, so `SameSite` does
  not block it.
- Timing + bait-and-switch (`02` B2) means the victim never sees the real target before
  clicking it.

Demonstrated impact classes (per disclosure): OAuth/web3-wallet transaction approvals,
browser-extension permission grants, and account-settings changes on major sites —
i.e. **ATO-grade**. Variant lineage: Yibelo's earlier **cross-window forgery** (late
2024). Full PoC skeleton in `06`.

⚑ Requires the victim to actually double-click, and a popup (may be blocked / need a prior
user gesture to open). Still potent because the double-click lure is natural and popups
opened on a click are allowed.

Proposed defenses (note in your report): disable the sensitive button until a genuine
gesture/keypress is observed on the real page; a future header limiting rapid context
switch during a double-click; `window.opener` hardening. See `04`/`05`.

### §C3. Drag-and-drop data exfiltration ★
Paul Stone's technique. The HTML5 Drag-and-Drop API allows a **user-initiated** drag to
move data **across origins** — a legitimate browser feature that bypasses SOP's read
restriction. Attack: frame the target so a secret (API key, CSRF token, email, address)
is selected/visible, present a game that makes the victim **drag** from the framed region
into an attacker drop zone, and read the dropped text.
- Works because the *user* initiates the transfer; the attacker just receives the `drop`.
- Lure: "drag the fruit into the basket" games, slider puzzles.

### §C4. Drag-and-drop data injection
Reverse direction: the victim drags attacker-controlled text **into** a framed form field
(e.g. the attacker's email into a recovery-email box), then an overlaid button (A1)
submits it. Writes a value you cannot set cross-origin via script.

### §C5. Cookiejacking / local-content theft
Historic IE technique: drag to lift a cookie/local file surfaced in framed content. Modern
analogue: drag content the target renders into an attacker drop zone. Narrow applicability
(mostly legacy/edge), but worth checking where the framed page exposes local resources.

### §C6. Filljacking (prefilled-form hijack) ★
If the target form seeds field values from **GET parameters** and submits in one click,
frame it with attacker values prefilled and overlay a decoy over the submit button:
```
https://‹target›/account/profile?recovery_email=attacker@evil.test
```
The victim's single click submits attacker data as themselves. Especially nasty for
recovery-email / phone / forwarding-address fields → ATO precursor (`02` C6, §D8).

### §C7. Keystroke redirection (strokejacking)
Steal focus to a hidden framed input mid-interaction so keystrokes land in the target, or
route specific keys. Mechanisms: `autofocus` on a framed input, programmatic `focus()`
timed to the victim's typing, or `accesskey` to force activation with a key combo.
Fragile (timing + focus), but real for typed-input actions.

### §C8. Text-selection extraction
Where there is no single draggable element, a "select the text and drag it here to
continue" game lifts framed page text cross-origin (variant of C3).

### §C9. Mobile tapjacking ★
Android. An overlay window (`TYPE_APPLICATION_OVERLAY` / legacy toast /
`SYSTEM_ALERT_WINDOW`) or a transparent WebView is drawn over a sensitive control
(permission dialog, "Confirm", biometric prompt); the tap is relayed to the underlying
UI while the victim thinks they are tapping the overlay. Web analogue: transparent overlay
in a mobile browser.
- **Defenses to note:** `android:filterTouchesWhenObscured="true"` (view ignores touches
  when overlaid), `View.setFilterTouchesWhenObscured`, `FLAG_SECURE`, and Android's
  tightening of overlay permissions in recent versions.
- **Where it bites:** permission grants, "trust this device", payment confirmations,
  enabling accessibility (→ full device compromise).

### §C10. Swipejacking
Hijack a swipe/slide — e.g. a hidden "slide to confirm payment" slider under a decoy
"slide to play". The continuous gesture is captured by the underlying control.

### §C11. Whack-a-frame / scroll-chase
Reposition the target after each click (A10 + B1) to walk the victim through controls in
different places — bridges single-click mechanics to multi-step actions.

---

## §D. Multi-step wizard clickjacking
Sequential actions (add-to-cart → checkout → place order; or confirm → confirm → submit)
driven by a game that reveals the next decoy only after each click. Needs precise
alignment per step; nested iframes/divs or re-positioning between clicks. Fragile but
valid where no single-click path exists. Keep the click count honest in the report —
severity drops with each required gesture.

---

## §D(social). Likejacking / sharejacking / follow-jacking
The original mainstream clickjacking (invisible Facebook **Like**). Generalizes to
**Share/Tweet/Repost** (sharejacking) and **Follow/Subscribe/Connect**. One-click
endorsement controls on social surfaces; impact is social-graph/metric manipulation and,
for share, worm-like content spread. Modern social platforms frame-bust their widgets,
so check framability first (`04`).

---

## §D(OAuth). Consent-grant hijacking ★★
Frame — or double-click-swap to — the OAuth **authorize / "Allow"** screen so one gesture
grants an attacker-registered app access to the victim's account/scopes. Frequently
ATO-grade (read mail, act as user, pull tokens). Many authorize endpoints historically
shipped **without** framing headers. See `05` and `../oauth-saml` for scope/flow detail.

---

## References
- [PortSwigger — Clickjacking (UI redressing)](https://portswigger.net/web-security/clickjacking)
- [The Hacker News — New "DoubleClickjacking" exploit bypasses clickjacking protections (Paulos Yibelo)](https://thehackernews.com/2025/01/new-doubleclickjacking-exploit-bypasses.html)
- [SecurityAffairs — DoubleClickjacking allows clickjacking on major websites](https://securityaffairs.com/172572/hacking/doubleclickjacking-clickjacking-on-major-websites.html)
- [Niemietz & Schwenk — UI Redressing and Trustworthy Events (Ruhr-Uni Bochum)](https://nds.rub.de/media/ei/veroeffentlichungen/2017/11/03/UI-Redressing_and_Trustworthy-Events_Niemietz_1.pdf)
- [HackTricks — Clickjacking](https://book.hacktricks.xyz/pentesting-web/clickjacking)
