# Clickjacking Technique Catalog (50+)

The core of this skill. Each entry (`▸`) is a distinct technique with a concrete
mechanism/PoC and when to use it. Grouped §A–§F. Foundation is PortSwigger; advanced
entries draw on the Stanford *Busting Frame Busting* paper, Paul Stone's drag-and-drop
work, Niemietz/Schwenk UI-redressing research, Yibelo's double-clickjacking, HackTricks,
and real bounty writeups. Replace any destructive action with a scoped, reversible PoC on
your own test account. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★`
high-signal. Full PoC HTML for these lives in `06-poc-and-tooling.md`; variant deep-dives
in `03`; defense bypasses in `04`.

> **Count check:** §A 10 · §B 7 · §C 11 · §D 10 · §E 10 · §F 10 = **58** distinct
> techniques. Pick the overlay/positioning primitive (§A) + an interaction variant (§C),
> add a lure (§B), chain to impact (§D); if the target is defended, add §E/§F.

---

## §A — Overlay & positioning primitives

The CSS mechanics that put an invisible control under the victim's pointer.

**▸ A1. Transparent target iframe ★.** Load the real target in an iframe at
`opacity:0.0001` over a decoy; the victim sees the decoy, clicks the invisible control.
```css
iframe{opacity:0.0001; position:absolute; top:0; left:0; width:100%; height:100%}
```
When to use: the baseline for every classic single-click attack.

**▸ A2. z-index stacking.** Decoy in a low-`z-index` container, target iframe in a
higher one — the iframe wins the click even when the decoy is painted.
```css
#decoy{position:absolute; z-index:1} iframe{position:absolute; z-index:2; opacity:0}
```
When to use: layering a visible lure *and* an invisible target in the same region.

**▸ A3. `pointer-events` pass-through (inverse model).** Put the *visible* decoy on **top**
and set `pointer-events:none` on it so clicks fall **through** to the iframe beneath.
```css
#decoy{position:absolute; z-index:2; pointer-events:none} iframe{z-index:1; opacity:0.01}
```
When to use: you want a fully opaque, convincing decoy *and* clicks to reach the target.

**▸ A4. Absolute + relative positioning alignment.** Anchor the decoy absolutely and the
iframe relatively (or vice-versa) so the hidden button stays over the lure across screen
sizes/zoom/browsers (PortSwigger's recommended layout).
When to use: making the alignment robust for a real victim, not just your screen.

**▸ A5. CSS `transform: scale()` / zoom.** Scale the iframe up so a small control becomes
a big click target, or down to fit a layout; combine with offset to center the button.
```css
iframe{transform:scale(3); transform-origin:‹bx›px ‹by›px}
```
When to use: a tiny button you need to enlarge for reliable clicking.

**▸ A6. Oversized-iframe crop (clip to one control).** Make the iframe much larger than the
viewport inside a small `overflow:hidden` window, then negative-offset so **only** the
target control shows through.
```css
.win{width:120px; height:40px; overflow:hidden; position:absolute}
.win iframe{position:absolute; left:-‹bx›px; top:-‹by›px; width:1200px; height:3000px}
```
When to use: isolate a single button out of a busy page (then overlay a matching decoy).

**▸ A7. Scroll-positioning the framed content.** Use a fragment/anchor or programmatic
scroll so the target lands in the visible slice of a short iframe.
```html
<iframe src="https://‹target›/settings#deleteBtn" scrolling="no"></iframe>
```
When to use: the control is far down a long page; scroll it into the crop window.

**▸ A8. Pixel-precise single-control overlay.** Position one invisible button-sized iframe
crop exactly over a decoy button; the rest of the page is irrelevant.
When to use: minimal, high-reliability single-click PoC.

**▸ A9. Opacity-detection evasion ⚑.** Some browsers (historically Chrome ~76) flag
near-zero-opacity cross-origin frames. Use a **nonzero but imperceptible** value, or a
**partial** overlay, or layer a solid decoy with `pointer-events:none` (A3) so the frame
itself is not the invisible element.
When to use: the target browser heuristically blocks `opacity:0` iframes.

**▸ A10. Follow-the-cursor repositioning.** On `mousemove`, reposition the hidden control
to stay under the pointer so wherever the victim clicks on the decoy, they hit the target.
```js
onmousemove=e=>{f.style.left=e.clientX-‹bx›+'px'; f.style.top=e.clientY-‹by›+'px'}
```
When to use: you cannot predict where the victim clicks on the lure.

---

## §B — Decoy, lure & cursor manipulation

Social-engineering the gesture. Pairs with any §A primitive.

**▸ B1. Game / incentive decoy ★.** A "click the button to win", whack-a-mole, or
"continue" flow that trains the victim to click exactly where the hidden control sits.
When to use: you need multiple precise clicks (multi-step, §D1) or a confident click.

**▸ B2. Bait-and-switch.** Show a benign target under the cursor, then swap it for the
sensitive one at `mousedown` (or between clicks) so the *clicked* control differs from the
*seen* one. Core of double-clickjacking (§C2).
When to use: the real control would look suspicious if shown; reveal it only at click time.

**▸ B3. Fake-cursor offset (cursorjacking) ★.** Hide/ignore the real pointer and draw a
**decoy cursor image** displaced by a fixed delta; the victim aims the fake cursor at the
decoy while the real pointer is over the hidden control.
```css
html{cursor:none} #fake{position:fixed; pointer-events:none; left:‹x›; top:‹y›}
```
When to use: no frameable page alignment works, but you can misdirect the pointer.

**▸ B4. Hidden real cursor.** `cursor:none` on the whole page, only the fake cursor
visible — removes the victim's ability to notice the offset.
When to use: reinforcing B3.

**▸ B5. CAPTCHA / "prove you're human" decoy ★.** A fake CAPTCHA checkbox or
"double-click to verify" prompt sits exactly over the target control — highly effective
and the canonical double-clickjacking lure.
When to use: justify a click/double-click in a spot you choose; very believable.

**▸ B6. Video / play-button decoy.** A fake video player; the "play" overlay sits over the
hidden action. Victims reflexively click play.
When to use: content sites, embedded-media context.

**▸ B7. Fake UI-chrome decoy.** Fake scrollbar, cookie-consent "Accept", "Download", or
"Skip ad" button positioned over the real control.
When to use: mimic a UI element the victim expects to click there.

---

## §C — Interaction-type variants

The gesture being hijacked. Deep-dives in `03`.

**▸ C1. Classic single-click action hijack ★.** One invisible click fires one
state-changing control (A1 + B5). The default and strongest case.
When to use: target action completes in a single click.

**▸ C2. Double-clickjacking (Yibelo, 2024/2025) ★★.** No iframe. `window.open()` a popup
with a "double-click here" decoy; on the first `mousedown` the opener/parent
`window.location` is swapped to the sensitive page (e.g. an OAuth authorize screen), and
the popup closes itself so the **second** click lands on the now-swapped page's button.
**Bypasses XFO, `frame-ancestors`, and `SameSite`** because it is a top-level same-site
navigation, not framing. Full mechanism in `03` §C2 and `04` §E10.
When to use: target refuses framing, or needs two clicks, or is cookie-`SameSite`-gated.

**▸ C3. Drag-and-drop data exfiltration ★.** Victim is induced (game drag) to drag
**selected secret text/token** out of the framed/visible target page into an attacker-
controlled field or draggable zone — moves data cross-origin via the HTML5 DnD API
(Paul Stone). Defeats SOP read-restriction for user-initiated drags.
When to use: a secret (API key, CSRF token, email, address) is selectable/visible in the
framed page and you cannot read it via script.

**▸ C4. Drag-and-drop data injection.** Reverse of C3: victim drags attacker-controlled
text **into** a framed form field (e.g. an attacker's email into a "recovery email" box),
then an overlaid button submits it.
When to use: write a value into a field that is otherwise unreachable cross-origin.

**▸ C5. Cookiejacking / local-content theft.** Drag-based extraction of a cookie or local
file surfaced in the framed document (classic IE `cookiejacking`); modern variant drags
content exposed by the target into an attacker drop zone.
When to use: legacy/edge targets that surface cookies or local files in framed content.

**▸ C6. Filljacking / prefilled-form hijack ★.** The target form accepts field values via
**GET parameters**; frame it with attacker values prefilled, overlay a decoy over the
submit button — the victim's click submits attacker data as themselves.
```html
<iframe src="https://‹target›/profile?email=attacker@evil.test"></iframe>
```
When to use: the target reflects query params into form fields and submits with one click.

**▸ C7. Keystroke / keyboard redirection (strokejacking).** Steal focus to a hidden framed
field mid-typing (via `focus()`, `autofocus`, or `accesskey`) so some of the victim's
keystrokes land in the target — or redirect specific keys to a hidden input.
When to use: the sensitive action needs typed input and you can time a focus steal.

**▸ C8. Text-selection extraction.** Trick the victim into select-all + drag (or a
"copy to continue" game) to lift framed page text cross-origin (variant of C3).
When to use: no single draggable element, but page text is selectable.

**▸ C9. Mobile tapjacking ★.** On Android, an overlay (toast/`SYSTEM_ALERT_WINDOW`/
`TYPE_APPLICATION_OVERLAY`) or a framed WebView sits over a sensitive control; the tap
passes to the underlying app/permission dialog. Web analogue: transparent overlay in a
mobile browser. Defense: `filterTouchesWhenObscured` / `FLAG_SECURE`.
When to use: mobile app or mobile-web target with overlay-able sensitive taps.

**▸ C10. Swipejacking.** Hijack a swipe/slide gesture — e.g. a hidden "slide to
confirm/pay" slider under a decoy "slide to unlock the game" control.
When to use: the sensitive action is a slider/drag-to-confirm rather than a click.

**▸ C11. Whack-a-frame / scroll-chase multi-click.** Reposition the target after each click
(A10 + B1) so a sequence of game clicks walks the victim through several controls.
When to use: multi-step action where each step's control is in a different place.

---

## §D — Multi-step & impact chains

Turning a gesture into something that scores. Detail in `05`.

**▸ D1. Multi-step wizard clickjacking.** Ordered overlays reveal the next decoy only after
each click, walking the victim through a confirm→confirm→submit flow (e.g. add-to-cart →
checkout → place order).
When to use: the action needs several sequential clicks on different controls.

**▸ D2. Nested-iframe multi-action.** Several framed controls (or several frames) placed for
a sequence in one view.
When to use: multiple controls must be hit without a reload.

**▸ D3. Likejacking ★.** Invisible social **Like** button over a lure — the original
mainstream clickjacking (Facebook). Inflates/forces a like/reaction as the victim.
When to use: social surfaces with a one-click endorsement control.

**▸ D4. Sharejacking.** Same, for **Share/Tweet/Repost** — forces content propagation.
When to use: social share/repost controls; pairs with worm-like spread.

**▸ D5. Follow / subscribe-jacking.** Force a follow/subscribe/connect click.
When to use: growth-metric or social-graph manipulation.

**▸ D6. OAuth / consent-grant hijack ★★.** Frame (or double-click swap to) the OAuth
**authorize/"Allow"** screen so one click grants an attacker app access to the victim's
account — often full ATO-grade. See `05` and `../oauth-saml`.
When to use: an OAuth consent screen is frameable or swap-able and the victim is logged in.

**▸ D7. One-click destructive action ★.** Delete account/repo/project, revoke a key,
deactivate, close — irreversible single clicks.
When to use: a destructive control exists without a typed-confirm re-prompt.

**▸ D8. Settings / email change → ATO precursor.** Flip a privacy/role setting, or change
the account email/recovery address, then trigger password reset to the new address.
When to use: email/recovery field is set via a one-click or prefilled (C6) flow.

**▸ D9. Self-XSS delivery.** Use UI redress to make the victim trigger an
interaction-gated self-XSS (paste-into-devtools lure, or click a control that injects the
stored payload into their own session). See `../xss`.
When to use: you have a self-XSS that needs victim interaction to fire.

**▸ D10. Payment / fund-transfer confirm hijack.** Hijack the final "Confirm payment" /
"Send" click (or a slide-to-pay, see C10).
When to use: a money-movement confirm step is reachable with one gesture.

---

## §E — Frameability / header defense-bypass

Getting a "protected" target into your surface. Full detail in `04`.

**▸ E1. Missing XFO *and* `frame-ancestors` ★.** The target sets neither — directly
frameable. Confirm in a real browser (`06`).
When to use: always check first; the most common real-world case.

**▸ E2. Legacy `ALLOW-FROM` fails open.** `X-Frame-Options: ALLOW-FROM ‹uri›` is
unsupported in modern browsers → **no protection** applied → frameable by anyone.
When to use: target relies on `ALLOW-FROM` as its only defense.

**▸ E3. Multiple / joined XFO values.** `X-Frame-Options: SAMEORIGIN, DENY` or
space/comma-joined values are invalid; some browsers ignore the header entirely → frameable.
When to use: misconfigured header with more than one value.

**▸ E4. Path/endpoint-specific gap ★.** XFO/`frame-ancestors` set on some routes but not
the sensitive one (or on the app but not an API/legacy/`m.`/AMP variant that performs the
same action). Frame the unprotected equivalent.
When to use: inconsistent header coverage across routes/hosts.

**▸ E5. `frame-ancestors` typo / invalid token.** A malformed source (`'self '`,
`frame-ancestor`, `https//…`, stray char) can cause the directive to be dropped → no
framing protection.
When to use: audit the exact CSP string for syntax errors.

**▸ E6. Overly broad allowlist.** `frame-ancestors *`, `http:`, `https:`, or a wildcard
scheme/host, or a listed partner origin **you control** → you can frame it.
When to use: allowlist includes `*`/scheme-wildcards or an origin you own.

**▸ E7. `SAMEORIGIN`/`'self'` + subdomain takeover or self-XSS ★.** Framing is allowed
from same origin; take over a dangling subdomain on an allowed origin, or use an
HTML-injection/self-XSS on an allowed page, to host your framing attack *from inside the
allowed set*. Pairs with the `recon-info-disclosure`/takeover surface.
When to use: `'self'`/`SAMEORIGIN` policy + any foothold on an allowed origin.

**▸ E8. `frame-ancestors` only in `<meta>`.** CSP `frame-ancestors` is **ignored** in a
`<meta http-equiv>` tag — if that is the only place it is set, the page is frameable.
When to use: policy present in HTML but absent from response headers.

**▸ E9. XFO only via `<meta>`.** `X-Frame-Options` in a `<meta>` tag is never honored →
frameable.
When to use: XFO "set" in markup, not as a header.

**▸ E10. Double-clickjacking defeats XFO *and* `frame-ancestors` ★★.** No iframe at all;
top-level tab swap (§C2) ignores every framing header and `SameSite`. The universal
fallback when headers are correctly set. Full mechanism in `04` §E10 / `03` §C2.
When to use: headers are correctly configured and un-bypassable by E1–E9.

---

## §F — JavaScript framebuster bypasses

When there is **no header**, only a framebuster script. These are from the Stanford
*Busting Frame Busting* taxonomy; full detail + code in `04` §F.

**▸ F1. HTML5 `sandbox` neutralization ★.** `<iframe sandbox="allow-forms allow-scripts"
src=…>` **without** `allow-top-navigation` → the frame cannot navigate `top`, so
`top.location=…` busters silently fail while forms/JS still work. (Even `allow-forms`
alone lets a prefilled-form attack through with no scripts.)
```html
<iframe sandbox="allow-forms" src="https://‹target›/..."></iframe>
```
When to use: the buster relies on `top.location`/`top!=self` and you only need a form/click.

**▸ F2. 204 No Content flushing.** Point the attacker page's navigation at a URL returning
`204 No Content` repeatedly (via a counter + `onbeforeunload`), cancelling the buster's
attempt to navigate `top` without any user prompt.
When to use: buster does `top.location=self.location`; silently defeat it.

**▸ F3. `onbeforeunload` cancel prompt.** Register `window.onbeforeunload` so the buster's
navigation triggers a "Leave/Stay?" dialog; the victim clicks **Stay**, the bust is
cancelled.
```js
window.onbeforeunload=function(){return "Stay on this page?"}
```
When to use: any navigation-based buster; weaker (shows a prompt) but widely effective.

**▸ F4. Double framing ★.** Nest the target two frames deep; a buster that writes
`parent.location` (not `top`) or reads `top.location` across the extra boundary throws a
SecurityException and fails.
When to use: buster accesses `top`/`parent` location in a way that breaks when nested.

**▸ F5. Restyle / override buster.** If the buster hides `<body>` until `self===top`,
override via injected CSS where possible, or exploit the brief render window; or if the
buster's redirect is in a function you can stop (clobbering/sandbox), the hidden style
never matters.
When to use: "hide body then reveal if top" style busters, combined with F1/F6.

**▸ F6. Clobbering `top.location` / unnavigable location.** Define `location` so assignment
is a no-op, or run the frame such that `top.location=` cannot take effect (older engines);
the buster's redirect silently fails.
When to use: buster relies on assigning `location` and the engine allows clobbering.

**▸ F7. XSS-filter abuse (legacy IE/Chrome XSSAuditor).** Reflect the buster script's own
code back through a vulnerable parameter so the browser's XSS filter **deletes** the
script, disabling the bust.
When to use: legacy browser targets with an XSS auditor and a reflected param.

**▸ F8. Referrer-check weakness.** Busters that only run when a `Referer` is present can be
disabled by stripping it (`rel="noreferrer"`, `<meta name=referrer content=no-referrer>`,
`data:`/HTTPS→HTTP downgrade).
When to use: conditional buster keyed on referrer presence.

**▸ F9. `designMode` / `contentEditable` abuse.** Set the parent document's `designMode=on`
so script execution in subframes is disabled in older engines, killing the buster.
When to use: legacy engine where enabling design mode halts frame scripts.

**▸ F10. Mobile-site framebuster gap.** Frame the weaker `m.`/AMP/responsive variant whose
JS buster is missing or different from the desktop site.
When to use: separate mobile endpoint without the desktop's protection.

---

## Choosing fast

- **First:** is there a sensitive action worth framing? (`01` §5). If not, stop.
- **Frameable?** → §A primitive + §C1 click + §B lure → §D impact.
- **Header-protected?** → §E bypass; if none works → **double-clickjacking** (§C2/§E10).
- **Only a JS framebuster?** → §F (start with sandbox F1).
- **Need to read/write a cross-origin secret?** → drag-and-drop (§C3/§C4).
- **Mobile target?** → §C9/§C10.
- **Need two gestures / headers are solid?** → §C2 double-clickjacking.
