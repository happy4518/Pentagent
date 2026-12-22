# Browser checks

These scripts drive the real app in headless Chromium and report what breaks. They need both servers running
(`./run.sh`) and the `chromium` program on the path. Run them from this folder with the project's Python:

```bash
cd qa && ../.venv/bin/python pass1.py
```

Screenshots and result files go to `qa/out/` (not in git).

| Script | What it does | Changes data? |
|---|---|---|
| `pass1.py` | Loads every tab at 1440, 1024 and 760 pixels wide. Reports console errors, failed requests and anything sticking out of the window. Takes a screenshot of each. | No |
| `pass3.py` | One check for each fix of the December 2026 round: chat menus, long titles, the narrow layout, chart labels, new-agent model, unsaved-changes warning, empty search states. | Creates an agent named `qa-new-agent` and deletes it again |
| `pass4.py` | Sends one real chat message through the UI and checks the answer on screen is whole, a double Enter sends once, and a follow-up remembers. Uses the default agent's model, so it costs a few tokens. | Leaves one chat titled "qa-stream-check (safe to delete)" |
| `pass5.py` | Wording and small states: plurals, "no model yet", "deleted agent", Open links. | No |
| `look.py` | Two screenshots of states that need a click first (the chat drawer, an open menu). | No |
| `pass2a.py` to `pass2d.py` | The first sweep: create, edit and delete on every tab; start, stop and rerun tasks; a chat. | Yes: creates items named `qa-…` and deletes them |
| `cdp.py` | The driver the others use: `goto`, `click`, `fill`, `js`, `shot`, `overflow`, `wait_for`. | |

## Things to know

- **Deleting.** `pass2*.py` and `pass3.py` clean up with HTTP DELETE requests to the local API. If a shell guard
  blocks those for an assistant (it does on this machine), run these scripts yourself.
- **`pass2*.py` have checks that are wrong in the script, not in the app.** They were written for a first look and
  not rerun after the fixes. Known slips: clicking "Connect" also matches an example chip on the MCP page; toggling
  a result that is already open closes it, so the following checks fail; the chat search check counts the wrong
  elements (rows are `div.conv`); the header select needs values like `a:<agent id>`; one text comparison is
  case-sensitive. Fix those before trusting a FAIL from them.
- **The layout check is a rule of thumb.** `overflow()` in `cdp.py` flags things that reach past the window or
  spill their own box, and skips what is inside a closed menu. It cannot tell you a page looks bad. Open the
  screenshots.
- **Adding a check.** Copy the shape of `pass5.py`: `check("what should be true", condition)`. Keep each check to
  one sentence that would make sense in `docs/QA-CHECKLIST.md`.
