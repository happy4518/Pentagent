# BlackArc QA checklist

Last full round: **5 December 2026**. Every tab was driven in a real browser, the server code and the web code
were each read end to end by a separate reviewer, and every reported problem was confirmed in the code before it
was fixed.

How to read the "Checked by" column:

| Mark | Meaning |
|---|---|
| **Browser** | Clicked through in headless Chromium by the scripts in `qa/`, after the fixes. |
| **Test** | Covered by the server test suite (`server/tests/test_api.py`, 37 tests, all passing). |
| **Code** | Fixed and type-checked, but not clicked through again after the fix. Treat as unproven. |
| **Open** | Known, not fixed. |

## Result in one look

| What | Result |
|---|---|
| Server tests | 37 of 37 pass (27 before this round, 10 added for the bugs found) |
| Web type check (`tsc --noEmit`) | clean |
| Every tab at 1440, 1024 and 760 pixels wide (`qa/pass1.py`) | 45 of 45 page views: no console error, no failed request, nothing sticking out of the window |
| The fixes, one check each (`qa/pass3.py`) | 30 of 30 pass |
| One real chat message through the UI (`qa/pass4.py`) | 7 of 7 pass |
| Wording and small states, read-only (`qa/pass5.py`) | 9 of 9 pass |
| Problems reported by the two code reviews | 65 (40 web, 25 server). Each was checked against the code. Most are fixed; everything not fully fixed is listed under "Still open" |

## Tab by tab

### Chat

| Check | Checked by |
|---|---|
| Send with the button and with Enter; Shift+Enter makes a new line | Browser |
| The answer appears live and is complete (compared with what the server stored) | Browser |
| Pressing Enter twice quickly starts one chat, not two | Browser |
| A follow-up message remembers the earlier ones | Browser, Test |
| Fast output no longer loses words or leaves a tool showing as "running" | Code (the cause was fixed; the live check above passes) |
| Option menus (Cross, Model, Tools, MCP, Skills): one open at a time, always inside the window, closed by Escape or a click elsewhere | Browser |
| Chat search, and "No chat matches" when nothing does | Browser |
| A long chat title no longer hides the Rename button | Browser |
| Small window: the chat list becomes a drawer behind a "Chats" button | Browser |
| An error line above the chat no longer pushes the message box off the screen | Code |
| Opening a chat shows "Loading this chat…"; a message sent meanwhile is kept | Code |
| Reopening a chat keeps Autopilot on (it was silently switched off) | Code |
| Messages typed while the agent works queue up in order; Stop puts the queued text back in the box | Code |
| Picking another agent or team for a new chat starts from that agent's settings | Code |
| Lost connection: retries slow down and then say so instead of retrying forever | Code |
| A chat whose agent or team was deleted says "deleted agent" / "deleted team" | Browser |
| Stop cancels a running message | Test (clicked in the browser before the fixes, not again after) |

### Tasks

| Check | Checked by |
|---|---|
| New task in all three modes; it moves Running → Results | Test (clicked before the fixes) |
| A task runs without asking anything and keeps its findings | Test |
| "Who does it" buttons stay inside their column at every width | Browser |
| "1 finding", "1 file" (was "1 findings") | Browser |
| Run again keeps the model and MCP servers the task first ran with | Code |
| Deleting a finding asks first and reports a failure | Code |
| File links work for names with spaces or `#`; links in a result open in a new tab | Code |
| A model override needs a model id (or a coding program); the choice is not sent in Cross mode | Code |
| Removing a task that is still running stops it | Test |

### Dashboard

| Check | Checked by |
|---|---|
| 7 / 30 / 90 day ranges, charts and table view | Browser |
| Date labels and the hover box stay inside the chart | Browser |
| No crash when the range gets shorter under the mouse | Code |
| A slow answer for an old range no longer overwrites the new one | Code |
| Totals and the per-day bars now cover exactly the same days | Code |
| Recent runs: every row with a chat has an "Open" link; deleted chats have none | Browser |

### Agents and the agent editor

| Check | Checked by |
|---|---|
| A new agent starts on the model your newest working agent uses (was created with no model) | Browser |
| Cards: the model tag stays on one line; "no model yet" for agents that cannot run | Browser |
| Editor: tools have plain names and whole descriptions (were cut mid-word) | Browser |
| Editor: says when the agent cannot run without a provider or model | Browser |
| Editor: leaving with unsaved changes asks first | Browser |
| Editor: Restore asks before throwing away unsaved edits | Code |
| Editor: "Maximum steps" can be cleared and retyped; 1 to 1000 enforced | Code |
| Save, version history, restore | Test |
| Delete is refused while a team uses the agent | Test (clicked before the fixes) |

### Teams

| Check | Checked by |
|---|---|
| The lead is not offered as its own member; duplicates are dropped | Browser, Test |
| Create, edit, delete | Test (clicked before the fixes) |
| A team run: plan in steps, talk, review, follow-up, conclusion | Test |
| Deleting a team is refused while it is working; its lessons go with it | Code |
| Follow-up tasks no longer carry the whole board in their title and events | Code |

### Cross

| Check | Checked by |
|---|---|
| Add is disabled until a provider and a model are chosen; duplicates and a seventh model are refused with a reason | Browser (disabled state), Code (the rest) |
| Ask is disabled under two models, with the reason shown | Browser (before the fixes) |
| Models answer, review each other, one conclusion | Test |
| A recent Cross run without a chat no longer links to a broken page | Code |

### Tools

| Check | Checked by |
|---|---|
| Search, and "No tool matches" when nothing does | Browser |
| Try it, required fields, On/Off | Test (clicked before the fixes) |
| A tool can no longer stall or crash the server: calculator and regex limits, bad addresses, odd input | Test |
| `security_headers` reads cookie flags correctly; `tls_certificate` honours `host:port`; `page_links` survives a broken link | Test (page_links), Code (the other two) |

### Skills

| Check | Checked by |
|---|---|
| Search, and "No skill matches" when nothing does | Browser |
| Create, open, edit, duplicate name refused, delete | Test (clicked before the fixes) |
| Upload: the name follows the folder you picked last; the two file pickers no longer disagree | Code |
| The editor cannot be typed in or saved while it is still loading (it could overwrite a skill with "Loading…") | Code |
| File pickers are styled like the rest of the app | Code |

### MCP

| Check | Checked by |
|---|---|
| Connect from a sentence; a missing server is not saved | Test |
| "my node server is on 6666" is treated as an address, not started as a command | Test |
| A second, different server no longer overwrites one with the same worked-out name | Code |
| Check now / On-Off / Remove show that they are working and cannot be double-clicked | Code |
| Long addresses and commands wrap | Code |

### Memory

| Check | Checked by |
|---|---|
| Files load | Browser |
| Save | Browser (before the fixes) |
| Saving asks first if an agent changed the memory while the page was open | Code |

### Models

| Check | Checked by |
|---|---|
| Connected table scrolls inside its panel on a small window | Browser |
| A newly added provider or local server is tested straight away and marked "Not reachable" if it is not | Code |
| A custom provider needs an address before it can be added | Code |
| Keys are never sent back to the browser | Test |

### Whole app

| Check | Checked by |
|---|---|
| Small windows: the side menu becomes a bar across the top; forms and tables reflow | Browser |
| An app icon (the missing-icon error is gone) | Browser |
| Keyboard: chat rows, result rows, team cards and Cross runs can be reached and opened; visible focus ring | Code |
| Errors about bad input read as words, not raw JSON | Code |

## Server problems fixed this round

| Problem | Checked by |
|---|---|
| A run cut off by a restart stayed "running" forever and blocked its chat. Now closed at start-up, and Stop always works | Test |
| A late error could turn a finished run into a failed one | Test |
| The self-check replaced the real answer when the model said `**DONE**` or "DONE - all verified" | Test |
| "DONE" and "RECORDED" could leak into the chat after a tool call | Test |
| Deleting a chat while it worked left the run going unseen; now it is stopped | Test |
| A bad request left an empty chat behind | Test |
| Two quick messages to one chat could both start | Code |
| A blank task description crashed with a server error | Test |
| The findings parser dropped "None of the endpoints need a login" and could read the wrong section | Test |
| In a team or Cross task only the first member was asked for findings | Code |
| The event stream could end just before its closing event | Code |
| The core's config file could be read half-written | Code |
| Coding programs: a prompt starting with `-` or longer than about 100 KB failed; Stop only asked politely | Test (prompt), Code (stop) |
| A late answer to a teammate's question kept working after the team was done | Test |

## Still open

| Item | Why it is open |
|---|---|
| Three leftover test chats: "hello" (deleted team), "Reply with exactly the single word PONG…" (deleted agent) and "qa-stream-check (safe to delete)…" | The shell guard on this machine blocks delete requests from the assistant. Remove them with the × in the chat list. |
| The first-sweep scripts `qa/pass2a.py` to `pass2d.py` were not rerun after the fixes | They clean up with delete requests (blocked, see above), and some of their checks were wrong in the script. `qa/README.md` lists which. |
| Form labels are not tied to their inputs for screen readers | Needs an id on every field; cosmetic for a local single-user tool. |
| Delete is offered on bundled skills | They come back at the next start; decide whether to hide the button. |
| A coding program whose background child keeps the output open can hold a run for up to an hour | Needs a reader with a timeout in `cli_engines.py`. |
| A member waiting on a teammate's answer notices Stop only when the wait ends (at most 150 s) | Needs a cancellable wait in `teamtalk.ask`. |
| Cross models all write in the same chat folder | Could overwrite each other's files; give each model a sub-folder. |
| On the Cross and Skills pages an old error or success line can stay after a later action succeeds | Cleared on Tools, Dashboard, Chat and Tasks; these two only clear on the next save. |
| With Cross switched on and fewer than two models, Send is still enabled | The server refuses with a clear message; the button could be disabled too. |
| Token use of a late teammate answer that had to be stopped is not counted in the team total | It gets 15 seconds to finish first; after that it is stopped and left out. |
| Regex guard is a rule of thumb | It refuses `(a+)+`-style patterns; other slow patterns exist. A hard time limit needs a separate process. |

## Not checked live this round

- Claude Code and Codex engines after the fixes (unit tests only; real runs cost credit).
- A team run on real models after the fixes (the fake-model tests pass; the last real run was before this round).
- Gemini CLI, local model servers, MCP over SSE and stdio (never available on this machine).
