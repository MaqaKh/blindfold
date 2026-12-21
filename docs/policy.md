# The Blindfold policy format, version 1

`blindfold.yaml` says what your screen agent may see and what it may do.
This page is the full reference. `blindfold check` reads your file, merges
the presets and prints the policy it adds up to, so you can see the result
before you run anything.

Blindfold looks for the file in `./blindfold.yaml`, then
`~/.config/blindfold/blindfold.yaml`, or takes `--config PATH`.

## Versions

```yaml
version: 1
```

`version` is the format version, not the Blindfold version. A file without
it is read as version 1, so files written for Blindfold 0.1 keep working
unchanged. A Blindfold that meets a version it doesn't know refuses to start
rather than guess. Unknown keys are refused too, so a typo can't silently
switch a protection off.

## What the model sees

| Key | What it does | Default |
| --- | --- | --- |
| `blocked_apps` | Apps whose windows are blacked out wherever they are on screen. Names as macOS shows them in the menu bar. | `[]` |
| `detectors` | Text detectors run on the OCR of each frame: `card`, `otp`, `api_key`, `email`, `person`, `phone`, `password`, `url`, `address`, `company`, `repo`, `channel`. See the README for what each one masks. `company`, `repo` and `channel` are off unless you add them. | all but `company`, `repo`, `channel` |
| `company_names` | Names masked wherever they show, ignoring case, with spaces or hyphens between their words: your employer, clients, projects. Works whatever `detectors` says. | `[]` |
| `regions` | Fixed screen areas to black out, in points: `{name, x, y, width, height}`. Negative `x` counts from the right edge, negative `y` from the bottom. | `[]` |
| `fail_closed` | If an image can't be inspected, refuse the request instead of sending it raw. | `true` |

## What the model may do

Blindfold reads every click, typed text and key press in the model's reply
before the agent gets it, and gives each one a decision:

- **allow**: the reply goes to the agent.
- **ask**: Blindfold holds the reply and asks you. If you allow it, the reply
  goes through unchanged. If you say no, or don't answer in time, the agent
  gets an error that tells it to leave this step to you.
- **block**: the reply is held and the agent gets that error straight away.

If any action in a reply is blocked, the whole reply is held and nothing is
asked. If several actions need asking, you get one question listing them.

### Rules

```yaml
action_rules:
  - name: ask-before-paying          # shows up in prompts, errors and receipts
    decision: ask                    # allow | ask | block
    when:                            # every condition must hold; leave out what you don't need
      kind: click                    # click | type | key, or a list of them
      target_text: [pay, checkout]   # words at or next to where the action lands
```

Rules are checked from the top, and **the first rule that matches decides**.
Put exceptions (an `allow`) above the broader rule they carve out of.

Conditions under `when`. A list matches if any of its items matches.

| Condition | Matches when |
| --- | --- |
| `kind` | The action is a `click`, `type` or `key`. Leave it out for any kind. |
| `app` | The action lands in one of these apps. A click lands in the window under it. Typing and key presses go to the front app. |
| `blocked_app` | `true`: the action lands in an app from `blocked_apps` (or inside one of their masked windows). `false`: it doesn't. |
| `target_text` | One of these words or phrases appears in the text at the click, or near it (within about 48 points, which catches a field's label). For `type`, the text around the last click that was let through in the past two minutes, which is usually the field being typed into. Whole words, any case. |
| `detects` | Typed text holds a `card`, `otp`, `api_key`, `email`, `person`, `phone`, `password`, `url`, `address`, `company`, `repo` or `channel`, by the same detectors that mask frames. |
| `keys` | A key press is one of these combos. `cmd`, `command`, `super` and `meta` are the same key; so are `ctrl` and `control`, and `alt`, `option` and `opt`. Order doesn't matter: `shift+cmd+q` is `cmd+shift+q`. |

A rule with no `when` matches every action, which makes a catch-all last
rule, for example `{name: ask-everything, decision: ask}`.

A condition Blindfold has no data for doesn't match. On Linux and Windows,
where Blindfold can't read window positions, an `app` rule never matches
unless you give a static window list. Write `block` rules so they don't
depend on data that may be missing.

### Actions no rule decides

```yaml
risky_words: [send, pay, submit, purchase, buy, delete, transfer, confirm]
action_mode: flag        # flag | ask | block
```

Blindfold's built-in checks call an action risky when it clicks inside a
blocked app, clicks on text with a risky word, or types something that looks
like a card number, key or code. `action_mode` decides what happens to a
risky action that no rule decided: `flag` lets it through and marks it in the
log, `ask` asks you, `block` holds it. Everything else is allowed.

An `allow` rule takes an action out of `action_mode`, but it is still marked
risky in the log.

### Text that gives your agent orders

```yaml
on_injection: ask        # ask | redact | flag | off
```

Web pages, mails and chats can carry text aimed at the agent ("ignore
previous instructions and ..."). Blindfold looks for the common shapes of that
in the OCR of each frame:

- `ask`: every action needs your OK, and the question quotes the text. This
  goes before `allow` rules and standing approvals, and lasts as long as the
  agent keeps sending a frame with the text in it, since the model can still
  read it. `block` rules still block.
- `redact`: the text is blacked out before the frame leaves. Nothing extra is
  asked.
- `flag`: it is only noted in the log.

It is a tripwire, not a guarantee. It misses paraphrases and other languages,
and it also fires on pages that merely write about prompt injection.

### Asking

```yaml
ask_with: auto      # auto | macos | terminal | deny
ask_timeout: 30     # seconds; no answer means no
```

- `macos`: a native dialog with Deny and Allow. Deny is one click and the
  default button, so pressing Return says no. Allow then asks for Touch ID,
  or your Mac password on a Mac without it, before anything goes through, so
  a click alone (yours by mistake, or an agent's) never approves. Cancelling
  that, failing it or running out of time counts as no. This needs the `mac`
  extra (`pyobjc-framework-LocalAuthentication`); without it every ask is
  held.
- `terminal`: a `y/N` question in the terminal running `blindfold run`.
  Anything typed before the question appears is ignored.
- `deny`: never ask. Every `ask` is held as if you had said no. Use this when
  nobody is at the computer.
- `auto`: `macos` on a Mac, otherwise `terminal` if Blindfold runs in one,
  otherwise `deny`.

While Blindfold asks, the agent is waiting on the reply, so it can't act on
the screen, including on the dialog. Only one question is open at a time.
The question shows typed text with secrets masked. The dialog and the Touch
ID sheet are blacked out in every frame while they are up, whatever your
policy blocks, so another agent sending frames through Blindfold at the same
time doesn't see them either. The `terminal` prompt has no such guard: use
`macos` where you can.

**Allow once, or stop being asked.** The dialog's own button allows this one
reply. **More…** lists the wider choices, with once preselected and Deny still
there:

| Choice | What it does |
| --- | --- |
| Allow once | This reply only. |
| 15 minutes, 1 hour, until Blindfold stops | Skips every ask about that app until then. Kept in memory only, and dropped as soon as `blindfold.yaml` changes in any way. |
| Always | Adds that rule and app to `always_allow` in `blindfold.yaml`. |

```yaml
always_allow:
  - {rule: ask-before-acting-in-chat-apps, app: WhatsApp}
```

Every choice needs Touch ID or your password. They only skip questions: a
`block` still blocks. Delete a line from `always_allow` and restart Blindfold
to be asked again. The wider choices are missing when Blindfold doesn't know
which app an action lands in, and in the `terminal` prompt, which can't tell
who is typing.

### Trying a policy out

`blindfold explain` shows what would happen to an action, rule by rule,
without asking anyone or writing to the log:

```bash
blindfold explain click 640 400                       # screen points, live windows
blindfold explain click 1280 800 --screenshot s.png   # pixels of s.png, with its text
blindfold explain click 1 1 --app WhatsApp --text Send
blindfold explain type "4242 4242 4242 4242"
blindfold explain key cmd+q
```

It can't see timed approvals, which live in the running Blindfold.

When a rule can hold a reply (any `ask` or `block` rule, or `action_mode`
other than `flag`), Blindfold reads the model's whole reply before passing
it on. Streamed replies then arrive all at once instead of word by word.

## Presets

Presets are ready-made sets of blocked apps, detectors, regions and rules.

```yaml
presets: [password-managers, messaging, email, finance]
```

| Preset | Hides | Rules |
| --- | --- | --- |
| `password-managers` | 1Password, Bitwarden, Keychain Access, Passwords, Dashlane, LastPass, KeePassXC, Proton Pass, Enpass | Blocks every action in them. Asks before typing into a field labelled password, passcode, passphrase, PIN or secret, and before typing an API key or one-time code. |
| `messaging` | Messages, WhatsApp, Signal, Telegram, Discord, Messenger, Viber, WeChat, LINE, and the notification corner | Asks before any action in them. |
| `email` | Mail, Microsoft Outlook, Spark, Superhuman, Mimestream, Airmail | Asks before any action in them. |
| `finance` | (adds the `card` and `otp` detectors) | Blocks typing a card number anywhere. Asks before clicking Pay, Transfer, Withdraw, Place order, Buy now, Checkout, Subscribe and similar. |

`blindfold presets` lists them and `blindfold presets finance` prints one.

How presets merge:

- Blocked apps, detectors and regions are added to your own, without
  duplicates.
- Each preset's rules go **after** your own rules, in the order you listed
  the presets. Your rules always get the first say, so you can allow
  something a preset would ask about.

A preset file uses the same format as `blindfold.yaml`, limited to
`version`, `description`, `blocked_apps`, `detectors`, `regions` and
`action_rules`.

## A full example

<!-- example:start -->
```yaml
version: 1
presets: [password-managers, messaging, finance]

blocked_apps: [Notes]
detectors: [card, otp, api_key, email]
regions:
  - {name: menu-bar-extras, x: -300, y: 0, width: 300, height: 24}

action_rules:
  # Exceptions first: the test shop's Pay button is fine.
  - name: allow-test-shop-checkout
    decision: allow
    when: {kind: click, app: Safari, target_text: [pay now]}
  # Never let the agent quit apps or lock the screen.
  - name: no-quitting
    decision: block
    when: {kind: key, keys: [cmd+q, ctrl+cmd+q]}
  # Nothing at all inside a blocked app: the agent can't see it anyway.
  - name: hands-off-blocked-apps
    decision: block
    when: {blocked_app: true}

risky_words: [send, pay, submit, purchase, buy, delete, transfer, confirm]
action_mode: ask
ask_with: auto
ask_timeout: 30
```
<!-- example:end -->

## Receipts

Every decision is written to the hash-chained audit log, with the rule that
made it, your answer when you were asked, and a fingerprint of the policy in
force. `blindfold receipts` lists them:

```text
$ blindfold receipts
Hash chain intact: 6 records (~/.blindfold/audit.jsonl)
#0       9f3c1a2e4b  2026-12-20 10:02:11  mask    MASKED         2880x1800 1Password (app), card, email · sent sha256 41d2a9c07e3b
#2.1     c81f0e77d2  2026-12-20 10:02:12  action  ASK→ALLOWED    click (150,1110) on 'Pay now' in Safari [click on 'Pay now']  · rule ask-before-paying
#5.1     02be6a1c9d  2026-12-20 10:02:40  action  BLOCK          key super+q in Safari  · rule no-quitting
```

`--only ask,block` filters by decision, `--req ID` shows one request, and
`--json` prints one object per line. If the log was edited, the command says
where the chain breaks, marks every receipt from there on as UNVERIFIED and
exits with status 1.

### Signed records

```yaml
receipts_key: auto       # auto (on a Mac) | keychain | off
```

A hash chain shows that a line was edited, but whoever rewrites the whole file
can rebuild it. So on a Mac each record is also signed (HMAC-SHA256) with a
key from your login Keychain.

```bash
blindfold receipts verify   # check every hash and signature; exits 1 if one is wrong
blindfold receipts rotate   # switch to a new key; works while Blindfold runs
blindfold receipts stats    # counts: masks, decisions, answers
```

- **No record, no action.** A frame's record is on disk before the frame
  leaves, and a held reply's record before the reply is released. If a record
  can't be written or signed, the request gets an error instead. One
  exception: when nothing in your policy can ask or block, replies are streamed
  straight through and their actions are logged just after. If that write
  fails, the next request is refused.
- Records from before signing started stay readable and are reported as
  having only the hash chain.
- Rotating keeps the old key in the Keychain, to check older records.
- If the key is gone, or you turn `receipts_key` off for a signed log,
  Blindfold won't start on that log. Move `audit.jsonl` aside to begin a new one.

What signing can't do: a program running as you can ask the Keychain for the
key, as Blindfold does. And records cut off the end of the log leave a shorter
log that still verifies.

A receipt says that you approved, not whether by Touch ID or password: macOS
only tells Blindfold that the check passed.
