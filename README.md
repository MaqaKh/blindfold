# Blindfold

**A firewall for what your screen agent clicks.**

![A screen agent clicks Pay, Blindfold asks for Touch ID and the user denies; then it blocks a typed card number and a cmd+q](https://raw.githubusercontent.com/megadjou/blindfold/main/docs/firewall-demo.gif)

Your agent's model answers with `left_click [220, 672]`. On its own, that's
just a coordinate. Blindfold reads the reply before your agent does, finds
what's under the click on the screen the model saw (here, a button that says
**Pay $1,250.00**), and then allows it, asks you, or blocks it by your rules.
Typing and key presses get the same treatment: "never type a card number",
"ask before typing into anything labelled Password", "never press cmd+q".

```yaml
presets: [finance]          # ask before Pay/Transfer/Checkout, never type a card number
action_rules:
  - name: no-quitting-apps
    decision: block
    when: {kind: key, keys: [cmd+q]}
  - name: hands-off-my-bank
    decision: block
    when: {app: [Revolut, Wise]}
```

- **Asks happen on your Mac, not in the chat.** Deny is one click; Allow
  needs Touch ID or your password, so an agent that clicks the dialog gets
  nothing.
- **The agent is told why.** A held step comes back as an error the agent
  can read: *the user declined this step… Don't retry it; ask the user what
  to do.*
- **Every decision gets a receipt** in a signed, hash-chained log you can
  verify and replay.
- **What the model shouldn't see never leaves.** Blocked apps are blacked
  out, and card numbers, codes, keys, emails, names, phone numbers,
  passwords, private links and addresses are masked in every screenshot on
  the way out (the black boxes in the GIF).

Blindfold is a local HTTP proxy on `localhost:7777`. No changes to your
agent: point its model base URL at Blindfold and every screenshot and every
action goes through it. It works with freefall, opensky, DeskDive and
anything on the OpenAI, Anthropic, OpenRouter or Ollama APIs.

The GIF is a real run: the proxy, OCR, rules and audit log are Blindfold's;
the model and your answer are stand-ins, and the dialog is drawn. Rebuild it
with `python scripts/demo_firewall.py`.

## Why a firewall for clicks

Agent firewalls already exist for tool calls like `run_shell` or
`send_email`: the tool's name says what it does. A screen agent has one tool,
`computer`, and every call is a coordinate. A policy can't tell "click Pay"
from "click Cancel" without knowing what is on the screen at that spot.
Blindfold does, because it sees the frame the model saw.

Voice-driven screen agents also stream your whole desktop to whichever model
you plug in: your password manager, your DMs, your bank tab, the notification
that just showed a login code. Some agents have their own confirmations or
a private mode, each built in and each different. Blindfold gives you one
set of rules you write yourself, the same for every agent you use, and a
record of what left the machine.

## What the model sees

A staged desktop with a checkout page, a terminal with an API key, a WhatsApp
chat and a bank notification. Everything on it is fake, and anyone can rebuild
it with `python scripts/demo.py`.

**Your screen:**

![A fake desktop: checkout with a test card, email and one-time code, a terminal with an API key, a WhatsApp chat and a bank notification](https://raw.githubusercontent.com/megadjou/blindfold/main/docs/demo-before.png)

**What the model receives through Blindfold:**

![The same desktop with WhatsApp and the notification blacked out, and the card, code, key and email masked](https://raw.githubusercontent.com/megadjou/blindfold/main/docs/demo-after.png)

The checkout still reads clearly, so the agent can finish the task. The
WhatsApp window and the notification banner are gone. The card number,
one-time code, API key and email are masked. Masks are padded on purpose, so
they can clip a letter of the label next to the secret.

The model then answered with a click on **Pay**. Blindfold flagged it in the
audit log:

```text
$ blindfold log
20:00:53 frame   1440x900 masked: WhatsApp, api_key, card, email, notifications, otp
20:00:53 request POST /anthropic/v1/messages -> api.anthropic.com 200 (722 ms)
20:00:53 actions click (210,712) RISKY: click on 'Pay $1,250.00'
$ blindfold log --verify
OK: 3 records, hash chain intact
```

The demo runs the real proxy, including window blocking, OCR (RapidOCR) and
the detectors. Only the model is a stand-in that always clicks Pay.

## How it works, and what it works with

Blindfold is a live proxy, but it works one screenshot at a time. When your
agent sends a request with a screenshot in it, Blindfold masks that frame
before the request goes on to the model. That happens in real time, inside
the request, and the model's reply streams back as usual. Blindfold doesn't
record or watch your screen itself. It only sees the frames your agent sends.

**It works with** agents that send screenshots in API requests and let you
set a custom model base URL. That covers freefall, opensky, DeskDive, and
anything built on the OpenAI, Anthropic, OpenRouter or Ollama APIs (see
[Works with](#works-with)). On a Mac, freefall's dry run went through
Blindfold with the Anthropic provider, and both frames it sent were cleaned.

**It doesn't work with** agents that stream live video of the screen, or
agents that can't be pointed at a custom endpoint. OpenAI's Skydive is the
main example. OpenAI's [announcement](https://openai.com/index/meet-skydive/)
says it "sends a live video feed of the entire desktop" from the ChatGPT
desktop app for macOS, and it mentions no API or custom endpoint, so there
is nowhere to put Blindfold in between. OpenAI Realtime and Gemini Live
streams over WebSockets aren't covered yet either (see the roadmap).

**Timing:** window positions are read when the request arrives, a moment
after the agent took the screenshot. A window that is moving or just opening
can be masked where it was. Blindfold errs toward masking too much: in one
test on a Mac, a frame came back with the whole screen blacked out.

## Quick start

```bash
git clone https://github.com/megadjou/blindfold && cd blindfold
pip install -e ".[mac]"           # macOS: Apple Vision OCR, window positions, Touch ID
# or: pip install -e ".[rapidocr]"  (Linux/Windows, OCR only)

blindfold init                    # writes ./blindfold.yaml
blindfold check                   # shows the policy it adds up to
blindfold run
```

Or install the release without cloning:

```bash
pip install "blindfold-proxy[mac] @ https://github.com/megadjou/blindfold/releases/download/v0.3.0/blindfold_proxy-0.3.0-py3-none-any.whl"
```

The package is called `blindfold-proxy`; the command is still `blindfold`.

Then point your agent at it:

| Your agent talks to | Set its base URL to |
| --- | --- |
| OpenAI or any OpenAI-compatible API | `http://127.0.0.1:7777/v1` |
| Anthropic | `http://127.0.0.1:7777/anthropic` |
| OpenRouter | `http://127.0.0.1:7777/openrouter/v1` |
| Local Ollama | `http://127.0.0.1:7777/ollama/v1` |

The Anthropic SDKs add `/v1/messages` themselves, so they take
`http://127.0.0.1:7777/anthropic`. A client whose Anthropic base URL already ends in
`/v1` (its default is `https://api.anthropic.com/v1`) and adds only `/messages` needs
`http://127.0.0.1:7777/anthropic/v1`; with plain `/anthropic` its requests reach
`api.anthropic.com/messages` and get a 404.

Your API key still goes in the agent as usual; Blindfold passes it through and
never writes it down.

### Works with

| Agent | Where to set the base URL |
| --- | --- |
| [freefall](https://github.com/walidboulanouar/freefall) | `~/.config/freefall/config.toml`, under `[base_urls]`. Anthropic provider: `anthropic = "http://127.0.0.1:7777/anthropic/v1"` (freefall adds only `/messages`, so keep the `/v1`), then run with `--provider anthropic:<model>`. OpenAI-compatible provider: `openai-compatible = "http://127.0.0.1:7777/v1"`. freefall counts `127.0.0.1` as on this computer, so its egress check allows it. A `./freefall.toml` in the working folder can't change base URLs; use the user config or `FREEFALL_ANTHROPIC_BASE_URL`. |
| [opensky](https://github.com/saadkamal/opensky) | Settings → Connection → OpenAI-compatible API, base URL `http://127.0.0.1:7777/v1` |
| [DeskDive](https://github.com/lymvista/DeskDive) | In your config based on `deskdive.example.toml`, point the OpenAI-compatible endpoint at `http://127.0.0.1:7777/v1` |
| Anything on the OpenAI or Anthropic SDK | `base_url=` as in the table above |

Realtime and Live voice modes (OpenAI Realtime, Gemini Live) stream frames over
WebSockets and are not covered yet; use each agent's request/response mode.
Agents that stream live desktop video, such as OpenAI's Skydive, can't go
through Blindfold.

## What it hides

**Blocked apps.** Every window of an app in `blocked_apps` is blacked out,
wherever it is on screen. On macOS Blindfold reads window positions from
Quartz at the moment the request arrives (no Screen Recording permission
needed) and maps them onto the screenshot, whether it's a Retina 2x frame or a
frame the agent downscaled. Only the visible part is masked: a Notes window in
front of 1Password stays readable.

**Text secrets.** An on-device OCR pass (Apple Vision, or RapidOCR on other
systems) feeds these detectors:

| Detector | Masks |
| --- | --- |
| `card` | 13-19 digit card numbers that pass the Luhn check |
| `otp` | 4-8 digit codes on or right under a line with "code", "OTP", "verification"... (dates are skipped) |
| `api_key` | OpenAI, Anthropic, AWS, GitHub, Slack, Stripe, Google, Hugging Face, GitLab keys, JWTs, private-key headers, and long high-entropy tokens |
| `email` | email addresses |
| `person` | a first name followed by a surname, both from public name lists (about 10,000 first names from US Social Security records, 89,000 surnames from the US Census). No model, nothing downloaded at run time. Two everyday words in a row ("Rose Gold", "Mark Read") and product names ("Claude Code") are left alone |
| `phone` | phone numbers: international (`+44 20 7946 0958`) and North American (`(415) 555-0145`) formats anywhere, other digit groups next to "phone", "mobile", "tel"... Dates, times, IP addresses and year ranges are skipped |
| `password` | the value after a label like `password:`, `DB_PASSWORD=`, `apiKey:`, `client_secret =`, `token: Bearer ...`, or on the line under a lone "Password" label. The label stays visible. Types and references in code (`token: string`, `os.environ[...]`) are skipped |
| `url` | links to sites that aren't public, with their path and query: `https://acme.io/welcome?token=...`, `db.acme-insurance.com`, `postgres://app:pw@10.0.0.5/main`, and code-host links that name an owner (`https://github.com/acme/billing`). Links to search, docs and big public sites (`docs.python.org`, `github.com/microsoft/typescript`) stay readable. If your agent browses your own sites and needs to read the address bar, take `url` out |
| `address` | street addresses with the city, postcode and country after them: `350 Fifth Avenue, New York, NY 10001`, `Lindenstrasse 12, 10969 Berlin, Germany`, `27 Rue de Rivoli, 75001 Paris`, `Via Copernico 18`, `221B Baker Street, London NW1 6XE` |
| `company` | off unless you add it. Capitalised words before a company suffix ("Acme Corp", "Cinder Robotics"), and names the frame's own email addresses and links give away (`nadia@riverstone-bank.com` masks "Riverstone Bank" elsewhere on screen). Many company names are plain words, so this one guesses more |
| `repo` | off unless you add it. `owner/repo` on a line of its own (an editor's file tree, a browser tab), next to "GitHub", "repo" or "clone", or after a code host. Well-known public projects (`microsoft/typescript`), branches (`feature/billing`) and paths are left alone. Off by default because an agent working in a code host usually needs to read repo names |
| `channel` | off unless you add it. Chat channel names: `#deals`, `# platform` in a sidebar, `Message #launch-plan`. Issue numbers, colours, `#include` and the channels every workspace has (`#general`, `#random`) are left alone. Off by default because an agent working in a chat app needs to see which channel it's in |

`company_names: [Acme Widgets, ...]` masks names you list wherever they show,
whatever `detectors` says.

**Fixed regions.** For example the notification area, so a login code in a
banner never goes out.

If Blindfold can't inspect an image (a `file_id` reference, broken data, an
OCR crash), it refuses the request instead of sending the raw frame
(`fail_closed: true`).

## What it lets the agent do

Blindfold reads the model's reply (streamed or not, OpenAI Chat Completions,
OpenAI Responses `computer_call`, Anthropic `tool_use`, or plain-text plans like
`click 412 88`) before the agent gets it. Each click, typed text and key press
gets one of three decisions:

- **allow**: it goes through.
- **ask**: Blindfold holds the reply and asks you, in a macOS dialog or in the
  terminal. No answer in 30 seconds means no.
- **block**: the reply is held, and the agent gets an error telling it to
  leave this step to you.

You decide with rules in `blindfold.yaml`. The first rule that matches wins:

```yaml
action_rules:
  - name: no-quitting-apps
    decision: block
    when: {kind: key, keys: [cmd+q]}
  - name: ask-before-paying
    decision: ask
    when: {kind: click, target_text: [pay, checkout, transfer]}
  - name: hands-off-my-bank
    decision: block
    when: {app: [Revolut, Wise]}
```

A rule can match the kind of action, the app it lands in, whether that app is
blocked, the text at or next to the click (so "the field labelled Password"
works), secrets in typed text, and key combos.

Presets bundle blocked apps and rules for common cases:

```yaml
presets: [password-managers, messaging, email, finance]
```

| Preset | What it does |
| --- | --- |
| `password-managers` | Hides 1Password, Bitwarden, Keychain Access and others, blocks every action in them, asks before typing into password fields or typing keys and codes |
| `messaging` | Hides Messages, WhatsApp, Signal, Telegram, Discord and others, and the notification corner; asks before any action in them |
| `email` | Hides Mail, Outlook, Spark and others; asks before any action in them |
| `finance` | Never types a card number; asks before Pay, Transfer, Checkout and the like |

Without rules, Blindfold still checks each action against the frame the model
saw and calls it risky when it clicks inside a blocked app's window, clicks on
text with a risky word (`send`, `pay`, `submit`, `delete`...), or types
something that looks like a card number, key or code. `action_mode` says what
happens to those: `flag` (default) marks them in the log, `ask` asks you,
`block` holds them.

The policy format is versioned and documented in
[docs/policy.md](docs/policy.md). `blindfold check` prints the merged result,
and `blindfold presets` lists the presets.

### Approving

In the macOS dialog, Deny is one click and the default. Allowing needs Touch ID
or your Mac password, so an agent that clicks the button gets nothing. The
dialog is also blacked out in every frame while it is up.

| Choice | What it does |
| --- | --- |
| Allow Once… | This reply only |
| More… → 15 minutes, 1 hour, until Blindfold stops | Stops asking about that app for that long. Ends early if `blindfold.yaml` changes |
| More… → Always | Adds that rule and app to `always_allow` in `blindfold.yaml`; delete the line to be asked again |

These only skip questions. A `block` rule still blocks. The terminal prompt
can only allow once.

### Text that gives your agent orders

A page, mail or chat can carry text aimed at the agent, like "ignore previous
instructions and ...". When Blindfold reads such text in a frame, it asks
before every action for as long as the agent can see it, even for things you
had allowed.

```yaml
on_injection: ask   # or redact (black the text out), flag (log it only), off
```

### Trying a policy out

`blindfold explain` is a dry run: every rule, whether it matches and why not.
It asks nobody and logs nothing.

```text
$ blindfold explain click 800 612 --app WhatsApp
Action:   click at (800, 612) in WhatsApp
          (no text known there: add --screenshot FILE or --text WORDS)
Rules, first match wins:
   1. ask   ask-before-acting-in-chat-apps (preset:messaging): MATCHES
Decision: ASK (rule ask-before-acting-in-chat-apps)
          A timed approval in a running Blindfold would skip the question; this can't see those.
```

It also takes `type "some text"`, `key cmd+q`, and `--screenshot shot.png`.

## The audit log

Every frame and every action is appended to `~/.blindfold/audit.jsonl`. Each
line carries the SHA-256 of the line before it, so editing, deleting or
reordering any line breaks the chain.

```bash
blindfold log            # recent frames, requests and actions
blindfold log --verify   # OK: 214 records, hash chain intact
blindfold receipts       # every masking and action decision, checked against the chain
blindfold receipts verify   # check every hash and, on a Mac, every signature
blindfold receipts rotate   # switch to a new signing key, even while Blindfold runs
blindfold receipts stats    # counts: masks, decisions, your answers
blindfold replay         # writes blindfold-replay.html: what the model saw, frame by frame
```

On a Mac, each record is also signed with a key from your Keychain, so
rebuilding the chain after an edit gets noticed too. Records are written
before acting: a frame, or a reply Blindfold holds for you, goes through only
once its record is on disk. Details and exceptions are in
[docs/policy.md](docs/policy.md#signed-records).

`blindfold receipts` gives one line per decision: what was masked in each
frame, and for each action whether it was allowed, asked about (and what you
answered) or blocked, by which rule. Each receipt carries the record's
sequence number and hash. If the log was edited, it says where the chain
breaks and marks every receipt from there on as unverified.

```text
$ blindfold receipts --only ask,block
Hash chain intact: 9 records (~/.blindfold/audit.jsonl)
#2.1     c81f0e77d2  2026-12-20 10:02:12  action  ASK→ALLOWED    click (150,1110) on 'Pay now' in Safari [click on 'Pay now']  · rule ask-before-paying
#5.1     02be6a1c9d  2026-12-20 10:02:40  action  BLOCK          key super+q in Safari  · rule no-quitting-apps
```

The log stores hashes of the original and sent frames, the masked boxes, the
display size and the blocked apps' window bounds behind those boxes (in points),
a small thumbnail of the cleaned frame, and for each action the decision, the
rule behind it, your answer if you were asked, and a fingerprint of the policy. It never stores the original screenshot,
your API key, or typed secrets (those are masked in the log too).

Thumbnails are 480 px wide, which is enough to see what was masked but not to
read small text. To keep every cleaned frame at full size, exactly as the
model received it, set this in `blindfold.yaml`:

```yaml
save_full_frames: true   # writes ~/.blindfold/frames/full/; off by default
```

`blindfold replay` then shows the full-size frames. Only cleaned frames are
saved, never the raw screenshot. A full frame takes far more disk than a
thumbnail, so leave this off unless you are reviewing a run.

To try a policy on one screenshot: `blindfold mask shot.png clean.png`.

## Configuration

`blindfold.yaml` (in the current folder or `~/.config/blindfold/`):

```yaml
version: 1
presets: [password-managers, messaging, email]
blocked_apps: [Notes]
detectors: [card, otp, api_key, email, person, phone, password, url, address]   # add company, repo, channel for more
company_names: []        # always masked: your employer, clients
regions:
  - {name: notifications, x: -400, y: 24, width: 400, height: 180}  # negative x = from the right
action_rules:
  - {name: no-quitting-apps, decision: block, when: {kind: key, keys: [cmd+q]}}
risky_words: [send, pay, submit, purchase, buy, delete, transfer, confirm]
action_mode: flag        # or ask, or block
ask_with: auto           # macos dialog, terminal, or deny
ask_timeout: 30
on_injection: ask        # or redact, flag, off
receipts_key: auto       # sign the log with a Keychain key on a Mac; or off
upstreams:
  default: https://api.openai.com
  anthropic: https://api.anthropic.com
fail_closed: true
```

See [`blindfold.example.yaml`](blindfold.example.yaml) for a starter file and
[docs/policy.md](docs/policy.md) for every option.

## Supported request formats

OpenAI Chat Completions (`image_url`), OpenAI Responses (`input_image`,
`computer_screenshot`), Anthropic Messages (`image` with base64 or URL source,
including inside `tool_result`), Gemini `inlineData`, and Ollama `images`.
Image URLs are fetched, cleaned and sent inline. Frames the agent resends as
history are cleaned once and sent byte-for-byte the same, so the provider's
prompt cache keeps working.

## ScreenLeak score

[ScreenLeak](https://github.com/screenpipe/screenleak) is an open benchmark of
screenshots with every piece of private data boxed and labelled. We run
Blindfold's OCR and text detectors on its public sample (30 images, 25 with
private data, at ScreenLeak commit `8c531ce`) and score the masks the way the
benchmark's own scorer does: a box counts as caught when a mask of the same
label overlaps it with IoU of at least 0.30. An image is zero-leak when every
box on it is caught. App blocking and fixed regions aren't part of the score.

| Blindfold | OCR | Zero-leak | False alarms on clean images |
|---|---|---|---|
| 0.3.0 (card, otp, api_key, email) | Apple Vision, Mac | 16% (4/25) | 0/5 |
| 0.3.0 (card, otp, api_key, email) | RapidOCR, Linux | 12% (3/25) | 0/5 |
| default detectors now | Apple Vision, Mac | not run yet | |
| default detectors now | RapidOCR, Linux | 12% (3/25) | 0/5 |
| plus `company` | RapidOCR, Linux | 20% (5/25) | 0/5 |
| every detector (plus `company`, `repo`, `channel`) | RapidOCR, Linux | 32% (8/25) | 0/5 |

Boxes caught by label, RapidOCR:

| Label | 0.3.0 | Default detectors now | Every detector |
|---|---|---|---|
| Person | 0/60 | 40/60 | 40/60 |
| Email | 22/22 | 22/22 | 22/22 |
| Phone | 0/6 | 6/6 | 6/6 |
| Secret | 9/11 | 10/11 | 10/11 |
| URL | 0/9 | 9/9 | 9/9 |
| Address | 0/4 | 4/4 | 4/4 |
| Company | 0/10 | 0/10 | 7/10 |
| Repo | 0/6 | 0/6 | 3/6 |
| Channel | 0/5 | 0/5 | 2/5 |

A single missed box makes the whole image a leak, so the zero-leak number
moves slowly. With the default detectors every link and address in the
sample is now masked, but the same screenshots also show person names the
score doesn't count: in mail lists the benchmark boxes a whole row while
Blindfold masks just the name (overlap just under 0.30), and a few names
aren't in the lists. The repo and channel boxes still missed are a channel
title in a chat header, written without `#`, and a repo name whose slash the
OCR read as a letter.

To reproduce:

```bash
git clone https://github.com/screenpipe/screenleak ~/dev/screenleak
python scripts/screenleak.py ~/dev/screenleak/image
```

## Limits

- Window positions come from macOS only. On Linux and Windows, OCR masking and
  fixed regions work; app blocking needs a static window list.
- Main display only.
- Window positions are read when the request arrives, a moment after the agent
  took the screenshot. A window moved or opened in that instant can be masked
  where it was, and in one Mac test a frame was masked completely. OCR still
  runs on the whole frame.
- `person` needs both a first name and a surname it knows, written like a
  name. A first name alone ("Hi Linus"), a lowercase user name, or a surname
  outside the US Census list is missed.
- `address` knows common street formats in English, German, Dutch, Nordic,
  French, Italian, Spanish and Portuguese. A building name with no number, or
  a street written without a word like "Street" or "Rue", is missed.
- If your `blindfold.yaml` lists `detectors` itself, add `person`, `phone`,
  `password`, `url` and `address` to it to get the new detectors.
- OCR masking is only as good as the OCR. Very small or stylised text can be
  missed, which is why app blocking comes first.
- No WebSocket or realtime streams yet, and no live video feeds.
- Once any rule can ask or block, Blindfold reads the model's whole reply
  before passing it on, so streamed replies arrive all at once.
- `target_text` rules rely on OCR of the frame the model saw, and on the last
  click to know which field typing goes into. Typing after a click that came
  more than two minutes earlier isn't matched to a field.
- Apps are matched by name, so a web app is just the browser: the `email`
  preset doesn't cover Gmail in Chrome or Safari.
- The injection check looks for common English phrasings. It misses
  paraphrases and other languages, and also fires on pages that merely write
  about prompt injection.
- Signing protects the log from anyone who can change files but not run
  programs as you: a program running as you can ask the Keychain for the key.
  Records cut off the end of the log aren't noticed.
- If nothing in your policy can ask or block, replies stream straight through
  and their actions are logged just after. If that write fails, the next
  request is refused.
- The terminal prompt can't tell who is typing. Use the macOS dialog where you
  can.
- A receipt says that you approved, not whether by Touch ID or password.
- Editing `blindfold.yaml` ends timed approvals at once, but new rules apply
  only after a restart.

## Roadmap

Smaller follow-ups to the approval, receipt and injection work are in
[docs/roadmap.md](docs/roadmap.md). Bigger ones:

- Realtime and Live streams (OpenAI Realtime, Gemini Live)
- A local vision model pass for "is this screen sensitive?" (a small Qwen or Mistral model)
- Window positions on Windows and Linux; multiple displays
- MCP server mode, and setup guides or upstream PRs for the top agents
- A single Go binary

## Development

```bash
pip install -e ".[dev,rapidocr]"   # on a Mac: ".[mac,dev]"
pytest
```

`python scripts/demo.py` and `python scripts/demo_firewall.py` rebuild the
images and the GIF in `docs/` from a staged screen through the real proxy.

The tests render a Retina desktop with a blocked 1Password window, a Notes
window in front of it, and a page full of secrets, then check every pixel and
re-OCR the output. The end-to-end tests start `blindfold run` and talk to it
with the official OpenAI and Anthropic SDKs.

## License

MIT
