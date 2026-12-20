# Blindfold

**Your screen agent sees the task, not your passwords.**

![Blindfold masking a desktop screenshot before it reaches the model](https://raw.githubusercontent.com/MaqaKh/blindfold/main/docs/blindfold-demo.gif)

Blindfold is a local privacy firewall for screen agents. It sits between your
agent and the model as an HTTP proxy on `localhost:7777`. Before any
screenshot leaves your machine, it blacks out the windows of apps you blocked
and masks card numbers, one-time codes, API keys and email addresses. It reads
the clicks and keystrokes the model sends back and allows them, asks you, or
blocks them by your rules. It keeps a tamper-evident log of every frame that
went out and every decision it made.

No changes to your agent. Change one setting, its model base URL, and every
frame goes through Blindfold.

## See it work

A staged desktop with a checkout page, a terminal with an API key, a WhatsApp
chat and a bank notification. Everything on it is fake, and anyone can rebuild
it with `python scripts/demo.py`.

**Your screen:**

![A fake desktop: checkout with a test card, email and one-time code, a terminal with an API key, a WhatsApp chat and a bank notification](https://raw.githubusercontent.com/MaqaKh/blindfold/main/docs/demo-before.png)

**What the model receives through Blindfold:**

![The same desktop with WhatsApp and the notification blacked out, and the card, code, key and email masked](https://raw.githubusercontent.com/MaqaKh/blindfold/main/docs/demo-after.png)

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

## Why

Voice-driven screen agents stream your whole desktop to whichever model you
plug in: your password manager, your DMs, your bank tab, the notification that
just showed a login code. The open-source agents let you choose the model, but
none of them let you hide a window, mask a card number or see afterwards what
left the machine. Blindfold adds that layer once, for all of them.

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
git clone https://github.com/MaqaKh/blindfold && cd blindfold
pip install -e ".[mac]"           # macOS: Apple Vision OCR, window positions, Touch ID
# or: pip install -e ".[rapidocr]"  (Linux/Windows, OCR only)

blindfold init                    # writes ./blindfold.yaml
blindfold check                   # shows the policy it adds up to
blindfold run
```

Or install the release without cloning:

```bash
pip install "blindfold-proxy[mac] @ https://github.com/MaqaKh/blindfold/releases/download/v0.1.0/blindfold_proxy-0.1.0-py3-none-any.whl"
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
  terminal. No answer in 30 seconds means no. In the dialog, Deny is one click
  and Allow needs Touch ID or your Mac password, so only you can approve. You
  can allow once, stop being asked about that app for a while, or always.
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

**Text that gives your agent orders.** When a frame holds text like "ignore
previous instructions", Blindfold asks before every action while the agent can
see it. `on_injection` can black it out instead. It is a tripwire that misses
paraphrases, not a guarantee.

## The audit log

Every frame and every action is appended to `~/.blindfold/audit.jsonl`. Each
line carries the SHA-256 of the line before it, so editing, deleting or
reordering any line breaks the chain.

```bash
blindfold log            # recent frames, requests and actions
blindfold log --verify   # OK: 214 records, hash chain intact
blindfold receipts       # every masking and action decision, checked against the chain
blindfold receipts verify   # check every hash and, on a Mac, every signature
blindfold receipts stats    # counts: masks, decisions, answers
blindfold explain click 640 400   # dry run: which rule would decide, and why
blindfold replay         # writes blindfold-replay.html: what the model saw, frame by frame
```

On a Mac, records are also signed with a key from your Keychain, so rewriting
the whole file doesn't go unnoticed either, and nothing goes through unless its
record could be written. See [docs/policy.md](docs/policy.md#signed-records).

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
detectors: [card, otp, api_key, email]
regions:
  - {name: notifications, x: -400, y: 24, width: 400, height: 180}  # negative x = from the right
action_rules:
  - {name: no-quitting-apps, decision: block, when: {kind: key, keys: [cmd+q]}}
risky_words: [send, pay, submit, purchase, buy, delete, transfer, confirm]
action_mode: flag        # or ask, or block
ask_with: auto           # macos dialog, terminal, or deny
ask_timeout: 30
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

## Limits

- Window positions come from macOS only. On Linux and Windows, OCR masking and
  fixed regions work; app blocking needs a static window list.
- Main display only.
- Window positions are read when the request arrives, a moment after the agent
  took the screenshot. A window moved or opened in that instant can be masked
  where it was, and in one Mac test a frame was masked completely. OCR still
  runs on the whole frame.
- OCR masking is only as good as the OCR. Very small or stylised text can be
  missed, which is why app blocking comes first.
- No WebSocket or realtime streams yet, and no live video feeds.
- Once any rule can ask or block, Blindfold reads the model's whole reply
  before passing it on, so streamed replies arrive all at once.
- `target_text` rules rely on OCR of the frame the model saw, and on the last
  click to know which field typing goes into. Typing after a click that came
  more than two minutes earlier isn't matched to a field.

## Roadmap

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

The tests render a Retina desktop with a blocked 1Password window, a Notes
window in front of it, and a page full of secrets, then check every pixel and
re-OCR the output. The end-to-end tests start `blindfold run` and talk to it
with the official OpenAI and Anthropic SDKs.

## License

MIT
