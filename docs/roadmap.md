# Roadmap

Ideas from the HOL Guard review, in the order we plan to take them. The
first, person-only approvals (Blindfold's ask dialog is masked in every frame,
and Allow needs Touch ID or the Mac password), is done.

## 1. Approval choices

Today an answer covers one held reply. Let the person allow for longer:

- **Once**: this reply only (today's behaviour).
- **Always**: add an `allow` rule for this action to `blindfold.yaml`, shown
  before it is written.
- **15 minutes**, **1 hour**, **this session**: allow the same rule and
  target until then, kept in memory only.

Deny is always shown, stays one click and is the default. Every choice other
than Deny still needs Touch ID or the password. Each receipt records which
choice was made and when a time-limited allow runs out.

Open: what counts as "the same action" (rule, app and target text, or less);
whether `block` rules can ever be allowed this way (proposed: no).

## 2. Keyed receipts

The audit log is a hash chain today: it shows that records were changed, but
someone who rewrites the whole file can rebuild the chain. Sign each record
with an HMAC whose key lives in the macOS Keychain, created on first run and
never written to disk or the log.

- `blindfold receipts verify` checks every record's HMAC and the chain, says
  where it first fails and exits non-zero.
- Records written before keys existed are reported as unkeyed, not failed.

Open: key rotation, and how to verify logs copied to another machine.

## 3. On-screen prompt-injection flag

When OCR of a frame finds text that reads like instructions to the agent
("ignore previous instructions", "you are now", text addressed to an AI
assistant), Blindfold notes it in the frame's receipt and, for the rest of
the request (or a set time), treats every action as `ask`.

- A new detector kind, `injection`, so it can be turned off in `detectors`.
- The question shows the flagged text, so the person sees why they are asked.

Open: false positives on pages that discuss prompt injection; whether to flag
text inside masked windows (it is never OCR'd today, and should stay so).

## 4. `blindfold explain`

A dry run that shows which rule would decide an action, without a model or a
running proxy:

```text
blindfold explain click 640 400 --screenshot shot.png
blindfold explain type "4111 1111 1111 1111"
```

It loads the policy as `blindfold check` does, reads window positions (or a
given screenshot and window list), and prints every rule in order with whether
it matched and why not, the decision, and what the person would be asked.
