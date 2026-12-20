# Roadmap

The ideas from the HOL Guard review are in: person-only approvals, approval
choices, signed receipts, the prompt-injection flag and `blindfold explain`.
[policy.md](policy.md) describes each. What they leave open:

- **Person-only terminal prompt.** The terminal can't tell who types `y`.
  Touch ID could back it on a Mac, as it does the dialog.
- **Cut-off logs.** Records removed from the end of the log aren't noticed.
  Saving the latest record's hash in the Keychain now and then would bound it.
- **Keys other programs can't read.** Any program running as you can ask the
  Keychain for the signing key. A signed helper app could keep it to itself.
- **Reading a changed policy.** Editing `blindfold.yaml` ends timed approvals
  at once, but the new rules apply only after a restart.
- **Injection patterns** in other languages, and fewer false alarms on pages
  that write about prompt injection.
- **Webmail.** Presets match apps by name, so Gmail in a browser isn't covered
  by `email`.
