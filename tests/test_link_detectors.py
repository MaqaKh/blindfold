"""Links, street addresses, repos and chat channels."""

import pytest

from blindfold.config import DEFAULT_DETECTORS, Policy
from blindfold.detectors import scan
from blindfold.ocr import OcrLine
from blindfold.redact import text_masks


def found(line, kinds, context=""):
    return [(h.kind, line[h.start:h.end]) for h in scan(line, kinds, context)]


# ------------------------------------------------------------------ links

@pytest.mark.parametrize("line,link", [
    ("the doc is at https://brightwave.io/welcome?token=tok_abc123XYZ. Ping me",
     "https://brightwave.io/welcome?token=tok_abc123XYZ"),
    ("see https://acme-labs.com/internal for details.", "https://acme-labs.com/internal"),
    ("host: db.kestrel-health.com", "db.kestrel-health.com"),
    ("deploy started https://github.com/kestrel-labs/widget", "https://github.com/kestrel-labs/widget"),
    ("DATABASE_URL=postgres://app:hunter2@10.0.0.5:5432/main", "postgres://app:hunter2@10.0.0.5:5432/main"),
    ("open www.northpine.co.uk/careers", "www.northpine.co.uk/careers"),
    ("wiki: confluence.northpine.internal/display/OPS", "confluence.northpine.internal/display/OPS"),
    ("(link: https://tally-labs.dev/r/42)", "https://tally-labs.dev/r/42"),
])
def test_private_links(line, link):
    assert ("url", link) in found(line, ["url"])


@pytest.mark.parametrize("line", [
    "https://docs.python.org/3/library/re.html",
    "https://en.wikipedia.org/wiki/Luhn_algorithm",
    "https://github.com/microsoft/typescript",
    "https://github.com",
    "github.com",
    "www.google.com/search?q=weather",
    "config.yaml", "package.json", "next.config.js", "settings.local.json", "README.md",
    "Node.js 22 and Vue.js", "version 1.2.3", "e.g. this one", "src/blindfold/redact.py",
    "nadia@riverstone-bank.com",
    "Ends sentence.Next one",
])
def test_not_private_links(line):
    assert found(line, ["url"]) == []


def test_token_in_link_is_one_mask():
    # The api_key detector also sees the token; one mask covers both.
    line = "invite: https://brightwave.io/join?k=sk-proj-abcdefghijklmnopqrstuvwx"
    hits = found(line, ["api_key", "url", "password"])
    assert hits == [("url", "https://brightwave.io/join?k=sk-proj-abcdefghijklmnopqrstuvwx")]


# --------------------------------------------------------------- addresses

@pytest.mark.parametrize("line,addr", [
    ("meeting moved to our office at 350 Bowery, New York, NY 10012, 4th floor.",
     "350 Bowery, New York, NY 10012"),
    ("Lindenstrasse 12, 10969 Berlin, Germany", "Lindenstrasse 12, 10969 Berlin, Germany"),
    ("27 Rue de Rivoli, 75001 Paris, France", "27 Rue de Rivoli, 75001 Paris, France"),
    ("Ship to 1600 Elm Street, Springfield", "1600 Elm Street, Springfield"),
    ("Via Copernico 18, 20125 Milano", "Via Copernico 18, 20125 Milano"),
    ("221B Baker Street, London NW1 6XE", "221B Baker Street, London NW1 6XE"),
    ("Hauptstr. 5", "Hauptstr. 5"),
    ("We're at 42 Harbor Rd.", "42 Harbor Rd."),
])
def test_addresses(line, addr):
    assert found(line, ["address"]) == [("address", addr)]


@pytest.mark.parametrize("line", [
    "Open 3 Google Drive files", "Spring 2026 release", "String 2 of 5",
    "Phase 2 Road map", "Step 4 Way forward", "2 Main changes in this PR", "Version 12 notes",
    "10 Downing", "Room 12, Building B",
])
def test_not_addresses(line):
    assert found(line, ["address"]) == []


# ------------------------------------------------------------------- repos

@pytest.mark.parametrize("line,repo,context", [
    ("kestrel-labs/api", "kestrel-labs/api", ""),
    ("kestrel-labs/api · GitHub", "kestrel-labs/api", ""),
    ("kestrel-labs/api ·..", "kestrel-labs/api", ""),
    ("kestrel-labs / api", "kestrel-labs / api", ""),
    ("Your private repo moved to tallyco/billing", "tallyco/billing", ""),
    ("github.com/kestrel-labs/api", "kestrel-labs/api", ""),
    ("git clone git@github.com:kestrel-labs/api.git", "kestrel-labs/api.git", ""),
])
def test_repos(line, repo, context):
    assert ("repo", repo) in found(line, ["repo"], context)


@pytest.mark.parametrize("line", [
    "microsoft/typescript", "vercel/next.js", "feature/billing", "src/main", "and/or",
    "input/output", "~/code/acme", "12/20", "3/4 done", "TCP/IP", "src/blindfold/redact.py",
])
def test_not_repos(line):
    assert found(line, ["repo"]) == []


# ---------------------------------------------------------------- channels

@pytest.mark.parametrize("line,chan", [
    ("#deals  no DMs in here please", "#deals"),
    ("# platform", "# platform"),
    ("Message #launch-plan", "#launch-plan"),
    ("posted in #eng_oncall yesterday", "#eng_oncall"),
])
def test_channels(line, chan):
    assert found(line, ["channel"]) == [("channel", chan)]


@pytest.mark.parametrize("line", [
    "#434", "fixes #12", "color: #a1b2c3", "#fff", "#include <stdio.h>", "1 # React",
    "# general", "Message #random", "a # b", "C# and F#",
])
def test_not_channels(line):
    assert found(line, ["channel"]) == []


# ----------------------------------------------------------------- defaults

def test_url_and_address_on_repo_and_channel_opt_in():
    assert {"url", "address"} <= set(DEFAULT_DETECTORS)
    assert not {"repo", "channel", "company"} & set(DEFAULT_DETECTORS)
    lines = [
        OcrLine("# deploys", (0, 0, 100, 20)),
        OcrLine("kestrel-labs/api", (0, 30, 200, 50)),
        OcrLine("see https://kestrel-labs.com/internal", (0, 60, 400, 80)),
        OcrLine("at 350 Bowery, New York, NY 10012", (0, 90, 400, 110)),
    ]
    assert [m.kind for m in text_masks(Policy(), lines)] == ["url", "address"]


def test_typing_a_link_is_not_flagged():
    from blindfold.actions import actions_from_text, judge
    acts = actions_from_text('type "https://kestrel-labs.com/internal"\ntype "350 Bowery, New York, NY 10012"')
    v = judge(acts, None, [], list(DEFAULT_DETECTORS))
    assert v[0].reasons == []
    assert v[1].reasons == ["typing a address"]
