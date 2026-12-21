from blindfold.config import DEFAULT_DETECTORS, Policy, policy_from_dict
from blindfold.detectors import find_terms, frame_terms, scan
from blindfold.ocr import OcrLine
from blindfold.redact import text_masks

import pytest


def found(line, kinds, context=""):
    return [(h.kind, line[h.start:h.end]) for h in scan(line, kinds, context)]


@pytest.mark.parametrize("line,name", [
    ("Sam Carter 09:14 AM", "Sam Carter"),
    ("Profile of Nora Schmidt", "Nora Schmidt"),
    ("From: Tomás Herrera", "Tomás Herrera"),
    ("cc Rita O'Connor", "Rita O'Connor"),
    ("SamCarter<sam@example.org>", "SamCarter"),  # OCR dropped the space
])
def test_people(line, name):
    assert ("person", name) in found(line, ["person"])


@pytest.mark.parametrize("line", [
    "Claude Code", "Rose Gold", "Max Price", "Mark All As Read", "June Release Notes",
    "Welcome Back", "NaN NaN", "Linus", "Grace period ends Monday", "New Message",
])
def test_not_people(line):
    assert found(line, ["person"]) == []


@pytest.mark.parametrize("line,phone", [
    ("My direct line is +1 (305) 555-0142 if needed", "+1 (305) 555-0142"),
    ("+44 20 7946 0958", "+44 20 7946 0958"),
    ("call (415) 555-0145", "(415) 555-0145"),
    ("212-555-0188", "212-555-0188"),
    ("Mobile: 050 123 45 67", "050 123 45 67"),
])
def test_phones(line, phone):
    assert ("phone", phone) in found(line, ["phone"])


@pytest.mark.parametrize("line", [
    "released 2026-12-18 at 10:42", "server 10.106.26.3", "version 1.12.3456",
    "Copyright 2016-2020 Example Mobile", "order 4815162342", "Clause 252.227-7014",
    "x = +1.12345679", "invoice INV-2026-0142",
])
def test_not_phones(line):
    assert found(line, ["phone"]) == []


@pytest.mark.parametrize("line,value", [
    ("password: Peq781eJvgcfm", "Peq781eJvgcfm"),
    ("DB_PASSWORD=hunter22", "hunter22"),
    ('apiKey: "abc123xyz9"', "abc123xyz9"),
    ("client_secret = 9f8e7d6c5b", "9f8e7d6c5b"),
    ("the wifi password is Tr0ub4dor&3", "Tr0ub4dor&3"),
    ("Authorization token: Bearer a1b2c3d4e5", "a1b2c3d4e5"),
])
def test_labelled_secrets(line, value):
    assert ("password", value) in found(line, ["password"])


def test_value_under_a_lone_label():
    assert found("Peq781eJvgcfm", ["password"], context="Password") == [("password", "Peq781eJvgcfm")]
    assert found("(empty)", ["password"], context="PASSWORD") == []
    assert found("Forgot password?", ["password"], context="Password") == []


@pytest.mark.parametrize("line", [
    "token: string", "password: Optional[str] = None", "password = os.environ['DB_PASSWORD']",
    "password: ********", "password: (empty)", "# first pass: remove duplicates",
    "self.userPassword = userPassword", "token = state.push('x')", "secret: ${DB_SECRET}",
    "token: Error", "password: required",
])
def test_not_labelled_secrets(line):
    assert found(line, ["password"]) == []


def test_one_mask_for_a_labelled_known_key():
    line = "jwt_secret: xoxb-1tXqfGNneQbkoyFmAjhZFY7hehoJ7h"
    assert [k for k, _ in found(line, ["api_key", "password"])] == ["api_key"]


def test_companies_by_suffix():
    assert found("Cinder Robotics", ["company"]) == [("company", "Cinder Robotics")]
    assert found("Northwind Ltd", ["company"]) == [("company", "Northwind Ltd")]
    assert found("Software Architecture", ["company"]) == []
    assert found("The Group", ["company"]) == []


def test_companies_from_the_frame():
    terms = frame_terms(["nadia@riverstone-bank.com", "https://github.com/tidewater-robotics/api",
                         "me@gmail.com", "https://github.com"])
    assert terms == ["riverstone-bank", "tidewater-robotics"]
    hits = list(find_terms("Welcome to Riverstone Bank", terms))
    assert [(h.kind, "Welcome to Riverstone Bank"[h.start:h.end]) for h in hits] == [("company", "Riverstone Bank")]


def test_company_detector_is_opt_in():
    assert "company" not in Policy().detectors
    assert set(DEFAULT_DETECTORS) == {"card", "otp", "api_key", "email", "person", "phone", "password", "url", "address"}
    lines = [OcrLine("Riverstone Bank", (0, 0, 150, 20)), OcrLine("nadia@riverstone-bank.com", (0, 30, 250, 50))]
    assert [m.kind for m in text_masks(Policy(), lines)] == ["email"]
    pol = policy_from_dict({"detectors": ["email", "company"]})
    assert sorted(m.kind for m in text_masks(pol, lines)) == ["company", "email"]


def test_company_names_from_the_policy():
    pol = policy_from_dict({"company_names": ["Acme Widgets"]})
    lines = [OcrLine("Q3 plan for acme-widgets", (0, 0, 240, 20))]
    assert [m.kind for m in text_masks(pol, lines)] == ["company"]
    assert pol.fingerprint() != Policy().fingerprint()


def test_unknown_detector_is_an_error():
    with pytest.raises(ValueError, match="unknown detector"):
        policy_from_dict({"detectors": ["names"]})
