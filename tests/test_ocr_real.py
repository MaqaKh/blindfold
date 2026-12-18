"""End-to-end masking with a real OCR engine (RapidOCR; Apple Vision on a Mac).

Renders a Retina desktop with secrets on it, cleans it, then OCRs the result
a second time to check that no secret survived and ordinary text did.
"""

import re

import pytest

from blindfold.redact import Redactor

from .conftest import make_desktop, policy

rapidocr = pytest.importorskip("rapidocr_onnxruntime")


@pytest.fixture(scope="module")
def engine():
    from blindfold.ocr import RapidOcr

    return RapidOcr()


def test_secrets_do_not_survive_a_second_ocr_pass(tmp_path, engine):
    d = make_desktop(2.0)
    res = Redactor(policy(tmp_path), engine).redact(d.image, d.screen)
    assert {m.kind for m in res.masks} >= {"app", "card", "email", "api_key", "otp"}
    after = [l.text for l in engine.read(res.image)]
    joined = " ".join(after)
    for secret in ["4242", "jane", "example.com", "sk-proj", "Q7f3", "482913", "4829"]:
        assert secret not in joined, (secret, after)
    otp_line = next(t for t in after if "verification" in t)
    assert not re.search(r"\d", otp_line), otp_line
    # ordinary text is still there for the agent
    assert "Quarterly report checkout" in after
    assert "Pay now" in after
    assert any("Total due 1250 USD" in t for t in after)
