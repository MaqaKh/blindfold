import base64

import pytest

from blindfold.images import ImageDecodeError, find_images

PNG = base64.b64encode(b"\x89PNG fake").decode()


def test_openai_chat_completions_data_url_and_string_form():
    body = {"messages": [{"role": "user", "content": [
        {"type": "text", "text": "what's on screen?"},
        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{PNG}", "detail": "high"}},
        {"type": "image_url", "image_url": "https://example.com/shot.png"},
    ]}]}
    refs = list(find_images(body))
    assert [r.kind for r in refs] == ["data", "url"]
    assert refs[0].data == b"\x89PNG fake"
    refs[0].set_image(b"NEW", "image/png")
    refs[1].set_image(b"NEW2", "image/jpeg")
    content = body["messages"][0]["content"]
    assert content[1]["image_url"] == {"url": "data:image/png;base64," + base64.b64encode(b"NEW").decode(), "detail": "high"}
    assert content[2]["image_url"] == "data:image/jpeg;base64," + base64.b64encode(b"NEW2").decode()


def test_openai_responses_input_image_and_computer_screenshot():
    body = {"input": [
        {"role": "user", "content": [{"type": "input_image", "image_url": f"data:image/png;base64,{PNG}"}]},
        {"type": "computer_call_output", "call_id": "c1",
         "output": {"type": "computer_screenshot", "image_url": f"data:image/png;base64,{PNG}"}},
        {"role": "user", "content": [{"type": "input_image", "file_id": "file-123"}]},
    ]}
    refs = list(find_images(body))
    assert [r.kind for r in refs] == ["data", "data", "opaque"]


def test_anthropic_base64_url_and_tool_result():
    body = {"messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": PNG}},
        {"type": "image", "source": {"type": "url", "url": "https://example.com/a.png"}},
        {"type": "tool_result", "tool_use_id": "t1", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}}]},
    ]}]}
    refs = list(find_images(body))
    assert [r.kind for r in refs] == ["data", "url", "data"]
    refs[1].set_image(b"X", "image/png")
    assert body["messages"][0]["content"][1]["source"] == {
        "type": "base64", "media_type": "image/png", "data": base64.b64encode(b"X").decode()}


def test_gemini_and_ollama():
    gem = {"contents": [{"parts": [{"text": "hi"}, {"inlineData": {"mimeType": "image/png", "data": PNG}}]}]}
    oll = {"messages": [{"role": "user", "content": "hi", "images": [PNG, PNG]}]}
    assert len(list(find_images(gem))) == 1
    refs = list(find_images(oll))
    assert len(refs) == 2
    refs[1].set_image(b"Y", "image/png")
    assert oll["messages"][0]["images"][1] == base64.b64encode(b"Y").decode()


def test_text_only_requests_have_no_images():
    assert list(find_images({"messages": [{"role": "user", "content": "hello"}]})) == []


def test_bad_base64_raises():
    with pytest.raises(ImageDecodeError):
        list(find_images({"type": "image_url", "image_url": {"url": "data:image/png;base64,@@@not-b64"}}))
