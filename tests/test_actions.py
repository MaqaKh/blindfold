import json

from blindfold.actions import FrameContext, StreamCollector, actions_from_response, actions_from_text, judge
from blindfold.ocr import OcrLine
from blindfold.redact import Mask

RISKY = ["send", "pay", "submit"]


def frame():
    return FrameContext(
        2880, 1800,
        masks=[Mask("app", "1Password", (1800, 240, 2720, 900))],
        lines=[OcrLine("Pay now", (81, 1090, 295, 1142)), OcrLine("Quarterly report", (84, 128, 755, 180))],
    )


def test_openai_chat_tool_calls():
    body = {"choices": [{"message": {"tool_calls": [
        {"id": "1", "type": "function", "function": {"name": "click", "arguments": json.dumps({"x": 100, "y": 1110})}},
        {"id": "2", "type": "function", "function": {"name": "type_text", "arguments": json.dumps({"text": "hello"})}},
    ]}}]}
    acts = actions_from_response(body)
    assert [(a.kind, a.x, a.y, a.text) for a in acts] == [("click", 100, 1110, None), ("type", None, None, "hello")]


def test_openai_responses_computer_call():
    body = {"output": [{"type": "computer_call", "call_id": "c", "action": {"type": "click", "x": 2000, "y": 300}}]}
    (a,) = actions_from_response(body)
    assert (a.kind, a.x, a.y) == ("click", 2000, 300)


def test_anthropic_computer_tool_use():
    body = {"type": "message", "stop_reason": "tool_use", "content": [
        {"type": "text", "text": "Clicking Pay"},
        {"type": "tool_use", "id": "t", "name": "computer", "input": {"action": "left_click", "coordinate": [150, 1100]}},
    ]}
    (a,) = actions_from_response(body)
    assert (a.kind, a.x, a.y) == ("click", 150, 1100)


def test_plain_text_plans():
    acts = actions_from_text('click 412 88\ntype "hello world"\n')
    assert [(a.kind, a.x, a.y, a.text) for a in acts] == [("click", 412, 88, None), ("type", None, None, "hello world")]


def sse(*events):
    return b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events) + b"data: [DONE]\n\n"


def test_stream_openai_chat_tool_call_split_across_chunks():
    raw = sse(
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"name": "click", "arguments": '{"x": 1'}}]}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '00, "y": 1110}'}}]}}]},
    )
    c = StreamCollector()
    for i in range(0, len(raw), 7):  # deliberately awkward chunk boundaries
        c.feed(raw[i:i + 7])
    (a,) = c.actions()
    assert (a.kind, a.x, a.y) == ("click", 100, 1110)


def test_stream_anthropic_tool_use():
    raw = sse(
        {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "name": "computer", "input": {}}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"action": "type", '}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '"text": "4242 4242 4242 4242"}'}},
    )
    c = StreamCollector()
    c.feed(raw)
    (a,) = c.actions()
    assert (a.kind, a.text) == ("type", "4242 4242 4242 4242")


def test_stream_openai_responses_completed_event():
    raw = sse({"type": "response.output_text.delta", "delta": "hi"},
              {"type": "response.completed", "response": {"output": [
                  {"type": "computer_call", "action": {"type": "click", "x": 5, "y": 6}}]}})
    c = StreamCollector()
    c.feed(raw)
    (a,) = c.actions()
    assert (a.x, a.y) == (5, 6)


def test_judge_flags_risky_and_passes_ordinary():
    acts = actions_from_text('click 120 1115\nclick 2000 300\nclick 300 150\ntype "4242 4242 4242 4242"\ntype "quarterly numbers"')
    v = judge(acts, frame(), RISKY, ["card", "otp", "api_key", "email"])
    assert [x.risky for x in v] == [True, True, False, True, False]
    assert "click on 'Pay now'" in v[0].reasons
    assert "click inside blocked app 1Password" in v[1].reasons
    assert v[3].reasons == ["typing a card"]
