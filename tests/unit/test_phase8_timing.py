import httpx
from diagnose_phase8 import traced_send


def test_rate_limit_and_success(capsys):
    url = "https://api.groq.com/openai/v1/chat/completions"
    responses = iter([
        httpx.Response(429, headers={"retry-after": "30"}),
        httpx.Response(200, json={"usage": {"queue_time": 0.12}, "content": "private"}),
    ])
    send = traced_send(httpx.Client.send)
    with httpx.Client(transport=httpx.MockTransport(lambda req: next(responses))) as client:
        for i, code in enumerate([429, 200]):
            req = client.build_request("POST", url, json={"incident": "private"},
                                       headers={"x-stainless-retry-count": str(i)})
            assert send(client, req).status_code == code
    output = capsys.readouterr().out
    for item in ("HTTP=429", "retry_after=30", "retry=1", "queue_time=0.12"):
        assert item in output
    assert "private" not in output
