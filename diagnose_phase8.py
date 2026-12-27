"""Run the existing synchronous workflow with temporary, metadata-only diagnostics."""
import runpy
from time import perf_counter
from unittest.mock import patch

import httpx


def traced_send(send):
    def measured(client, request, **kwargs):
        if (request.url.host != "api.groq.com" or
                not request.url.path.endswith("/chat/completions")):
            return send(client, request, **kwargs)
        start = perf_counter()
        try:
            response = send(client, request, **kwargs)
        except Exception as exc:
            print(f"[Groq] {type(exc).__name__} elapsed={perf_counter()-start:.2f}s")
            raise
        duration = perf_counter() - start
        headers = response.headers
        usage = {}
        if response.is_success and response.is_stream_consumed:
            try:
                body = response.json()
                if isinstance(body, dict) and isinstance(body.get("usage"), dict):
                    usage = body["usage"]
            except (ValueError, httpx.ResponseNotRead):
                pass
        fields = ("prompt_tokens", "completion_tokens", "queue_time",
                  "prompt_time", "completion_time", "total_time")
        details = " ".join(f"{key}={usage[key]}" for key in fields
                           if isinstance(usage.get(key), (int, float)))
        print(f"[Groq] HTTP={response.status_code} elapsed={duration:.2f}s "
              f"retry={request.headers.get('x-stainless-retry-count', '?')} "
              f"retry_after={headers.get('retry-after', '-')} "
              f"remaining_tokens={headers.get('x-ratelimit-remaining-tokens', '?')} "
              f"{details}", flush=True)
        return response
    return measured


if __name__ == "__main__":
    with patch.object(httpx.Client, "send", traced_send(httpx.Client.send)):
        runpy.run_module("tests.integration.test_multi_agent_workflow", run_name="__main__")
