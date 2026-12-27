import json
from unittest.mock import call, patch

import httpx
import pytest
from groq import RateLimitError
from app.agent.references import event_counts, PromptReferences
from app.agent.nodes import report_generator as generator
from app.agent import llm


def incident():
    events = [dict(event_id=str(i), failed_logins=42) for i in range(4)]
    return dict(status="success", total_events=4, is_truncated=False, events=events)


@pytest.mark.parametrize("problem", ["duplicate", "truncated", "partial", "negative", "missing"])
def test_no_unsafe_sum(problem):
    context = incident()
    rows = context["events"]
    if problem == "duplicate":
        rows[1]["event_id"] = rows[0]["event_id"]
    elif problem == "truncated":
        context["is_truncated"] = True
    elif problem == "partial":
        rows.pop()
    elif problem == "negative":
        rows[0]["failed_logins"] = -1
    else:
        rows[0].pop("failed_logins")
    assert event_counts({"incident_context": context}) == {"event_records": 4}


def test_correction_replay():
    context = incident()
    issue = dict(field_path="generated_report.summary", severity="error",
                 description="Four records were confused with four attempts.",
                 suggested_correction="State the number of event records.", evidence_ids=["ev_1"])
    previous = dict(incident_id="test", summary="Four SSH attempts.", verdict="inconclusive",
                    findings=[], limitations=["Overlap unknown."], evidence_sources=["ev_1"],
                    threat_assessment="Insufficient evidence.")
    state = dict(incident_id="test", investigation_status="investigation_complete",
                 incident_context=context, report_retry_count=1,
                 investigation_findings=dict(summary="Earlier analysis.",limitations=["Timing unknown."]),
                 threat_intelligence_findings=dict(summary="Earlier guidance."),
                 investigation_report=previous,
                 evidence_registry={"ev_1": dict(status="success",source="get_incident_context",
                                                data=context)},
                 validation_result=dict(status="failed", issues=[issue]),
                 validation_errors=[issue["description"]])
    original = json.dumps(state)
    old = PromptReferences(generator.build_report_context(state), state).content
    errors = [RateLimitError("limited", response=httpx.Response(429,
              request=httpx.Request("POST", "https://example.invalid"),
              headers={"Retry-After":str(n)}), body=None) for n in [28, 1, 2]]
    corrected = dict(previous, summary="Four records each report 42 failures. Sum 168, overlap unknown.",
                     evidence_sources=[], findings=[dict(claim="Four records reported.", finding_type="observation",
                                                         confidence="high", evidence_ids=["E1"])])
    with patch.object(generator, "get_llm") as factory, patch.object(llm.time, "sleep") as sleep:
        invoke = factory.return_value.with_structured_output.return_value.invoke
        invoke.side_effect = [*errors, corrected]
        result = generator.generate_multi_agent_report(state)
        assert factory.call_args.kwargs["max_retries"] == 0
        assert sleep.call_args_list == [call(29),call(2),call(3)]
        assert invoke.call_count == 4
        assert all(c == invoke.call_args for c in invoke.call_args_list)
        raw = invoke.call_args.args[0][1].content
    data = json.loads(raw)
    assert len(raw) < len(old)
    assert data["event_counts"] == dict(event_records=4,reported_failures_per_record=42,
                                        sum_reported_failures=168)
    assert data["evidence_registry"]["E1"]["data"] == context
    assert data["validation_feedback"]["issues"][0]["description"] == issue["description"]
    assert data["previous_report"]["summary"] == previous["summary"]
    assert "Timing unknown." in data["limitations"]
    assert result["investigation_report"]["evidence_sources"] == ["ev_1"]
    assert json.dumps(state) == original
