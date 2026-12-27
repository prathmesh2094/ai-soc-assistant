import json
from time import perf_counter
from unittest.mock import patch

from app.agent.llm import get_llm

from app.agent.nodes.report_generator import (
    generate_multi_agent_report,
    build_report_context,
    REPORT_GENERATION_PROMPT,
)

from app.schemas.evidence import EvidenceRecord
from app.schemas.report import MultiAgentReportSchema


def build_test_state():
    """Prepare minimal evidence for report generation."""

    # Simulate incident statistics
    evidence = EvidenceRecord(
        evidence_type="statistical",
        source="get_incident_statistics",
        collected_by="evidence_loader",
        status="success",
        data={
            "incident_id": "TEST-001",
            "destination_asset": "ssh-server",
            "failed_logins": 48,
            "total_events": 1,
        },
    )

    evidence_id = evidence.evidence_id

    # Simulate completed investigation
    state = {
        "incident_id": "TEST-001",

        "investigation_status": "investigation_complete",

        "intelligence_status": "skipped",

        "incident_context": {
            "incident_id": "TEST-001",
            "destination_asset": "ssh-server",
        },

        "evidence_registry": {
            evidence_id: evidence.model_dump(mode="json")
        },

        "investigation_findings": {
            "summary": (
                "48 failed SSH login attempts were "
                "recorded in one event."
            ),

            "findings": [
                {
                    "claim": (
                        "The event recorded 48 failed "
                        "login attempts."
                    ),
                    "finding_type": "observation",
                    "evidence_ids": [evidence_id],
                    "confidence": "high",
                    "limitations": [],
                }
            ],

            "suspected_threat": "brute_force",

            "verdict": "inconclusive",

            "limitations": [
                "Authentication time window unknown.",
                "Successful login data unavailable.",
            ],

            "requires_threat_intelligence": False,
        },

        "limitations": [
            "Authentication time window unknown.",
            "Successful login data unavailable.",
        ],

        "report_retry_count": 0,
    }

    return state


def run_report_test():
    """Test the report generator independently."""

    state = build_test_state()

    # Inspect context size before calling the LLM
    context = build_report_context(state)

    schema = MultiAgentReportSchema.model_json_schema()

    print("\n--- INPUT ANALYSIS ---")

    print(
        "System prompt characters:",
        len(REPORT_GENERATION_PROMPT),
    )

    print("Context characters:", len(context))

    print(
        "Schema characters:",
        len(json.dumps(schema)),
    )

    print(
        "Evidence records:",
        len(state["evidence_registry"]),
    )

    # Disable automatic retries only for this test
    # to make the first failure easier to diagnose
    # Match the report generator's optimized configuration
    # while disabling retries for diagnostic testing.
    llm = get_llm( max_retries=0, reasoning_effort="low", max_tokens=3000, )

    print("Model:", llm.model_name)

    print("\n--- GENERATING REPORT ---")

    start = perf_counter()

    with patch(
        "app.agent.nodes.report_generator.get_llm",
        return_value=llm,
    ):
        result = generate_multi_agent_report(state)

    duration = perf_counter() - start

    print(
        "Execution time:",
        round(duration, 2),
        "seconds",
    )

    print("\n--- REPORT STATUS ---")
    print(result.get("report_status"))

    print("\n--- GENERATED REPORT ---")

    print(
        json.dumps(
            result.get("investigation_report"),
            indent=4,
            ensure_ascii=False,
        )
    )

    print("\n--- LIMITATIONS ---")
    print(result.get("limitations", []))

    # Verify successful report generation
    assert result.get("report_status") == "report_generated"

    # Validate the returned report structure
    report = MultiAgentReportSchema.model_validate(
        result["investigation_report"]
    )

    # Verify incident identity
    assert report.incident_id == state["incident_id"]

    # Verify evidence references
    assert set(report.evidence_sources).issubset(
        state["evidence_registry"]
    )

    print("\nIsolated report generation passed.")


if __name__ == "__main__":
    run_report_test()