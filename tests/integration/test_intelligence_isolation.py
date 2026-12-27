import json

from time import perf_counter
from unittest.mock import patch

from langchain_core.messages import AIMessage
from langchain_core.callbacks import get_usage_metadata_callback

from app.agent.llm import get_llm

from app.agent.agents.threat_intelligence import (
    execute_intelligence_tool,
    create_rag_evidence_records,
    generate_intelligence_findings,
)

from app.schemas.findings import ThreatIntelligenceFindings

from tests.integration.test_report_isolation import (
    build_test_state,
)


def run_intelligence_test():

    # Reuse the existing synthetic investigation
    state = build_test_state()

    # Retrieve actual SOC knowledge
    result = execute_intelligence_tool(
        {
            "name": "search_soc_playbooks",
            "args": {
                "query": "brute force investigation"
            },
            "id": "test_rag_001",
        },
        state,
    )

    assert result["status"] == "success"

    # Register individual RAG chunks
    records = create_rag_evidence_records(result)

    assert len(records) == 5

    for record in records:

        state["evidence_registry"][
            record.evidence_id
        ] = record.model_dump(mode="json")

    # Simulate completed intelligence reasoning
    state["intelligence_status"] = (
        "intelligence_analysis_complete"
    )

    state["intelligence_messages"] = [
        AIMessage(
            content=(
                "Repeated authentication failures warrant "
                "further investigation. Retrieved playbooks "
                "provide investigation and mitigation guidance. "
                "Successful compromise remains unconfirmed."
            )
        )
    ]

    print("\n--- INPUT SUMMARY ---")

    print(
        "Total evidence records:",
        len(state["evidence_registry"]),
    )

    print("RAG chunks:", len(records))

    # Disable retries but preserve the configuration
    # requested by the production intelligence generator.
    def diagnostic_llm(**kwargs):

        kwargs["max_retries"] = 0

        return get_llm(**kwargs)

    start = perf_counter()

    # Track actual API token consumption
    with get_usage_metadata_callback() as usage:

        with patch(
            "app.agent.agents.threat_intelligence.get_llm",
            side_effect=diagnostic_llm,
        ):

            output = generate_intelligence_findings(
                state
            )

    duration = perf_counter() - start

    print("\n--- EXECUTION TIME ---")
    print(round(duration, 2), "seconds")

    print("\n--- INTELLIGENCE STATUS ---")
    print(output.get("intelligence_status"))

    print("\n--- INTELLIGENCE FINDINGS ---")

    print(
        json.dumps(
            output.get("threat_intelligence_findings"),
            indent=4,
            ensure_ascii=False,
        )
    )

    print("\n--- TOKEN USAGE ---")

    print(
        json.dumps(
            usage.usage_metadata,
            indent=4,
        )
    )

    # Verify structured generation
    assert output.get("intelligence_status") == (
        "intelligence_complete"
    )

    findings = ThreatIntelligenceFindings.model_validate(
        output["threat_intelligence_findings"]
    )

    # Verify every referenced evidence ID exists
    valid_ids = set(state["evidence_registry"])

    for finding in findings.findings:
        assert set(finding.evidence_ids).issubset(valid_ids)

    for action in findings.recommended_actions:
        assert set(action.evidence_ids).issubset(valid_ids)

    print("\nIntelligence isolation test passed.")


if __name__ == "__main__":
    run_intelligence_test()