from copy import deepcopy
from time import perf_counter
from unittest.mock import patch

from app.agent.llm import get_llm

from app.agent.nodes.report_generator import (
    generate_multi_agent_report,
    build_report_context,
)

from app.agent.agents.threat_intelligence import (
    execute_intelligence_tool,
    create_rag_evidence_records,
)

from tests.integration.test_report_isolation import (
    build_test_state,
)


def collect_rag_evidence():
    """Retrieve real knowledge chunks for testing."""

    queries = [
        "brute force investigation",
        "authentication security best practices",
        "password guessing investigation",
    ]

    # Prevent duplicate document chunks
    unique_records = {}

    for query in queries:

        result = execute_intelligence_tool(
            {
                "name": "search_soc_playbooks",
                "args": {"query": query},
                "id": f"test_{len(unique_records)}",
            },
            {},
        )

        if result.get("status") != "success":
            raise ValueError(
                f"RAG retrieval failed for {query}"
            )

        records = create_rag_evidence_records(result)

        for record in records:

            chunk_id = record.data["chunk_id"]

            unique_records.setdefault(
                chunk_id,
                record,
            )

    return list(unique_records.values())


def run_context_experiment():

    # Use the same incident for all experiments
    base_state = build_test_state()

    rag_records = collect_rag_evidence()

    print("Unique RAG records:", len(rag_records))

    if len(rag_records) < 8:
        raise ValueError(
            "At least 8 unique chunks are required."
        )

    # Disable automatic API retries for diagnosis
    llm = get_llm(max_retries=0)

    experiments = []

    for number_of_chunks in [0, 2, 5, 8]:

        # Create an independent copy for each experiment
        state = deepcopy(base_state)

        if number_of_chunks:
            state["intelligence_status"] = (
                "intelligence_complete"
            )

        # Add the selected number of RAG records
        for record in rag_records[:number_of_chunks]:

            state["evidence_registry"][
                record.evidence_id
            ] = record.model_dump(mode="json")

        # Measure actual serialized context size
        context = build_report_context(state)

        print("\n" + "=" * 50)

        print(
            "Evidence records:",
            len(state["evidence_registry"]),
        )

        print("Context characters:", len(context))

        start = perf_counter()

        # Execute only the report generator
        with patch(
            "app.agent.nodes.report_generator.get_llm",
            return_value=llm,
        ):
            result = generate_multi_agent_report(state)

        duration = perf_counter() - start

        status = result.get("report_status")

        print("Status:", status)
        print("Duration:", round(duration, 2), "seconds")

        experiments.append({
            "evidence_records": len(
                state["evidence_registry"]
            ),
            "context_characters": len(context),
            "duration_seconds": round(duration, 2),
            "status": status,
        })

    print("\n--- EXPERIMENT SUMMARY ---")

    for experiment in experiments:
        print(experiment)


if __name__ == "__main__":
    run_context_experiment()