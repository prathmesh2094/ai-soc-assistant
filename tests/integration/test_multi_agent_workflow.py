import json
from time import perf_counter
from langchain_core.callbacks import get_usage_metadata_callback

from app.agent.multi_agent_graph import (
    multi_agent_graph,
    MULTI_AGENT_RECURSION_LIMIT,
)


def run_investigation(incident_id: str):
    """Execute the complete multi-agent investigation."""

    initial_state = {
        "incident_id": incident_id,
    }

    execution_path = []
    final_state = {}

    print("\n--- STARTING INVESTIGATION ---")
    print("Incident ID:", incident_id)

    start = perf_counter()

    # Stream node updates and complete state snapshots
    # during a single graph execution.
    for mode, event in multi_agent_graph.stream(
        initial_state,
        config={
            "recursion_limit": MULTI_AGENT_RECURSION_LIMIT
        },
        stream_mode=["updates", "values"],
    ):

        # Track the execution order of nodes
        if mode == "updates":

            for node_name, update in event.items():

                execution_path.append(node_name)

                elapsed = perf_counter() - start

                print(
                    f"[{elapsed:.2f}s] "
                    f"Executed: {node_name}"
                )

                # Display important status changes
                if isinstance(update, dict):

                    for key, value in update.items():

                        if key.endswith("_status"):
                            print(f"  {key}: {value}")

        # Capture the actual merged LangGraph state
        elif mode == "values":

            final_state = event

    duration = perf_counter() - start

    print("\n--- EXECUTION PATH ---")

    for index, node in enumerate(execution_path, 1):
        print(f"{index}. {node}")

    print("\n--- EXECUTION SUMMARY ---")

    print("Total execution time:", round(duration, 2), "seconds")
    print("Total node executions:", len(execution_path))

    print(
        "Investigation rounds:",
        final_state.get("investigation_rounds", 0),
    )

    print(
        "Intelligence rounds:",
        final_state.get("intelligence_rounds", 0),
    )

    print(
        "Report retries:",
        final_state.get("report_retry_count", 0),
    )

    print("\n--- WORKFLOW STATUS ---")

    status_fields = [
        "workflow_status",
        "investigation_status",
        "intelligence_status",
        "report_status",
        "validation_status",
        "priority_status",
        "finalization_status",
        "requires_human_review",
        "review_reason",
    ]

    for field in status_fields:
        print(f"{field}: {final_state.get(field)}")

    print("\n--- EVIDENCE REGISTRY ---")

    registry = final_state.get("evidence_registry", {})

    print("Total evidence records:", len(registry))

    for evidence_id, evidence in registry.items():

        print(
            evidence_id,
            "|",
            evidence.get("source"),
            "|",
            evidence.get("status"),
        )

    # Display structured outputs from individual nodes
    output_fields = [
        "initial_priority",
        "investigation_findings",
        "threat_intelligence_findings",
        "investigation_report",
        "validation_result",
        "validation_history",
        "final_priority",
        "limitations",
    ]

    for field in output_fields:

        print(f"\n--- {field.upper()} ---")

        print(
            json.dumps(
                final_state.get(field),
                indent=4,
                default=str,
                ensure_ascii=False,
            )
        )

    # Verify that execution reached a terminal node
    assert execution_path
    assert execution_path[0] == "evidence_loader"

    assert execution_path[-1] in {
        "finalize",
        "human_review",
    }

    print("\nBasic workflow checks passed.")

    return final_state



if __name__ == "__main__":

    incident_id = input(
        "Enter existing incident ID: "
    ).strip()

    # Track reported token consumption across
    # the complete multi-agent workflow.
    with get_usage_metadata_callback() as usage:

        try:
            result = run_investigation(incident_id)

        finally:

            # Display available usage even if
            # the investigation fails.
            print("\n--- TOKEN USAGE SUMMARY ---")

            print(
                json.dumps(
                    usage.usage_metadata,
                    indent=4,
                )
            )

            total_tokens = sum(
                data.get("total_tokens", 0)
                for data in usage.usage_metadata.values()
            )

            print(
                "\nTotal reported tokens:",
                total_tokens,
            )