
import json

from langchain_core.messages import AIMessage

from app.agent.graph import (
    generate_report,
    InvestigationState
)


# ============================================================
# 1. CREATE CONTROLLED TEST STATE
# ============================================================

# This simulates the state received by generate_report()
# after the investigator has completed its analysis.

test_state: InvestigationState = {

    "incident_id": "test-incident-001",

    # Simulated mandatory incident context
    "incident_context": {
        "status": "success",
        "destination_asset": "internal-server",
        "total_events": 1,
        "events": [
            {
                "event_id": "event-001",
                "failed_logins": 45,
                "ml_class": "brute_force",
                "ml_confidence": 0.96
            }
        ]
    },

    # Simulated incident statistics
    "incident_statistics": {
        "status": "success",
        "total_events": 1,
        "authentication_statistics": {
            "sum_failed_login_counts": 45,
            "maximum_failed_logins": 45
        }
    },

    # Simulated final investigator response
    "messages": [
        AIMessage(
            content=(
                "The incident contains 45 failed login "
                "attempts. This may indicate brute-force "
                "activity. However, the time window and "
                "normal authentication baseline are unknown. "
                "Further evidence is required."
            )
        )
    ],

    # Limitations already identified by previous nodes
    "limitations": [
        "Network evidence unavailable.",
        "IP reputation unavailable.",
        "Historical activity unavailable.",
        "Authentication time window unknown.",
        "Normal authentication baseline unknown."
    ],

    "tool_rounds": 0,

    "investigation_status": "in_progress"
}


# ============================================================
# 2. EXECUTE THE REPORT GENERATION NODE
# ============================================================

# Call the function directly instead of invoking
# the entire LangGraph workflow.

result = generate_report(test_state)


# ============================================================
# 3. DISPLAY THE RESULT
# ============================================================

print("\n--- INVESTIGATION STATUS ---")
print(result["investigation_status"])

print("\n--- GENERATED REPORT ---")
print(
    json.dumps(
        result.get("investigation_report", {}),
        indent=4
    )
)

print("\n--- LIMITATIONS ---")
print(result["limitations"])


# ============================================================
# 4. VERIFY THE RESULT
# ============================================================

# Assert raises an AssertionError if a condition is false.

assert result["investigation_status"] == "report_generated"

report = result["investigation_report"]

assert isinstance(report, dict)

# Verify that unavailable evidence is represented as None.
assert report["investigation"]["network_findings"] is None

assert (
    report["investigation"]["threat_intelligence_findings"]
    is None
)

assert (
    report["investigation"]["historical_activity_findings"]
    is None
)

# Verify that previously identified limitations are preserved.
for limitation in test_state["limitations"]:

    assert limitation in report["limitations"]

# Verify that no unknown evidence sources were cited.
allowed_sources = {
    "incident_context",
    "incident_statistics"
}

assert set(report["evidence_sources"]).issubset(
    allowed_sources
)

# Verify that the report actually cites evidence.
assert report["evidence_sources"]

print("\nAll component test assertions passed.")
