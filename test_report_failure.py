
from copy import deepcopy
from unittest.mock import patch

from langchain_core.messages import AIMessage
from app.agent.graph import generate_report


# ============================================================
# BASE TEST STATE
# ============================================================

base_state = {
    "incident_id": "test-incident-001",

    "incident_context": {
        "status": "success",
        "total_events": 1
    },

    "incident_statistics": {
        "status": "success",
        "total_events": 1
    },

    "messages": [
        AIMessage(
            content="Available evidence is insufficient."
        )
    ],

    "limitations": [
        "Limited incident evidence."
    ],

    "tool_rounds": 0,
    "investigation_status": "in_progress"
}


# ============================================================
# COMMON FAILURE VALIDATION FUNCTION
# ============================================================

def verify_failure(result):

    assert result["investigation_status"] == "failed"

    assert result["investigation_report"] == {}

    assert "Limited incident evidence." in result["limitations"]

    assert (
        "Structured report generation failed."
        in result["limitations"]
    )


# ============================================================
# TEST 1: MISSING INVESTIGATOR FINDINGS
# ============================================================

state = deepcopy(base_state)

state["messages"] = []

result = generate_report(state)

verify_failure(result)

print("Test 1 passed: Missing investigator findings")


# ============================================================
# TEST 2: MANDATORY EVIDENCE UNAVAILABLE
# ============================================================

state = deepcopy(base_state)

state["incident_context"] = {
    "status": "error"
}

result = generate_report(state)

verify_failure(result)

print("Test 2 passed: Mandatory evidence unavailable")


# ============================================================
# TEST 3: INVALID INVESTIGATOR RESPONSE
# ============================================================

state = deepcopy(base_state)

state["messages"] = [
    AIMessage(content="")
]

result = generate_report(state)

verify_failure(result)

print("Test 3 passed: Invalid investigator response")


# ============================================================
# TEST 4: SIMULATED LLM API FAILURE
# ============================================================

state = deepcopy(base_state)

with patch("app.agent.graph.structured_llm") as mock_llm:

    # Simulate an API timeout when invoke() is called.
    mock_llm.invoke.side_effect = TimeoutError(
        "Simulated Groq API timeout"
    )

    result = generate_report(state)

    verify_failure(result)

    mock_llm.invoke.assert_called_once()

print("Test 4 passed: LLM API failure")


# ============================================================
# TEST 5: INVALID LLM RESPONSE TYPE
# ============================================================

state = deepcopy(base_state)

with patch("app.agent.graph.structured_llm") as mock_llm:

    # Return a string instead of a Pydantic object.
    mock_llm.invoke.return_value = "Invalid report"

    result = generate_report(state)

    verify_failure(result)

    mock_llm.invoke.assert_called_once()

print("Test 5 passed: Invalid LLM response type")


print("\nAll failure handling tests passed.")
