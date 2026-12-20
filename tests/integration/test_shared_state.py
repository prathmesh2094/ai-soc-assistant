from langgraph.graph import StateGraph, START, END
from langchain_core.messages import AIMessage

from app.agent.state import SOCState


# Mock Investigation Agent
def investigator(state: SOCState):

    return {
        "investigation_findings": {
            "failed_logins": 48,
            "assessment": "Suspicious activity"
        },
        "investigation_messages": [
            AIMessage(content="Investigation completed")
        ],
        "limitations": [
            "IP reputation unavailable"
        ],
        "priority": "medium",
        "investigation_rounds": 1
    }


# Mock Threat Intelligence Agent
def threat_intelligence(state: SOCState):

    findings = state["investigation_findings"]

    assert findings["failed_logins"] == 48

    return {
        "threat_intelligence_findings": {
            "reputation_status": "unavailable"
        },
        "intelligence_messages": [
            AIMessage(content="Intelligence analysis completed")
        ],
        "limitations": [
            "IP reputation unavailable",
            "User history unavailable"
        ],
        "intelligence_rounds": 1
    }


# Mock Priority Engine
def priority_engine(state: SOCState):

    return {
        "priority": "high",
        "investigation_status": "completed"
    }


# Build graph
builder = StateGraph(SOCState)

builder.add_node("investigator", investigator)
builder.add_node("threat_intelligence", threat_intelligence)
builder.add_node("priority_engine", priority_engine)

builder.add_edge(START, "investigator")
builder.add_edge("investigator", "threat_intelligence")
builder.add_edge("threat_intelligence", "priority_engine")
builder.add_edge("priority_engine", END)

graph = builder.compile()


# Initial state
initial_state = {
    "incident_id": "TEST-001",
    "limitations": [],
    "investigation_messages": [],
    "intelligence_messages": []
}


# Execute graph
result = graph.invoke(initial_state)


# Verify results
assert result["incident_id"] == "TEST-001"

assert result["investigation_findings"]["failed_logins"] == 48

assert result["threat_intelligence_findings"] == {
    "reputation_status": "unavailable"
}

assert result["limitations"] == [
    "IP reputation unavailable",
    "User history unavailable"
]

assert result["priority"] == "high"

assert len(result["investigation_messages"]) == 1
assert len(result["intelligence_messages"]) == 1

assert result["investigation_rounds"] == 1
assert result["intelligence_rounds"] == 1

assert result["investigation_status"] == "completed"


# Display results
for key, value in result.items():
    print(f"{key}: {value}")

print("\nAll shared state tests passed!")