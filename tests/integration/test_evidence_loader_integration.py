
import json

from langgraph.graph import StateGraph, START, END

from app.agent.state import SOCState
from app.agent.nodes.evidence_loader import (
    load_incident_evidence,
)
from app.schemas.evidence import EvidenceRecord


INCIDENT_ID = "6fa0dafa-8074-4124-995c-dfe0d2f8ba19"


# 1. Create a temporary testing graph
builder = StateGraph(SOCState)

builder.add_node(
    "evidence_loader",
    load_incident_evidence,
)

builder.add_edge(START, "evidence_loader")
builder.add_edge("evidence_loader", END)

graph = builder.compile()

print("PASS: Evidence Loader graph compiled")


# 2. Execute the graph
result = graph.invoke({
    "incident_id": INCIDENT_ID,
    "evidence_registry": {},
    "limitations": [],
})


# 3. Display the result
print("\nInvestigation status:")
print(result["investigation_status"])

print("\nIncident context:")
print(json.dumps(
    result["incident_context"],
    indent=4,
    default=str,
))

print("\nIncident statistics:")
print(json.dumps(
    result["incident_statistics"],
    indent=4,
    default=str,
))

print("\nEvidence registry:")
print(json.dumps(
    result["evidence_registry"],
    indent=4,
    default=str,
))

print("\nLimitations:")
print(result["limitations"])


# 4. Verify successful evidence collection
assert result["investigation_status"] == "evidence_loaded"

print("\nPASS: Mandatory evidence retrieved")


# 5. Verify evidence registry
registry = result["evidence_registry"]

assert len(registry) == 2

print("PASS: Both evidence records registered")


# 6. Validate evidence records
for evidence_id, record in registry.items():

    validated = EvidenceRecord.model_validate(record)

    assert validated.evidence_id == evidence_id
    assert validated.status == "success"
    assert validated.collected_by == "evidence_loader"

print("PASS: Evidence records validated")


# 7. Verify evidence types
evidence_types = {
    record["evidence_type"]
    for record in registry.values()
}

assert evidence_types == {"incident", "statistical"}

print("PASS: Correct evidence types")


# 8. Verify incident consistency
assert result["incident_context"]["incident_id"] == INCIDENT_ID
assert result["incident_statistics"]["incident_id"] == INCIDENT_ID

print("PASS: Incident consistency verified")


print("\nAll Evidence Loader integration tests passed!")
