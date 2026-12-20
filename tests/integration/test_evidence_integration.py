from langgraph.graph import StateGraph, START, END

from app.agent.state import SOCState
from app.schemas.evidence import EvidenceRecord


# 1. Mock Evidence Loader
def evidence_loader(state: SOCState):

    record = EvidenceRecord(
        evidence_type="statistical",
        source="get_incident_statistics",
        collected_by="evidence_loader",
        status="success",
        data={
            "failed_logins": 48
        }
    )

    return {
        "evidence_registry": {
            record.evidence_id: record.model_dump(mode="json")
        }
    }


# 2. Mock Investigation Agent
def investigator(state: SOCState):

    registry = state["evidence_registry"]

    assert len(registry) == 1

    statistics = next(iter(registry.values()))

    assert statistics["data"]["failed_logins"] == 48

    print("PASS: Investigator accessed existing evidence")

    record = EvidenceRecord(
        evidence_type="historical",
        source="search_ip_history",
        collected_by="investigation_agent",
        status="success",
        data={
            "total_events": 12
        }
    )

    return {
        "evidence_registry": {
            record.evidence_id: record.model_dump(mode="json")
        }
    }


# 3. Mock Threat Intelligence Agent
def threat_intelligence(state: SOCState):

    registry = state["evidence_registry"]

    assert len(registry) == 2

    print("PASS: Intelligence agent accessed both records")

    record = EvidenceRecord(
        evidence_type="retrieved_knowledge",
        source="search_soc_playbooks",
        collected_by="threat_intelligence_agent",
        status="success",
        data={
            "document": "brute_force.md",
            "recommendation": "Enable MFA"
        }
    )

    return {
        "evidence_registry": {
            record.evidence_id: record.model_dump(mode="json")
        }
    }


# 4. Mock Validation Node
def validator(state: SOCState):

    registry = state["evidence_registry"]

    assert len(registry) == 3

    print("PASS: All three evidence records preserved")

    for evidence_id, record in registry.items():

        validated = EvidenceRecord.model_validate(record)

        assert evidence_id == validated.evidence_id

    print("PASS: All evidence records and IDs are valid")

    records_by_type = {
        record["evidence_type"]: record
        for record in registry.values()
    }

    assert records_by_type["statistical"]["data"] == {
        "failed_logins": 48
    }

    assert records_by_type["historical"]["data"] == {
        "total_events": 12
    }

    assert records_by_type["retrieved_knowledge"]["data"] == {
        "document": "brute_force.md",
        "recommendation": "Enable MFA"
    }

    print("PASS: Original evidence data preserved")

    return {
        "investigation_status": "completed"
    }


# 5. Build the graph
builder = StateGraph(SOCState)

builder.add_node("evidence_loader", evidence_loader)
builder.add_node("investigator", investigator)
builder.add_node("threat_intelligence", threat_intelligence)
builder.add_node("validator", validator)


# 6. Define edges
builder.add_edge(START, "evidence_loader")

builder.add_edge(
    "evidence_loader",
    "investigator"
)

builder.add_edge(
    "investigator",
    "threat_intelligence"
)

builder.add_edge(
    "threat_intelligence",
    "validator"
)

builder.add_edge("validator", END)


# 7. Compile graph
graph = builder.compile()


# 8. Initial state
initial_state = {
    "incident_id": "TEST-001",
    "evidence_registry": {},
    "limitations": []
}


# 9. Execute graph
result = graph.invoke(initial_state)


# 10. Final assertions
assert result["incident_id"] == "TEST-001"
assert len(result["evidence_registry"]) == 3
assert result["investigation_status"] == "completed"


# 11. Display final evidence registry
print("\nFinal Evidence Registry:")

for evidence_id, record in result["evidence_registry"].items():

    print(f"\nEvidence ID: {evidence_id}")
    print(f"Type: {record['evidence_type']}")
    print(f"Source: {record['source']}")
    print(f"Collected by: {record['collected_by']}")
    print(f"Status: {record['status']}")
    print(f"Data: {record['data']}")


print("\nAll evidence integration tests passed!")
