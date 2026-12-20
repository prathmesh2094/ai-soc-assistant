from copy import deepcopy

from app.agent.state import merge_evidence
from app.schemas.evidence import EvidenceRecord


# Create evidence collected by Evidence Loader
record1 = EvidenceRecord(
    evidence_type="statistical",
    source="get_incident_statistics",
    collected_by="evidence_loader",
    status="success",
    data={"failed_logins": 48}
)


# Create evidence collected by Investigation Agent
record2 = EvidenceRecord(
    evidence_type="historical",
    source="search_ip_history",
    collected_by="investigation_agent",
    status="success",
    data={"total_events": 12}
)


existing = {
    record1.evidence_id: record1.model_dump(mode="json")
}

new = {
    record2.evidence_id: record2.model_dump(mode="json")
}


# Test 1: Merge different evidence records
result = merge_evidence(existing, new)

assert len(result) == 2
assert record1.evidence_id in result
assert record2.evidence_id in result

print("PASS: Evidence records merged")


# Test 2: Original dictionary remains unchanged
assert len(existing) == 1

print("PASS: Original state preserved")


# Test 3: Duplicate update
duplicate_result = merge_evidence(result, new)

assert duplicate_result == result

print("PASS: Identical update ignored")


# Test 4: Empty update
empty_result = merge_evidence(result, {})

assert empty_result == result

print("PASS: Empty update handled")


# Test 5: Conflicting evidence
conflicting = deepcopy(existing)

conflicting[record1.evidence_id]["data"] = {
    "failed_logins": 100
}

try:
    merge_evidence(result, conflicting)

except ValueError:
    print("PASS: Conflicting evidence rejected")

else:
    raise AssertionError("Conflicting evidence accepted")


# Test 6: Evidence ID mismatch
mismatched = {
    "incorrect_id": record1.model_dump(mode="json")
}

try:
    merge_evidence(result, mismatched)

except ValueError:
    print("PASS: Evidence ID mismatch rejected")

else:
    raise AssertionError("Evidence ID mismatch accepted")


# Test 7: Invalid evidence structure
invalid = deepcopy(new)

invalid[record2.evidence_id]["data"] = None

try:
    merge_evidence(result, invalid)

except ValueError:
    print("PASS: Invalid evidence rejected")

else:
    raise AssertionError("Invalid evidence accepted")


# Test 8: Verify original evidence was not overwritten
assert result[record1.evidence_id]["data"] == {
    "failed_logins": 48
}

print("PASS: Original evidence protected")


print("\nAll evidence reducer tests passed!")