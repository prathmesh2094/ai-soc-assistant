from pydantic import ValidationError
from app.schemas.evidence import EvidenceRecord


base = {
    "evidence_type": "historical",
    "source": "search_ip_history",
    "collected_by": "investigation_agent"
}


# Test 1: Valid evidence
record = EvidenceRecord(
    **base,
    status="success",
    data={"total_events": 12}
)

print("PASS: Valid evidence accepted")
print(record.model_dump(mode="json"))


# Test 2: Unique ID generation
record2 = EvidenceRecord(
    **base,
    status="success",
    data={"total_events": 12}
)

assert record.evidence_id != record2.evidence_id

print("PASS: Unique evidence IDs generated")


# Test 3: Valid empty search result
record3 = EvidenceRecord(
    **base,
    status="no_results",
    data={"total_events": 0}
)

print("PASS: Empty search result accepted")


# Test 4: Valid unavailable evidence
record4 = EvidenceRecord(
    **base,
    status="unavailable",
    data=None,
    limitations=["Database unavailable"]
)

print("PASS: Unavailable evidence accepted")


# Invalid evidence testing
invalid_cases = [
    (
        "Success without data",
        {"status": "success", "data": None}
    ),
    (
        "Success with empty dictionary",
        {"status": "success", "data": {}}
    ),
    (
        "Unavailable without limitation",
        {"status": "unavailable", "data": None}
    ),
    (
        "Error containing retrieved data",
        {
            "status": "error",
            "data": {"total_events": 12},
            "limitations": ["Database error"]
        }
    ),
    (
        "Invalid status",
        {"status": "unknown", "data": None}
    )
]


for name, values in invalid_cases:

    try:
        EvidenceRecord(**base, **values)

    except ValidationError:
        print(f"PASS: Rejected {name}")

    else:
        raise AssertionError(
            f"Invalid evidence accepted: {name}"
        )


print("\nAll evidence schema tests passed!")