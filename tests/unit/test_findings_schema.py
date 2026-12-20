from pydantic import ValidationError

from app.schemas.findings import (
    EvidenceBackedFinding,
    EvidenceBackedRecommendation
)


def expect_invalid(model, data, test_name):

    try:
        model.model_validate(data)

    except ValidationError:
        print(f"PASS: {test_name}")

    else:
        raise AssertionError(
            f"FAIL: {test_name}"
        )


# Test 1: Valid observation

observation = {
    "claim": "48 failed login attempts were recorded",
    "finding_type": "observation",
    "evidence_ids": ["E001"],
    "confidence": "high",
    "limitations": []
}

finding = EvidenceBackedFinding.model_validate(
    observation
)

assert finding.finding_type == "observation"

print("PASS: Valid observation")


# Test 2: Valid inference

inference = {
    "claim": "Activity may indicate brute force",
    "finding_type": "inference",
    "evidence_ids": ["E001"],
    "confidence": "medium",
    "limitations": [
        "Normal authentication baseline unavailable"
    ]
}

finding = EvidenceBackedFinding.model_validate(
    inference
)

assert finding.finding_type == "inference"

print("PASS: Valid inference")


# Test 3: Valid unknown finding

unknown = {
    "claim": "IP reputation could not be determined",
    "finding_type": "unknown",
    "evidence_ids": ["E002"],
    "confidence": "low",
    "limitations": [
        "IP reputation service unavailable"
    ]
}

finding = EvidenceBackedFinding.model_validate(
    unknown
)

assert finding.confidence == "low"

print("PASS: Valid unknown finding")


# Test 4: Observation without evidence

expect_invalid(
    EvidenceBackedFinding,
    {**observation, "evidence_ids": []},
    "Observation without evidence rejected"
)


# Test 5: Inference without evidence

expect_invalid(
    EvidenceBackedFinding,
    {**inference, "evidence_ids": []},
    "Inference without evidence rejected"
)


# Test 6: Unknown finding with high confidence

expect_invalid(
    EvidenceBackedFinding,
    {**unknown, "confidence": "high"},
    "Unknown finding with high confidence rejected"
)


# Test 7: Unknown finding without limitations

expect_invalid(
    EvidenceBackedFinding,
    {**unknown, "limitations": []},
    "Unknown finding without limitations rejected"
)


# Test 8: Invalid finding type

expect_invalid(
    EvidenceBackedFinding,
    {**observation, "finding_type": "confirmed"},
    "Invalid finding type rejected"
)


# Test 9: Valid recommendation

recommendation = {
    "action": "Consider enabling MFA",
    "rationale": (
        "MFA can reduce unauthorized access risks"
    ),
    "evidence_ids": ["E001", "E003"]
}

result = EvidenceBackedRecommendation.model_validate(
    recommendation
)

assert len(result.evidence_ids) == 2

print("PASS: Valid recommendation")


# Test 10: Recommendation without evidence

expect_invalid(
    EvidenceBackedRecommendation,
    {**recommendation, "evidence_ids": []},
    "Recommendation without evidence rejected"
)


# Test 11: Known schema limitation

finding = EvidenceBackedFinding.model_validate(
    {
        **observation,
        "evidence_ids": ["NONEXISTENT_ID"]
    }
)

assert finding.evidence_ids == ["NONEXISTENT_ID"]

print(
    "PASS: Schema limitation demonstrated "
    "- evidence existence is not checked"
)


print("\nAll 11 finding and recommendation tests passed!")