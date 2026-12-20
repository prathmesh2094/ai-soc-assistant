from pydantic import ValidationError

from app.schemas.findings import (
    InvestigationFindings,
    ThreatIntelligenceFindings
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


# Sample investigation data

investigation_data = {
    "summary": "Suspicious authentication activity observed.",
    "findings": [
        {
            "claim": "48 failed login attempts were recorded",
            "finding_type": "observation",
            "evidence_ids": ["E001"],
            "confidence": "high",
            "limitations": []
        }
    ],
    "verdict": "supported",
    "suspected_threat": "brute_force",
    "limitations": [
        "Authentication time window unknown"
    ],
    "requires_threat_intelligence": True,
    "intelligence_reason": "Verify source IP reputation"
}


# Test 1: Valid investigation

investigation = InvestigationFindings.model_validate(
    investigation_data
)

assert investigation.verdict == "supported"
assert len(investigation.findings) == 1

print("PASS: Valid investigation output")


# Test 2: Supported verdict without findings

expect_invalid(
    InvestigationFindings,
    {
        **investigation_data,
        "findings": []
    },
    "Supported verdict without findings rejected"
)


# Test 3: Contradicted verdict without findings

expect_invalid(
    InvestigationFindings,
    {
        **investigation_data,
        "verdict": "contradicted",
        "findings": []
    },
    "Contradicted verdict without findings rejected"
)


# Test 4: Valid inconclusive investigation

inconclusive = InvestigationFindings.model_validate(
    {
        **investigation_data,
        "verdict": "inconclusive",
        "findings": [],
        "limitations": [
            "Insufficient authentication evidence"
        ]
    }
)

assert inconclusive.verdict == "inconclusive"

print("PASS: Valid inconclusive investigation")


# Test 5: Inconclusive without limitations

expect_invalid(
    InvestigationFindings,
    {
        **investigation_data,
        "verdict": "inconclusive",
        "limitations": []
    },
    "Inconclusive verdict without limitations rejected"
)


# Test 6: Intelligence request without reason

expect_invalid(
    InvestigationFindings,
    {
        **investigation_data,
        "requires_threat_intelligence": True,
        "intelligence_reason": None
    },
    "Intelligence request without reason rejected"
)


# Test 7: Invalid nested finding

expect_invalid(
    InvestigationFindings,
    {
        **investigation_data,
        "findings": [
            {
                **investigation_data["findings"][0],
                "evidence_ids": []
            }
        ]
    },
    "Invalid nested finding rejected"
)


# Sample threat intelligence data

intelligence_data = {
    "summary": "Threat intelligence and guidance retrieved.",
    "findings": [
        {
            "claim": "IP reputation records were retrieved",
            "finding_type": "observation",
            "evidence_ids": ["E002"],
            "confidence": "high",
            "limitations": []
        }
    ],
    "intelligence_status": "complete",
    "recommended_actions": [
        {
            "action": "Consider enabling MFA",
            "rationale": (
                "MFA can reduce unauthorized access risks"
            ),
            "evidence_ids": ["E001", "E003"]
        }
    ],
    "limitations": []
}


# Test 8: Valid complete intelligence

intelligence = ThreatIntelligenceFindings.model_validate(
    intelligence_data
)

assert intelligence.intelligence_status == "complete"

print("PASS: Valid complete intelligence output")


# Test 9: Valid partial intelligence

partial_data = {
    **intelligence_data,
    "summary": (
        "Mitigation guidance retrieved, "
        "but IP reputation is unavailable."
    ),
    "findings": [
        {
            "claim": "IP reputation could not be determined",
            "finding_type": "unknown",
            "evidence_ids": ["E002"],
            "confidence": "low",
            "limitations": [
                "IP reputation service unavailable"
            ]
        }
    ],
    "intelligence_status": "partial",
    "limitations": [
        "IP reputation service unavailable"
    ]
}

partial = ThreatIntelligenceFindings.model_validate(
    partial_data
)

assert partial.intelligence_status == "partial"

print("PASS: Valid partial intelligence output")


# Test 10: Partial without limitations

expect_invalid(
    ThreatIntelligenceFindings,
    {
        **partial_data,
        "limitations": []
    },
    "Partial intelligence without limitations rejected"
)


# Test 11: Unavailable without limitations

expect_invalid(
    ThreatIntelligenceFindings,
    {
        **intelligence_data,
        "intelligence_status": "unavailable",
        "findings": [],
        "recommended_actions": [],
        "limitations": []
    },
    "Unavailable intelligence without limitations rejected"
)


# Test 12: Not applicable without limitations

expect_invalid(
    ThreatIntelligenceFindings,
    {
        **intelligence_data,
        "intelligence_status": "not_applicable",
        "findings": [],
        "recommended_actions": [],
        "limitations": []
    },
    "Not applicable intelligence without limitations rejected"
)


# Test 13: Invalid nested recommendation

expect_invalid(
    ThreatIntelligenceFindings,
    {
        **intelligence_data,
        "recommended_actions": [
            {
                **intelligence_data["recommended_actions"][0],
                "evidence_ids": []
            }
        ]
    },
    "Invalid nested recommendation rejected"
)


# Test 14: Serialization and reconstruction

for model in (investigation, intelligence):

    serialized = model.model_dump(mode="json")

    assert isinstance(serialized, dict)

    reconstructed = type(model).model_validate(
        serialized
    )

    assert reconstructed == model

print("PASS: Serialization and reconstruction")


print("\nAll 14 agent contract tests passed!")