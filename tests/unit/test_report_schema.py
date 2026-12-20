from pydantic import ValidationError

from app.schemas.report import (
    MultiAgentReportSchema,
    InvestigationReportSchema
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


# Sample report data

report_data = {
    "incident_id": "incident_001",

    "summary": (
        "Suspicious authentication activity was observed."
    ),

    "suspected_threat": "brute_force",

    "verdict": "supported",

    "findings": [
        {
            "claim": "48 failed login attempts were recorded",
            "finding_type": "observation",
            "evidence_ids": ["E001"],
            "confidence": "high",
            "limitations": []
        },
        {
            "claim": "Activity may indicate brute force",
            "finding_type": "inference",
            "evidence_ids": ["E001"],
            "confidence": "medium",
            "limitations": [
                "Normal authentication baseline unavailable"
            ]
        }
    ],

    "threat_assessment": (
        "Available authentication evidence is consistent "
        "with potential brute-force activity, but an "
        "attack has not been confirmed."
    ),

    "recommended_actions": [
        {
            "action": "Consider enabling MFA",
            "rationale": (
                "MFA can reduce unauthorized access risks"
            ),
            "evidence_ids": ["E001", "E003"]
        }
    ],

    "evidence_sources": ["E001", "E003"],

    "limitations": [
        "Authentication time window unknown",
        "Normal authentication baseline unavailable"
    ]
}


# Test 1: Valid report

report = MultiAgentReportSchema.model_validate(
    report_data
)

assert report.incident_id == "incident_001"
assert report.verdict == "supported"
assert len(report.findings) == 2

print("PASS: Valid multi-agent report")


# Test 2: Missing incident ID

missing_id = report_data.copy()

del missing_id["incident_id"]

expect_invalid(
    MultiAgentReportSchema,
    missing_id,
    "Missing incident ID rejected"
)


# Test 3: Invalid verdict

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "verdict": "confirmed"
    },
    "Invalid verdict rejected"
)


# Test 4: Supported verdict without findings

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "findings": []
    },
    "Supported verdict without findings rejected"
)


# Test 5: Contradicted verdict without findings

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "verdict": "contradicted",
        "findings": []
    },
    "Contradicted verdict without findings rejected"
)


# Test 6: Valid inconclusive report

inconclusive = MultiAgentReportSchema.model_validate(
    {
        **report_data,
        "summary": "Insufficient evidence for a conclusion.",
        "verdict": "inconclusive",
        "suspected_threat": None,
        "findings": [],
        "threat_assessment": (
            "Available evidence is insufficient "
            "to assess the ML prediction."
        ),
        "recommended_actions": [],
        "evidence_sources": [],
        "limitations": [
            "Insufficient authentication evidence"
        ]
    }
)

assert inconclusive.verdict == "inconclusive"

print("PASS: Valid inconclusive report")


# Test 7: Inconclusive report without limitations

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "verdict": "inconclusive",
        "limitations": []
    },
    "Inconclusive report without limitations rejected"
)


# Test 8: Invalid nested finding

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "findings": [
            {
                **report_data["findings"][0],
                "evidence_ids": []
            }
        ]
    },
    "Invalid nested finding rejected"
)


# Test 9: Invalid nested recommendation

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "recommended_actions": [
            {
                **report_data["recommended_actions"][0],
                "evidence_ids": []
            }
        ]
    },
    "Invalid nested recommendation rejected"
)


# Test 10: Unexpected additional field

expect_invalid(
    MultiAgentReportSchema,
    {
        **report_data,
        "priority": "critical"
    },
    "Unexpected priority field rejected"
)


# Test 11: Serialization and reconstruction

serialized = report.model_dump(mode="json")

assert isinstance(serialized, dict)

reconstructed = MultiAgentReportSchema.model_validate(
    serialized
)

assert reconstructed == report

print("PASS: Serialization and reconstruction")


# Test 12: Known citation consistency limitation

inconsistent_report = MultiAgentReportSchema.model_validate(
    {
        **report_data,
        "evidence_sources": ["E999"]
    }
)

assert inconsistent_report.evidence_sources == ["E999"]

print(
    "PASS: Schema limitation demonstrated "
    "- citation consistency is not checked"
)


# Test 13: Existing single-agent schema availability

assert InvestigationReportSchema is not MultiAgentReportSchema

assert "investigation" in InvestigationReportSchema.model_fields

print("PASS: Existing single-agent schema remains available")


print("\nAll 13 report schema tests passed!")