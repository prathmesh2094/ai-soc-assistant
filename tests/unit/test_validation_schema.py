from pydantic import ValidationError

from app.schemas.validation import (
    ValidationIssue,
    ValidationResult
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


# Sample validation issue

issue_data = {
    "issue_type": "unsupported_claim",
    "severity": "error",
    "field_path": "findings[0].claim",
    "description": (
        "The claimed authentication duration "
        "is not supported by evidence."
    ),
    "evidence_ids": ["E001"],
    "suggested_correction": (
        "Remove the unsupported duration."
    )
}


# Test 1: Valid validation issue

issue = ValidationIssue.model_validate(issue_data)

assert issue.severity == "error"

print("PASS: Valid validation issue")


# Test 2: Invalid issue type

expect_invalid(
    ValidationIssue,
    {
        **issue_data,
        "issue_type": "unknown_problem"
    },
    "Invalid issue type rejected"
)


# Test 3: Invalid severity

expect_invalid(
    ValidationIssue,
    {
        **issue_data,
        "severity": "extreme"
    },
    "Invalid severity rejected"
)


# Sample validation result

result_data = {
    "status": "passed",
    "summary": "Report passed all required checks.",
    "issues": []
}


# Test 4: Passed without issues

result = ValidationResult.model_validate(
    result_data
)

assert result.status == "passed"

print("PASS: Passed validation without issues")


# Test 5: Passed with warning

warning_issue = {
    **issue_data,
    "severity": "warning",
    "description": (
        "The report contains minor wording ambiguity."
    ),
    "suggested_correction": (
        "Clarify the wording of the finding."
    )
}

result = ValidationResult.model_validate(
    {
        **result_data,
        "issues": [warning_issue]
    }
)

assert result.status == "passed"

print("PASS: Passed validation with warning")


# Test 6: Passed with error

expect_invalid(
    ValidationResult,
    {
        **result_data,
        "issues": [issue_data]
    },
    "Passed validation with error rejected"
)


# Test 7: Passed with critical issue

critical_issue = {
    **issue_data,
    "severity": "critical"
}

expect_invalid(
    ValidationResult,
    {
        **result_data,
        "issues": [critical_issue]
    },
    "Passed validation with critical issue rejected"
)


# Test 8: Failed with error

failed_result = ValidationResult.model_validate(
    {
        "status": "failed",
        "summary": "Report contains unsupported claims.",
        "issues": [issue_data]
    }
)

assert failed_result.status == "failed"

print("PASS: Failed validation with error")


# Test 9: Failed with critical issue

result = ValidationResult.model_validate(
    {
        "status": "failed",
        "summary": "Report contains a critical issue.",
        "issues": [critical_issue]
    }
)

assert result.status == "failed"

print("PASS: Failed validation with critical issue")


# Test 10: Failed without issues

expect_invalid(
    ValidationResult,
    {
        **result_data,
        "status": "failed"
    },
    "Failed validation without issues rejected"
)


# Test 11: Failed with only warnings

expect_invalid(
    ValidationResult,
    {
        "status": "failed",
        "summary": "Report contains minor warnings.",
        "issues": [warning_issue]
    },
    "Failed validation with only warnings rejected"
)


# Test 12: Inconclusive validation

result = ValidationResult.model_validate(
    {
        "status": "inconclusive",
        "summary": (
            "Validation could not be completed "
            "because the LLM service was unavailable."
        ),
        "issues": []
    }
)

assert result.status == "inconclusive"

print("PASS: Inconclusive validation")


# Test 13: Invalid nested issue

expect_invalid(
    ValidationResult,
    {
        "status": "failed",
        "summary": "Report contains validation issues.",
        "issues": [
            {
                **issue_data,
                "severity": "invalid"
            }
        ]
    },
    "Invalid nested issue rejected"
)


# Test 14: Invalid validation status

expect_invalid(
    ValidationResult,
    {
        **result_data,
        "status": "approved"
    },
    "Invalid validation status rejected"
)


# Test 15: Serialization and reconstruction

serialized = failed_result.model_dump(mode="json")

assert isinstance(serialized, dict)

reconstructed = ValidationResult.model_validate(
    serialized
)

assert reconstructed == failed_result

print("PASS: Serialization and reconstruction")


print("\nAll 15 validation contract tests passed!")