from app.services.priority_service import (
    calculate_initial_priority,
)


incident_context = {
    "status": "success",
    "incident_id": "test-incident-001",
    "total_events": 1,
    "is_truncated": False,
    "events": [
        {
            "severity": 2,
            "failed_logins": 48,
            "ml_class": 1,
            "ml_confidence": "0.99",
        }
    ],
}


incident_statistics = {
    "status": "success",
    "incident_id": "test-incident-001",
    "total_events": 1,
    "severity_distribution": {
        "2": 1,
    },
    "authentication_statistics": {
        "maximum_failed_logins": 48,
    },
}


result = calculate_initial_priority(
    incident_context,
    incident_statistics,
)


assert result.score == 70
assert result.priority == "high"
assert result.requires_human_review is False

print(result.model_dump_json(indent=2))

print("\nInitial Priority Engine test passed.")