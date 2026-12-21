
from unittest.mock import patch, Mock

from app.agent.nodes.evidence_loader import (
    load_incident_evidence,
)

MODULE = "app.agent.nodes.evidence_loader"

INCIDENT_ID = "6fa0dafa-8074-4124-995c-dfe0d2f8ba19"

MOCK_CONTEXT = {
    "status": "success",
    "incident_id": INCIDENT_ID,
    "source_ip": "203.0.113.210",
    "total_events": 1,
    "is_truncated": False,
    "events": [
        {
            "failed_logins": 48,
            "severity": 2,
        }
    ],
}

MOCK_STATISTICS = {
    "status": "success",
    "incident_id": INCIDENT_ID,
    "total_events": 1,
    "authentication_statistics": {
        "sum_failed_login_counts": 48
    },
}


# Helper function to create mocked tools
def create_mock_tool(name, result=None, error=None):

    mock_tool = Mock()
    mock_tool.name = name

    if error is not None:
        mock_tool.invoke.side_effect = error
    else:
        mock_tool.invoke.return_value = result

    return mock_tool


# Test 1: Successful evidence retrieval
with patch(
    f"{MODULE}.get_incident_context",
    new=create_mock_tool(
        "get_incident_context",
        MOCK_CONTEXT,
    ),
), patch(
    f"{MODULE}.get_incident_statistics",
    new=create_mock_tool(
        "get_incident_statistics",
        MOCK_STATISTICS,
    ),
):

    result = load_incident_evidence({
        "incident_id": INCIDENT_ID
    })

    assert result["investigation_status"] == "evidence_loaded"
    assert len(result["evidence_registry"]) == 2
    assert result["incident_context"] == MOCK_CONTEXT
    assert result["incident_statistics"] == MOCK_STATISTICS

    assert all(
        record["status"] == "success"
        for record in result["evidence_registry"].values()
    )

    print("PASS: Successful evidence retrieval")


# Test 2: Missing incident ID
with patch(
    f"{MODULE}.get_incident_context"
) as context_mock, patch(
    f"{MODULE}.get_incident_statistics"
) as statistics_mock:

    result = load_incident_evidence({})

    assert result["investigation_status"] == "evidence_failed"
    assert result["limitations"]

    context_mock.invoke.assert_not_called()
    statistics_mock.invoke.assert_not_called()

    print("PASS: Missing incident ID")


# Test 3: Partial evidence failure
with patch(
    f"{MODULE}.get_incident_context",
    new=create_mock_tool(
        "get_incident_context",
        MOCK_CONTEXT,
    ),
), patch(
    f"{MODULE}.get_incident_statistics",
    new=create_mock_tool(
        "get_incident_statistics",
        {
            "status": "error",
            "message": "Statistics unavailable",
        },
    ),
):

    result = load_incident_evidence({
        "incident_id": INCIDENT_ID
    })

    assert result["investigation_status"] == "evidence_failed"
    assert len(result["evidence_registry"]) == 2

    statuses = {
        record["status"]
        for record in result["evidence_registry"].values()
    }

    assert statuses == {"success", "error"}
    assert "Statistics unavailable" in result["limitations"]
    assert result["incident_context"] == MOCK_CONTEXT

    print("PASS: Partial evidence failure")


# Test 4: Incident not found
with patch(
    f"{MODULE}.get_incident_context",
    new=create_mock_tool(
        "get_incident_context",
        {
            "status": "not_found",
            "message": "Incident does not exist",
        },
    ),
), patch(
    f"{MODULE}.get_incident_statistics",
    new=create_mock_tool(
        "get_incident_statistics",
        {"status": "not_found"},
    ),
):

    result = load_incident_evidence({
        "incident_id": INCIDENT_ID
    })

    assert result["investigation_status"] == "evidence_failed"
    assert len(result["evidence_registry"]) == 2

    assert all(
        record["status"] == "unavailable"
        and record["data"] is None
        for record in result["evidence_registry"].values()
    )

    print("PASS: Incident not found")


# Test 5: Unexpected tool exception
with patch(
    f"{MODULE}.get_incident_context",
    new=create_mock_tool(
        "get_incident_context",
        error=RuntimeError("Simulated database failure"),
    ),
), patch(
    f"{MODULE}.get_incident_statistics",
    new=create_mock_tool(
        "get_incident_statistics",
        MOCK_STATISTICS,
    ),
):

    result = load_incident_evidence({
        "incident_id": INCIDENT_ID
    })

    assert result["investigation_status"] == "evidence_failed"
    assert len(result["evidence_registry"]) == 2

    statuses = {
        record["status"]
        for record in result["evidence_registry"].values()
    }

    assert statuses == {"success", "error"}

    print("PASS: Unexpected tool exception")


print("\nAll Evidence Loader unit tests passed!")
