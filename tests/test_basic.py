import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.schemas.report import InvestigationReportSchema

client = TestClient(app)

def test_invalid_input_returns_422():
    payload = {
        "source_ip": "not-an-ip",
        "destination_asset": "ssh-server",
        "severity": 99,
        "failed_logins": -5,
        "destination_port": 99999,
        "bytes_transferred": -1,
        "is_internal_ip": 0,
        "duration_seconds": -10,
        "geo_location_risk": 5,
        "time_of_day": 30,
        "is_known_malware_hash": 0,
        "source_ip_frequency": -1,
        "user_privilege_level": 9
    }
    response = client.post("/events/ingest", json=payload)
    assert response.status_code == 422

def test_report_schema_valid():
    report = {
        "summary": "This is a valid summary for testing.",
        "investigation": {"ip_reputation": "safe"},
        "recommended_actions": ["monitor"]
    }
    validated = InvestigationReportSchema(**report)
    assert validated.summary.startswith("This is")

def test_report_schema_invalid():
    with pytest.raises(Exception):
        InvestigationReportSchema(
            summary="short",
            investigation={},
            recommended_actions=[]
        )