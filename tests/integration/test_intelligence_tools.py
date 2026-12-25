import json

from unittest.mock import MagicMock, patch
from langchain_core.messages import AIMessage, ToolMessage

from app.agent.agents.threat_intelligence import  execute_intelligence_tools, INTELLIGENCE_TOOL_MAP, MAX_INTELLIGENCE_ROUNDS


def test_mixed_tool_execution():
    """Verify IP reputation and RAG execution together."""

    # Simulate a successful reputation lookup
    mock_reputation = MagicMock()

    mock_reputation.invoke.return_value = {
        "status": "success",
        "source_ip": "8.8.8.8",
        "reputation_score": 15,
        "provider": "mock",
    }

    # Simulate two tool requests from the LLM
    message = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "check_ip_reputation",
                "args": {"source_ip": "8.8.8.8"},
                "id": "call_ip_001",
            },
            {
                "name": "search_soc_playbooks",
                "args": {"query": "T1110.003"},
                "id": "call_rag_001",
            },
        ],
    )

    # Prepare shared investigation state
    state = {
        "incident_context": {
            "source_ip": "8.8.8.8",
        },
        "intelligence_messages": [message],
        "intelligence_rounds": 0,
    }

    # Replace only the reputation tool temporarily
    with patch.dict(
        INTELLIGENCE_TOOL_MAP,
        {"check_ip_reputation": mock_reputation},
    ):
        result = execute_intelligence_tools(state)

    registry = result["evidence_registry"]
    messages = result["intelligence_messages"]

    # Verify execution counts
    assert len(registry) == 6
    assert len(messages) == 2
    assert result["intelligence_rounds"] == 1

    # Verify successful execution
    assert result["intelligence_status"] == (
        "collecting_intelligence"
    )

    assert all(
        record["status"] == "success"
        for record in registry.values()
    )

    # Verify tool response types
    assert all(
        isinstance(message, ToolMessage)
        for message in messages
    )

    # Verify tool call IDs are preserved
    assert {
        message.tool_call_id for message in messages
    } == {
        "call_ip_001",
        "call_rag_001",
    }

    # Separate retrieved knowledge from IP evidence
    rag_records = [
        record for record in registry.values()
        if record["source"] == "search_soc_playbooks"
    ]

    ip_records = [
        record for record in registry.values()
        if record["source"] == "check_ip_reputation"
    ]

    assert len(rag_records) == 5
    assert len(ip_records) == 1

    # Verify individual chunk IDs
    assert len({
        record["data"]["chunk_id"]
        for record in rag_records
    }) == 5

    # Verify RAG message matches registered evidence
    rag_message = next(
        message for message in messages
        if message.tool_call_id == "call_rag_001"
    )

    payload = json.loads(rag_message.content)

    assert payload["total_results"] == 5

    assert {
        record["evidence_id"]
        for record in payload["evidence_records"]
    } == {
        record["evidence_id"]
        for record in rag_records
    }

    # Verify reputation tool executed exactly once
    mock_reputation.invoke.assert_called_once_with(
        {"source_ip": "8.8.8.8"}
    )


def test_unauthorized_ip():
    """Prevent reputation lookup for unrelated IP addresses."""

    message = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "check_ip_reputation",
                "args": {"source_ip": "1.1.1.1"},
                "id": "unauthorized_ip",
            }
        ],
    )

    state = {
        "incident_context": {
            "source_ip": "8.8.8.8",
        },
        "intelligence_messages": [message],
        "intelligence_rounds": 0,
    }

    mock_reputation = MagicMock()

    with patch.dict(
        INTELLIGENCE_TOOL_MAP,
        {"check_ip_reputation": mock_reputation},
    ):
        result = execute_intelligence_tools(state)

    # Unauthorized tool must never execute
    mock_reputation.invoke.assert_not_called()

    record = next(
        iter(result["evidence_registry"].values())
    )

    assert record["status"] == "error"


def test_execution_budget():
    """Prevent execution after exhausting allowed rounds."""

    state = {
        "intelligence_rounds": MAX_INTELLIGENCE_ROUNDS,
        "intelligence_messages": [],
    }

    result = execute_intelligence_tools(state)

    assert result["intelligence_status"] == (
        "intelligence_failed"
    )

    assert "evidence_registry" not in result


def test_duplicate_tool_call_ids():
    """Reject duplicate tool call identifiers."""

    message = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "search_soc_playbooks",
                "args": {"query": "T1110.003"},
                "id": "duplicate_id",
            },
            {
                "name": "search_soc_playbooks",
                "args": {"query": "T1078"},
                "id": "duplicate_id",
            },
        ],
    )

    result = execute_intelligence_tools({
        "intelligence_messages": [message],
        "intelligence_rounds": 0,
    })

    assert result["intelligence_status"] == (
        "intelligence_failed"
    )

    assert "evidence_registry" not in result