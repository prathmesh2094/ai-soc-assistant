import json
from copy import deepcopy

from langchain_core.messages import (
    AIMessage,
    ToolMessage,
)

from app.agent.context import compact_tool_messages

from app.agent.agents.threat_intelligence import (
    execute_intelligence_tools,
    build_intelligence_messages,
)


def test_context_optimization():
    """Measure context reduction using actual RAG evidence."""

    # Simulate an intelligence agent tool request
    request = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "search_soc_playbooks",
                "args": {"query": "T1110.003"},
                "id": "test_rag_001",
            }
        ],
    )

    state = {
        "incident_id": "TEST-001",
        "intelligence_messages": [request],
        "intelligence_rounds": 0,
    }

    # Execute actual RAG retrieval
    result = execute_intelligence_tools(state)

    registry = result["evidence_registry"]

    tool_messages = result["intelligence_messages"]

    # Verify successful retrieval
    assert len(registry) == 5
    assert len(tool_messages) == 1

    # Preserve originals for comparison
    original_messages = deepcopy(tool_messages)
    original_registry = deepcopy(registry)

    # Apply context optimization
    optimized = compact_tool_messages(
        tool_messages,
        registry,
    )

    before = len(tool_messages[0].content)
    after = len(optimized[0].content)

    reduction = (before - after) / before * 100

    print("\n--- TOOL MESSAGE OPTIMIZATION ---")

    print("Evidence records:", len(registry))
    print("Original characters:", before)
    print("Optimized characters:", after)
    print("Characters saved:", before - after)
    print("Reduction:", round(reduction, 2), "%")

    # Verify original data remains unchanged
    assert tool_messages == original_messages
    assert registry == original_registry

    # Verify tool response identity
    assert isinstance(optimized[0], ToolMessage)

    assert (
        optimized[0].tool_call_id
        == tool_messages[0].tool_call_id
    )

    assert optimized[0].name == tool_messages[0].name

    # Verify content reduction
    assert after < before

    # Verify every evidence ID is preserved
    payload = json.loads(optimized[0].content)

    assert set(payload["evidence_ids"]) == set(registry)

    print("\n--- OPTIMIZED TOOL MESSAGE ---")

    print(
        json.dumps(
            payload,
            indent=4,
        )
    )

    # Simulate the next intelligence reasoning round
    state["evidence_registry"] = registry

    state["intelligence_messages"] = [
        request,
        *tool_messages,
    ]

    # Build actual optimized agent messages
    final_messages = build_intelligence_messages(state)

    # Verify full evidence remains in the human context
    human_content = final_messages[1].content

    assert all(
        evidence_id in human_content
        for evidence_id in registry
    )

    # Verify all original evidence data remains accessible
    context = json.loads(
        human_content.split("Investigation context:\n", 1)[1]
    )

    assert context["evidence_registry"] == registry

    # Calculate complete message content reduction
    original_total = (
        len(final_messages[0].content)
        + len(human_content)
        + len(request.content)
        + before
    )

    optimized_total = sum(
        len(message.content)
        for message in final_messages
    )

    print("\n--- COMPLETE MESSAGE CONTENT ---")

    print("Original characters:", original_total)
    print("Optimized characters:", optimized_total)

    print(
        "Reduction:",
        round(
            (original_total - optimized_total)
            / original_total * 100,
            2,
        ),
        "%",
    )

    assert optimized_total < original_total

    print("\nContext optimization passed.")


def test_missing_evidence_preserved():
    """Never remove content missing from the registry."""

    message = ToolMessage(
        content=json.dumps({
            "status": "success",
            "evidence_id": "ev_missing",
            "data": {"important": "information"},
        }),
        tool_call_id="test_missing",
        name="search_soc_playbooks",
    )

    result = compact_tool_messages([message], {})

    assert result[0].content == message.content


def test_failed_tool_preserved():
    """Preserve tool errors for agent reasoning."""

    message = ToolMessage(
        content=json.dumps({
            "status": "error",
            "message": "Database unavailable.",
        }),
        tool_call_id="test_error",
        name="search_soc_playbooks",
    )

    result = compact_tool_messages([message], {})

    assert result[0].content == message.content


def test_non_tool_message_preserved():
    """Keep original AI messages unchanged."""

    message = AIMessage(
        content="Investigation analysis completed."
    )

    result = compact_tool_messages([message], {})

    assert result == [message]