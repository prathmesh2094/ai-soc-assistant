
import json
from uuid import UUID

from langchain_core.messages import ToolMessage
from app.agent.graph import soc_agent


# ============================================================
# 1. GET INCIDENT ID
# ============================================================

incident_id = input("Enter existing incident ID: ").strip()

# Validate the UUID before starting the investigation.
try:
    UUID(incident_id)

except ValueError:
    print("Invalid incident ID format.")
    raise SystemExit(1)


# ============================================================
# 2. INITIALIZE LANGGRAPH STATE
# ============================================================

initial_state = {
    "incident_id": incident_id,
    "messages": []
}


# ============================================================
# 3. EXECUTE THE COMPLETE WORKFLOW
# ============================================================

print("\nStarting SOC investigation...\n")

result = soc_agent.invoke(
    initial_state,
    config={
        "recursion_limit": 20
    }
)


# ============================================================
# 4. DISPLAY MANDATORY EVIDENCE
# ============================================================

print("\n--- INCIDENT CONTEXT ---")

print(json.dumps(
    result.get("incident_context", {}),
    indent=4,
    default=str
))

print("\n--- INCIDENT STATISTICS ---")

print(json.dumps(
    result.get("incident_statistics", {}),
    indent=4,
    default=str
))


# ============================================================
# 5. DISPLAY OPTIONAL TOOL EXECUTION
# ============================================================

print("\n--- OPTIONAL TOOLS EXECUTED ---")

tool_messages = [
    message
    for message in result.get("messages", [])
    if isinstance(message, ToolMessage)
]

for message in tool_messages:

    print(f"Tool: {message.name}")
    print(f"Tool call ID: {message.tool_call_id}")
    print(f"Status: {getattr(message, 'status', None)}")
    print(f"Result: {message.content}")
    print("-" * 50)

print("Total tool calls:", len(tool_messages))

print("Tool execution rounds:",
      result.get("tool_rounds", 0))


# ============================================================
# 6. DISPLAY FINAL REPORT
# ============================================================

print("\n--- INVESTIGATION STATUS ---")

print(result.get("investigation_status"))

print("\n--- GENERATED REPORT ---")

print(json.dumps(
    result.get("investigation_report", {}),
    indent=4,
    default=str
))

print("\n--- LIMITATIONS ---")

print(result.get("limitations", []))


# ============================================================
# 7. BASIC VALIDATION
# ============================================================

assert result["investigation_status"] == "report_generated"

assert result.get("investigation_report")

assert result["incident_context"]["status"] == "success"

assert result["incident_statistics"]["status"] == "success"

assert result.get("tool_rounds", 0) <= 3

print("\nAll basic integration assertions passed.")
