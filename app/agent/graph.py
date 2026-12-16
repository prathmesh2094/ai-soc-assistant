import os
from dotenv import load_dotenv
from typing import Annotated, Sequence, TypedDict
from langchain_core.messages import BaseMessage, HumanMessage
from langchain_groq import ChatGroq
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode
from langgraph.graph.message import add_messages


class InvestigationState(TypedDict, total=False):

    incident_id: str

    messages: Annotated[
        list[BaseMessage],
        add_messages
    ]

    incident_context: dict

    incident_statistics: dict

    investigation_report: dict

    validation_errors: list[str]

    limitations: list[str]

# Import your tools
from app.tools.security_tools import search_ip_history, check_ip_reputation, get_soc_playbook ,search_soc_playbooks , get_incident_context, get_incident_statistics

load_dotenv()

# 1. Define the state of the graph (What gets passed between nodes)
class AgentState(TypedDict):
    messages: Annotated[Sequence[BaseMessage], lambda x, y: x + y]

# 2. Initialize the LLM
llm = ChatGroq(
    temperature=0, 
    model_name="openai/gpt-oss-20b",
    groq_api_key=os.getenv("GROQ_API_KEY")
)

# 3. Bind the tools to the LLM so it knows they exist
tools = [search_ip_history, check_ip_reputation, get_soc_playbook , search_soc_playbooks, get_incident_context,get_incident_statistics]
llm_with_tools = llm.bind_tools(tools)

# 4. The Agent Node (The Brain)
def agent_node(state: AgentState):
    """This node calls the LLM to decide what to do next."""
    messages = state["messages"]
    response = llm_with_tools.invoke(messages)
    return {"messages": [response]}

# 5. The Tool Node (The Hands)
# LangGraph has a built-in ToolNode that executes the tools the LLM requests.
tool_node = ToolNode(tools)

# 6. The Router (The Traffic Cop)
# This function looks at the LLM's response. If it asked for a tool, it routes to the tools.
# If it didn't ask for a tool (meaning it's done), it routes to END.
def should_continue(state: AgentState):
    messages = state["messages"]
    last_message = messages[-1]
    
    # If the LLM made a tool call, route to the tools
    if last_message.tool_calls:
        return "tools"
    # Otherwise, it's finished
    return END

# 7. Build the Graph
workflow = StateGraph(AgentState)

# Add nodes
workflow.add_node("agent", agent_node)
workflow.add_node("tools", tool_node)

# Set the entry point
workflow.set_entry_point("agent")

# Add conditional edges
workflow.add_conditional_edges(
    "agent",
    should_continue,
    {
        "tools": "tools",
        END: END
    }
)

# Add a normal edge from tools back to agent (so it can think again after using a tool)
workflow.add_edge("tools", "agent")

# Compile the graph
soc_agent = workflow.compile()