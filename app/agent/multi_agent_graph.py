from langgraph.graph import StateGraph, START, END
from app.agent.state import SOCState
from app.agent.nodes.evidence_loader import load_incident_evidence
from app.agent.nodes.priority import assign_initial_priority, assign_final_priority
from app.agent.nodes.intelligence_control import skip_threat_intelligence, handle_intelligence_failure
from app.agent.nodes.report_generator import  generate_multi_agent_report
from app.agent.nodes.deterministic_validator import validate_report_deterministically
from app.agent.nodes.report_correction import prepare_report_correction
from app.agent.nodes.human_review import require_human_review
from app.agent.routing import route_after_intelligence_findings
from app.agent.agents.investigator import (
    investigate_incident,
    execute_investigation_tools,
    generate_investigation_findings,
)

from app.agent.agents.threat_intelligence import (
    investigate_threat_intelligence,
    execute_intelligence_tools,
    generate_intelligence_findings,
)

from app.agent.agents.validator import (
    validate_report_semantically,
)
from app.agent.routing import (
    route_after_evidence_loading,
    route_after_initial_priority,
    route_after_investigation,
    route_after_investigation_tools,
    route_after_investigation_findings,
    route_after_intelligence,
    route_after_intelligence_tools,
    route_after_report_generation,
    route_after_deterministic_validation,
    route_after_semantic_validation,
    route_after_report_correction,
    route_after_final_priority,
)

from app.agent.nodes.finalize import  finalize_investigation
from app.agent.routing import  route_after_finalization



def build_multi_agent_graph() -> StateGraph:

    workflow = StateGraph(SOCState)

    # Mandatory evidence collection
    workflow.add_node("evidence_loader",load_incident_evidence,)

    # Initial priority calculation
    workflow.add_node("initial_priority",assign_initial_priority,)

    # Investigation Agent
    workflow.add_node("investigator",investigate_incident,)
    workflow.add_node("investigation_tools",execute_investigation_tools,)
    workflow.add_node("investigation_findings",generate_investigation_findings,)

    # Threat Intelligence Agent
    workflow.add_node("threat_intelligence",investigate_threat_intelligence,)

    workflow.add_node("intelligence_tools",execute_intelligence_tools,)

    workflow.add_node("intelligence_findings",generate_intelligence_findings,)

    # Intelligence execution control
    workflow.add_node("skip_intelligence",skip_threat_intelligence, )

    workflow.add_node("intelligence_failure",handle_intelligence_failure, )

    # Report generation
    workflow.add_node("report_generator",generate_multi_agent_report,)

    # Hybrid validation
    workflow.add_node("deterministic_validation",validate_report_deterministically,)

    workflow.add_node("semantic_validation",validate_report_semantically,)

    # Bounded self-correction
    workflow.add_node("correction",prepare_report_correction,)

    # Final priority reassessment
    workflow.add_node( "final_priority",assign_final_priority,)

    # Human review
    workflow.add_node("human_review",require_human_review,)

    # Final investigation approval
    workflow.add_node( "finalize", finalize_investigation,)

    # Entry point
    workflow.add_edge(START,"evidence_loader",)

    # Mandatory evidence collection
    workflow.add_conditional_edges("evidence_loader",route_after_evidence_loading,
        {
            "initial_priority": "initial_priority",
            "human_review": "human_review",
        },
    )

    # Initial priority calculation
    workflow.add_conditional_edges("initial_priority",route_after_initial_priority,
        {
            "investigator": "investigator",
            "human_review": "human_review",
        },
    )
    # Investigation reasoning and tool selection
    workflow.add_conditional_edges("investigator",route_after_investigation,
        {
            "tools": "investigation_tools",
            "findings": "investigation_findings",
            "failure": "human_review",
        },
    )

    # Return tool results to the investigator
    workflow.add_conditional_edges("investigation_tools",route_after_investigation_tools,
        {
            "investigator": "investigator",
            "failure": "human_review",
        },
    )

    # Decide whether intelligence is required
    workflow.add_conditional_edges("investigation_findings",route_after_investigation_findings,
        {
            "threat_intelligence": "threat_intelligence",
            "skip_intelligence": "skip_intelligence",
            "human_review": "human_review",
        },
    )
    
    # Threat intelligence reasoning
    workflow.add_conditional_edges("threat_intelligence", route_after_intelligence,
        {
            "tools": "intelligence_tools",
            "findings": "intelligence_findings",
            "failure": "intelligence_failure",
        },
    )

    # Return intelligence tool results
    workflow.add_conditional_edges( "intelligence_tools", route_after_intelligence_tools,
        {
            "intelligence": "threat_intelligence",
            "failure": "intelligence_failure",
        },
    )

    # Check structured intelligence findings
    workflow.add_conditional_edges( "intelligence_findings", route_after_intelligence_findings,
        {
            "report_generator": "report_generator",
            "intelligence_failure": "intelligence_failure",
        },
    )

    # Intelligence was not required
    workflow.add_edge( "skip_intelligence", "report_generator",)

    # Intelligence was attempted but failed
    workflow.add_edge("intelligence_failure","report_generator",)

    # Report generation
    workflow.add_conditional_edges( "report_generator", route_after_report_generation,
        {
            "deterministic_validation": ("deterministic_validation"),
            "human_review": "human_review",
        },
    )

    # Deterministic report validation
    workflow.add_conditional_edges( "deterministic_validation", route_after_deterministic_validation,
        {
            "semantic_validation": "semantic_validation",
            "correction": "correction",
            "human_review": "human_review",
        },
    )

    # Semantic report validation
    workflow.add_conditional_edges( "semantic_validation", route_after_semantic_validation,
        {
            "final_priority": "final_priority",
            "correction": "correction",
            "human_review": "human_review",
        },
    )
       
     # Bounded report self-correction
    workflow.add_conditional_edges("correction", route_after_report_correction,
        {
            "report_generator": "report_generator",
            "human_review": "human_review",
        },
    )
    
    # Final priority routing
    workflow.add_conditional_edges("final_priority", route_after_final_priority,
        {
            "finalize": "finalize",
            "human_review": "human_review",
        },
    )

    # Finalization routing
    workflow.add_conditional_edges( "finalize", route_after_finalization,
        {
            "end": END,
            "human_review": "human_review",
        },
    )
    # Human review termination
    workflow.add_edge( "human_review",END,)

    return workflow

multi_agent_graph = build_multi_agent_graph().compile()
MULTI_AGENT_RECURSION_LIMIT = 50

if __name__ == "__main__":

    print("Multi-agent graph compiled successfully.")

    print("\nMulti-agent workflow:\n")

    print(multi_agent_graph.get_graph().draw_mermaid())