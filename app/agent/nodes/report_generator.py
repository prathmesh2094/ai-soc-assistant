from app.agent.references import PromptReferences, REFERENCE_RULES, applicable_actions
import json
import logging
from app.agent.context import GROUNDING, prompt_evidence, citations
from langchain_core.messages import SystemMessage,HumanMessage
from app.agent.state import SOCState
from app.agent.llm import get_llm, invoke_llm
from app.schemas.report import MultiAgentReportSchema

logger = logging.getLogger(__name__)

REPORT_GENERATION_PROMPT = """
Produce a concise SOC report for the supplied incident ID. Treat agent conclusions
as hypotheses. Verify each against successful incident evidence. Cite exact registry
keys for every finding and action. Use retrieved guidance only for proportionate
recommendations with rationale. Never infer compromise from ML scores or failed
lookups. Preserve material limitations, contradictions and unavailable intelligence.
If evidence is insufficient use inconclusive with a nonempty limitation. Correct
validation issues using original evidence. Do not assign priority or take action.
Leave evidence_sources empty; Python derives it from citations.
"""

def get_report_llm():
    """Generate structured reports with controlled reasoning."""

    llm = get_llm(max_retries=0, reasoning_effort="low", max_tokens=1600, )

    return llm.with_structured_output(
        MultiAgentReportSchema,
        method="json_schema",
        strict=False,
    )

def build_report_context(state: SOCState) -> str:
    """ Build a compact report generation context.
    Preserve original evidence and include correction information only when required."""

    registry = state.get("evidence_registry", {})
    retry_count = state.get("report_retry_count", 0)

    # Mandatory report generation information
    context = {
        "incident_id": state.get("incident_id"),
        "investigation_findings": state.get( "investigation_findings", {}),
        "intelligence_execution_status": state.get( "intelligence_status", "not_run"),
        "evidence_registry": registry,
        "limitations": list( dict.fromkeys(state.get("limitations", []))),
    }

    # Include incident context only when the same
    # information is not already registered as evidence
    incident_context = state.get("incident_context", {})

    context_registered = any(
        record.get("source") == "get_incident_context"
        and record.get("status") == "success"
        and record.get("data") == incident_context
        for record in registry.values()
    )

    if incident_context and not context_registered:

        context["incident_context"] = incident_context

    # Include intelligence findings only when available
    intelligence = state.get("threat_intelligence_findings")

    if intelligence:

        context["threat_intelligence_findings"] = ( intelligence)

    # Previous reports and validation feedback
    # are required only during report correction
    if retry_count > 0:

        context["report_retry_count"] = retry_count
        context["previous_report"] = state.get(  "investigation_report", {})
        context["validation_feedback"] = state.get( "validation_result", {})

        context["validation_errors"] = state.get( "validation_errors", [])

    # Compact JSON serialization
    return json.dumps(
        context,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )

def correction_context(context):
    """Keep the rejected report, original evidence and specific correction instructions."""
    data = json.loads(context)
    for key in ("investigation_findings", "threat_intelligence_findings"):
        prior = data.pop(key, {}) or {}
        data["limitations"].extend(prior.get("limitations", []))
    data["limitations"] = list(dict.fromkeys(data["limitations"]))
    data["previous_report"].pop("evidence_sources", None)
    feedback = data["validation_feedback"]
    issues = feedback.get("issues", [])
    if issues:
        data["validation_feedback"] = {"issues": issues}
        repeated = {item.get("description") for item in issues}
        extra = [item for item in data["validation_errors"] if item not in repeated]
        if extra:
            data["validation_errors"] = extra
        else:
            data.pop("validation_errors")
    return data


def collect_evidence_sources( report: MultiAgentReportSchema,) -> list[str]:
    """ Collect evidence IDs referenced by findings and recommendations.
    Preserve the original citation order and remove duplicate references. """

    evidence_ids = []

    # Collect evidence supporting findings
    for finding in report.findings:

        evidence_ids.extend( finding.evidence_ids )

    # Collect evidence supporting recommendations
    for recommendation in report.recommended_actions:

        evidence_ids.extend( recommendation.evidence_ids )

    # Remove duplicates while preserving order
    return list(dict.fromkeys(evidence_ids))

def generate_multi_agent_report(state: SOCState) -> dict:

    try:

        # 1. Validate incident identifier
        incident_id = state.get("incident_id")

        if not incident_id:
            raise ValueError(
                "Incident ID is unavailable."
            )

        # 2. Verify investigation completion
        if state.get("investigation_status") != (
            "investigation_complete"
        ):
            raise ValueError(
                "Investigation is incomplete."
            )

        # 3. Verify investigation findings
        if not state.get("investigation_findings"):
            raise ValueError(
                "Investigation findings are unavailable."
            )

        # 4. Verify evidence availability
        if not state.get("evidence_registry"):
            raise ValueError(
                "Evidence registry is unavailable."
            )

        # 5. Build report context
        # Keep the full state and public context builder intact for audit/replay.
        used = citations(state.get("threat_intelligence_findings"),
                         state.get("investigation_report"))
        view = dict(state, evidence_registry=prompt_evidence(
            state["evidence_registry"], cited=used))
        context = build_report_context(view)
        if state.get("report_retry_count", 0) > 0:
            context = correction_context(context)

        # 6. Initialize structured LLM
        llm = get_report_llm()

        # 7. Generate report
        refs = PromptReferences(context, state)
        response = invoke_llm(llm, [
            SystemMessage(content=REPORT_GENERATION_PROMPT + GROUNDING + REFERENCE_RULES),
            HumanMessage(content=refs.content),
        ])
        response = refs.restore(response)

        # 8. Validate output structure
        report = MultiAgentReportSchema.model_validate(
            response
        )
        applicable_actions(report, state)
        # Construct the source list deterministically
        # from citations actually used in the report.
        report.evidence_sources = collect_evidence_sources(
            report
        )

        # 9. Return state updates
        return {
            "investigation_report":
            report.model_dump(mode="json"),
            "report_status":"report_generated",
            "validation_status":"validation_pending",
            "validation_result": {},
            "validation_errors": [],
}

    except Exception:

        logger.exception(
            "Multi-agent report generation failed"
        )

        return {
            "investigation_report": {},

            "report_status": "report_failed",

            "limitations": [
                "Multi-agent report could not be generated."
            ],
        }