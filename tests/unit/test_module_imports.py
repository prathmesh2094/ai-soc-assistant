import importlib


modules = [
    # Schemas
    "app.schemas.evidence",
    "app.schemas.findings",
    "app.schemas.report",
    "app.schemas.validation",

    # Foundation
    "app.agent.state",
    "app.agent.llm",
    "app.agent.routing",

    # Agents
    "app.agent.agents.investigator",
    "app.agent.agents.threat_intelligence",
    "app.agent.agents.validator",

    # Nodes
    "app.agent.nodes.evidence_loader",
    "app.agent.nodes.report_generator",
    "app.agent.nodes.deterministic_validator",

    # Services
    "app.services.priority_service"
]


# Test module imports

for module_name in modules:

    importlib.import_module(module_name)

    print(f"PASS: {module_name}")


# Test important class and function imports

from app.agent.state import (
    SOCState,
    merge_evidence,
    merge_limitations
)

from app.agent.llm import get_llm

from app.schemas.evidence import EvidenceRecord

from app.schemas.findings import (
    EvidenceBackedFinding,
    EvidenceBackedRecommendation,
    InvestigationFindings,
    ThreatIntelligenceFindings
)

from app.schemas.report import (
    InvestigationReportSchema,
    MultiAgentReportSchema
)

from app.schemas.validation import (
    ValidationIssue,
    ValidationResult
)


assert callable(get_llm)
assert callable(merge_evidence)
assert callable(merge_limitations)

print("PASS: Foundation classes and functions accessible")


assert InvestigationReportSchema is not MultiAgentReportSchema

print("PASS: Both report schemas accessible")


print("\nAll module import tests passed!")