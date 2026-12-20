
import os

from dotenv import load_dotenv
from langchain_groq import ChatGroq
from app.schemas.report import InvestigationReportSchema

# Load environment variables
load_dotenv()

# Initialize the base LLM
llm = ChatGroq(
    model="openai/gpt-oss-20b",
    temperature=0,
    groq_api_key=os.getenv("GROQ_API_KEY")
)

# Configure the LLM to generate structured reports
structured_llm = llm.with_structured_output(
    InvestigationReportSchema
)

# Hypothetical incident evidence for testing
prompt = """
Generate a structured SOC investigation report
using only the following evidence.

Incident evidence:
- ML prediction: Brute Force
- ML confidence score: 0.96
- Failed login attempts: 45
- Destination asset: Internal Server
- Network evidence: Unavailable
- IP reputation: Unavailable
- Historical activity: Unavailable

Evidence source:
- test_incident_evidence

Rules:
- Do not invent information.
- Return null for unavailable findings.
- Record missing evidence in limitations.
- Do not treat the ML prediction as a confirmed attack.
- Cite only the provided evidence source.
"""

# Invoke the structured LLM
response = structured_llm.invoke(prompt)

# Check the returned object's data type
print("\n--- RESPONSE TYPE ---")
print(type(response))

# Access individual fields
print("\n--- SUMMARY ---")
print(response.summary)

print("\n--- VERDICT ---")
print(response.investigation.verdict)

# Convert the Pydantic object into formatted JSON
print("\n--- COMPLETE REPORT ---")
print(response.model_dump_json(indent=4))
