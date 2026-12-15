from langchain_core.tools import tool
from sqlalchemy.orm import Session
from app.database.connection import SessionLocal
from app.database.models import SecurityEvent
from app.rag.retrieval import search_soc_knowledgebase
import json

@tool
def search_ip_history(source_ip: str) -> str:
    """
    Searches the PostgreSQL database for all past security events from a specific IP address.
    Use this to check if an IP is a repeat offender.
    """
    db = SessionLocal()
    try:
        events = db.query(SecurityEvent).filter(SecurityEvent.source_ip == source_ip).all()
        if not events:
            return f"No past events found for IP {source_ip}."
        
        result = f"Found {len(events)} past events for IP {source_ip}:\n"
        for e in events[:5]: # Only return the last 5 to save context window
            result += f"- Event ID: {e.id} | Class: {e.ml_class} | Time: {e.timestamp}\n"
        return result
    finally:
        db.close()

@tool
def check_ip_reputation(source_ip: str) -> str:
    """
    Checks a mock threat intelligence database for the reputation of an IP address.
    """
    # In a real app, you would call an API like VirusTotal or AbuseIPDB here.
    malicious_ips = ["45.33.22.11", "103.22.44.1", "8.8.4.4"]
    if source_ip in malicious_ips:
        return f"CRITICAL: The IP {source_ip} is a known malicious botnet node (Geo: Russia)."
    return f"SAFE: The IP {source_ip} has no known malicious history."

@tool
def get_soc_playbook(threat_type: str) -> str:
    """
    Retrieves the standard operating procedure for a specific threat type.
    """
    playbooks = {
        "Brute Force": "1. Block the source IP at the firewall. 2. Check for any successful logins from this IP. 3. Force a password reset for targeted accounts.",
        "Port Scan": "1. Monitor the firewall logs. 2. Block the IP if the scan persists. 3. Verify no ports were left open.",
        "Malware": "1. Isolate the affected endpoint immediately. 2. Run a full antivirus scan. 3. Check for lateral movement.",
        "SQL Injection": "1. Check the WAF logs. 2. Sanitize all input fields. 3. Review the database for unauthorized access."
    }
    return playbooks.get(threat_type, "No specific playbook found. Escalate to Tier 2 Analyst.")

@tool
def search_soc_playbooks(query: str) -> str:
    """
    Search the SOC knowledge base (playbooks, MITRE guidance) for relevant
    investigation and response guidance.
    Returns retrieved passages with explicit source labels that must be cited.
    """
    results = search_soc_knowledgebase(query, n_results=2)

    if not results:
        return "No relevant SOC knowledge found."

    formatted = []
    for r in results:
        formatted.append(
            f"[SOURCE: {r['source']} | CHUNK: {r['chunk_id']}]\n{r['text']}"
        )

    return "\n\n---\n\n".join(formatted)