import os
from dotenv import load_dotenv
from langchain_core.messages import HumanMessage
from app.agent.graph import soc_agent

load_dotenv()

def run_test():
    print("🚀 Starting SOC Agent Test...")
    
    # Simulate an incident that the agent needs to investigate
    incident_data = {
        "incident_id": "INC-12345",
        "source_ip": "45.33.22.11",
        "destination_asset": "ssh-server",
        "threat_type": "Brute Force",
        "events_count": 15
    }
    
    # The prompt we send to the agent
    prompt = f"""
    You are an expert SOC Analyst. Investigate the following incident:
    Incident ID: {incident_data['incident_id']}
    Source IP: {incident_data['source_ip']}
    Target Asset: {incident_data['destination_asset']}
    Threat Type: {incident_data['threat_type']}
    
    Use your tools to investigate. 
    First, check the IP reputation. 
    Then, search the IP history. 
    Finally, get the SOC playbook for this threat type.
    
    Once you have all the information, generate a structured JSON incident report.
    """
    
    # Run the agent
    initial_state = {"messages": [HumanMessage(content=prompt)]}
    
    # Stream the output so we can see the agent thinking step-by-step
    for event in soc_agent.stream(initial_state):
        for key, value in event.items():
            print(f"\n--- Node: {key} ---")
            print(value["messages"][-1].content)

if __name__ == "__main__":
    run_test()