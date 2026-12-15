import streamlit as st
import requests
import json

# 1. Configure the page
st.set_page_config(page_title="AI SOC Assistant", layout="wide")
st.title("🛡️ AI-Powered SOC Assistant")
st.markdown("Monitor live security events, ML threat detections, and AI investigation reports.")

# 2. The URL of your FastAPI backend
API_URL = "http://127.0.0.1:8000"

# 3. Create Tabs for the UI
tab1, tab2 = st.tabs(["🚨 Live Incident Feed", "📝 Submit Test Log"])

# --- TAB 1: Live Incidents ---
with tab1:
    st.header("Recent Incidents & AI Investigation Reports")
    
    if st.button("🔄 Refresh Feed"):
        st.rerun()
        
    try:
        # Fetch incidents from FastAPI
        response = requests.get(f"{API_URL}/incidents")
        
        if response.status_code == 200:
            data = response.json()
            incidents = data["incidents"]
            
            if not incidents:
                st.info("No incidents found. Submit a malicious log to get started.")
            else:
                for inc in incidents:
                    # Use a colored box based on status
                    inv_status = inc.get("investigation_status", "PENDING")
                    status_color = "🟡" if inv_status in ("PENDING", "RUNNING") else ("🟢" if inv_status == "COMPLETED" else "🔴")
                    
                    with st.expander(f"{status_color} Incident {inc['incident_id'][:8]}... | IP: {inc['source_ip']} | Asset: {inc['destination_asset']}"):
                        st.write(f"**Status:** {inc['status']}")
                        st.write(f"**Time:** {inc['created_at']}")
                        
                        st.markdown("---")
                        st.markdown("### 🤖 AI Investigation Report")
                        
                        # Check if the AI has actually finished
                        if inv_status in ("PENDING", "RUNNING"):
                            st.warning("⏳ The AI Agent is currently investigating this incident. Please refresh in a few seconds.")
                        elif inv_status == "FAILED":
                            st.error("❌ AI investigation failed. Check backend logs.")
                        else:
                            try:
                                # Clean up potential markdown formatting from the LLM
                                clean_json = inc["ai_report"].strip("```json\n").strip("```").strip()
                                report_data = json.loads(clean_json)
                                
                                # 1. Show the Summary
                                st.info(report_data.get("summary", "No summary provided."))
                                
                                # 2. Show Investigation Findings
                                st.markdown("#### 🔍 Findings")
                                inv = report_data.get("investigation", {})
                                
                                ip_rep = inv.get("ip_reputation", "Unknown")
                                if isinstance(ip_rep, dict):
                                    ip_rep = ip_rep.get("description", str(ip_rep))
                                
                                st.write(f"- **IP Reputation:** {ip_rep}")
                                st.write(f"- **Past Events Found:** {len(inv.get('past_events', []))} events")
                                
                                # 3. Show Recommended Actions
                                st.markdown("#### 🛡️ Recommended Actions")
                                actions = report_data.get("recommended_actions", [])
                                if actions:
                                    for action in actions:
                                        st.write(f"- {action}")
                                else:
                                    st.write("No actions recommended.")
                                    
                            except Exception as e:
                                # If parsing fails, show the raw text
                                st.warning("Could not parse AI report into a nice format. Showing raw output:")
                                st.text(inc["ai_report"])
                                
    except Exception as e:
        st.error(f"Failed to fetch incidents from API: {e}")


# --- TAB 2: Submit Log ---
with tab2:
    st.header("Submit a Security Log for Testing")
    
    with st.form("log_form"):
        col1, col2 = st.columns(2)
        
        with col1:
            source_ip = st.text_input("Source IP", "45.33.22.11")
            destination_asset = st.text_input("Destination Asset", "ssh-server")
            severity = st.slider("Severity (0=LOW, 1=MED, 2=HIGH)", 0, 2, 2)
            failed_logins = st.number_input("Failed Logins", 0, 1000, 35)
            destination_port = st.number_input("Destination Port", 0, 65535, 22)
            bytes_transferred = st.number_input("Bytes Transferred", 0, 10000000, 5000)
            
        with col2:
            is_internal_ip = st.selectbox("Is Internal IP?", [0, 1])
            duration_seconds = st.number_input("Duration (Seconds)", 0, 10000, 150)
            geo_location_risk = st.selectbox("Geo Location Risk", [0, 1, 2])
            time_of_day = st.slider("Time of Day (0-23)", 0, 23, 3)
            is_known_malware_hash = st.selectbox("Known Malware Hash?", [0, 1])
            source_ip_frequency = st.number_input("IP Frequency", 0, 10000, 500)
            user_privilege_level = st.selectbox("User Privilege (0=Standard, 2=Root)", [0, 1, 2])

        submitted = st.form_submit_button("Send Log to API")
        
        if submitted:
            payload = {
                "source_ip": source_ip,
                "destination_asset": destination_asset,
                "severity": severity,
                "failed_logins": failed_logins,
                "destination_port": destination_port,
                "bytes_transferred": bytes_transferred,
                "is_internal_ip": is_internal_ip,
                "duration_seconds": duration_seconds,
                "geo_location_risk": geo_location_risk,
                "time_of_day": time_of_day,
                "is_known_malware_hash": is_known_malware_hash,
                "source_ip_frequency": source_ip_frequency,
                "user_privilege_level": user_privilege_level
            }
            
            with st.spinner("Sending log to FastAPI..."):
                response = requests.post(f"{API_URL}/events/ingest", json=payload)
                
                if response.status_code == 200:
                    st.success("Log successfully ingested!")
                    st.json(response.json())
                    st.info("The AI Agent is now investigating in the background. Check your terminal!")
                else:
                    st.error(f"Error: {response.text}")