# 🛡️ AI-Powered SOC Assistant

An end-to-end, AI-driven Security Operations Center (SOC) assistant that ingests security logs, detects threats using Machine Learning, correlates events into incidents, and autonomously investigates them using a LangGraph Agentic AI workflow.

## 🏗️ Architecture

The system uses a **Hybrid ML + Agentic AI** architecture:

1. **Ingestion & Detection (FastAPI + ML):** Receives JSON logs, validates them with Pydantic, and scores them using a pre-trained Logistic Regression model.
2. **Correlation Engine (PostgreSQL):** Groups related malicious events (e.g., same IP, same target) into a single "Incident" within a 30-minute rolling window.
3. **AI Investigation (LangGraph + Groq):** When an incident is created, a background task triggers an LLM Agent. The Agent uses read-only tools to query the database, check IP reputation, retrieve SOC playbooks, and generate a structured JSON report.
4. **Dashboard (Streamlit):** A web interface for analysts to submit test logs, view live incidents, and read the AI's investigation reports.

## 🛠️ Technology Stack

*   **Backend:** Python, FastAPI, Uvicorn, Pydantic
*   **Machine Learning:** Scikit-Learn (Logistic Regression, Random Forest, XGBoost)
*   **Agentic AI:** LangGraph, LangChain, Groq (Llama-3 / GPT-OSS-20b)
*   **Database:** PostgreSQL (Supabase), Redis (Upstash)
*   **Frontend:** Streamlit

## 🚀 Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/ai-soc-assistant.git
cd ai-soc-assistant