# AI-Powered SOC Assistant (Version 1)

An end-to-end SOC assistant prototype that ingests security events, classifies threats with ML, correlates events into incidents, investigates incidents with a LangGraph agent, retrieves SOC playbook knowledge via RAG, and displays results in a Streamlit dashboard.

## What is implemented 

- Synthetic scenario-based security data generator
- ML threat classifier (Logistic Regression, Random Forest, XGBoost compared; best selected by Macro F1)
- FastAPI ingestion API with strict Pydantic validation
- PostgreSQL persistence with four core tables
- Incident correlation by source IP + destination asset + 30-minute rolling window
- Investigation lifecycle separated from incident lifecycle
- Single LangGraph ReAct agent using Groq
- Read-only investigation tools:
  - IP reputation (mock / simulated)
  - IP history from PostgreSQL
  - Hardcoded playbook lookup
  - RAG retrieval from ChromaDB
- RAG pipeline with ChromaDB and local embedding model
- Structured AI incident reports validated with Pydantic
- Evidence source citations and limitations in reports
- Streamlit dashboard for incident feed and log submission
- Basic automated tests with pytest

## What is NOT implemented yet

- Multi-agent architecture
- MCP integration
- Real external threat intelligence provider
- Real production authentication / authorization
- Durable background job queue
- MITRE ATT&CK document ingestion
- Deployment configuration (Docker, PaaS)

## Architecture

```text
Security Event
   ↓
FastAPI /events/ingest (Pydantic validation)
   ↓
ML Detection Service (scikit-learn model + scaler)
   ↓
PostgreSQL security_events
   ↓
Correlation Service (IP + asset + 30 min window)
   ↓
New Incident → Background Task
   ↓
LangGraph Agent (Groq)
   ├── check_ip_reputation (mock)
   ├── search_ip_history (PostgreSQL)
   ├── get_soc_playbook (hardcoded)
   └── search_soc_playbooks (ChromaDB RAG)
   ↓
Validated Investigation Report → PostgreSQL
   ↓
Streamlit Dashboard

## Project structure

ai-soc-assistant/
├── app/
│   ├── agent/            # LangGraph ReAct agent
│   ├── api/              # FastAPI routes
│   ├── database/         # SQLAlchemy models and connection
│   ├── ml/               # Synthetic data, training, model artifacts
│   ├── rag/              # ChromaDB ingestion and retrieval
│   ├── schemas/          # Pydantic report schema
│   ├── services/         # Detection and correlation services
│   ├── tools/            # Agent tools
│   └── main.py           # FastAPI entry point
├── dashboard/            # Streamlit frontend
├── notebooks/            # Prototype notebooks
├── tests/                # pytest tests
├── .env                  # Local secrets (not committed)
├── .gitignore
├── requirements.txt
└── README.md


## Setup

### 1. Clone

git clone https://github.com/prathmesh2094/ai-soc-assistant.git
cd ai-soc-assistant

### 2. Environment

conda create -n soc-assistant python=3.10
conda activate soc-assistant
pip install -r requirements.txt

### 3. Configure .env
env
DATABASE_URL="postgresql://..."
GROQ_API_KEY="gsk_..."

### 4. Generate data and train model

python app/ml/generate_data.py
python app/ml/train_model.py

### 5. Ingest SOC documents into ChromaDB

python app/rag/ingest.py

### 6. Run
Terminal 1 — Backend:
uvicorn app.main:app --reload

Terminal 2 — Dashboard:
python -m streamlit run dashboard/app.py

Backend docs: http://127.0.0.1:8000/docs
Dashboard: http://localhost:8501

### Tests

pytest

