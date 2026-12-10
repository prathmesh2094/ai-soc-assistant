from fastapi import FastAPI
from app.database.connection import engine
from app.database.models import Base  # <--- THIS LINE IS FAILING
from app.api.events import router as events_router

Base.metadata.create_all(bind=engine)

app = FastAPI(title="AI SOC Assistant v1")
app.include_router(events_router)

@app.get("/")
def health():
    return {"status": "SOC API is running"}