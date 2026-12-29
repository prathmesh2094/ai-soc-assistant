from fastapi import FastAPI
from app.api.events import router as events_router
from app.api.auth_windows import router as auth_windows_router

app = FastAPI(
    title="AI SOC Assistant",
    version="2.0.0",
)


# Legacy endpoints
app.include_router(events_router)

# Authentication window prediction endpoints
app.include_router(auth_windows_router)


@app.get("/")
def health():
    return {"status": "SOC API is running"}