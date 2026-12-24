"""Eyemail backend, wiring only.

The routes live in personal/, business/ and mail/, and the shared helpers in core.py. This
file builds the app, adds the middleware, and attaches the three routers. Nothing else.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from shared.core import *  # noqa: F401,F403
from shared.core import ALLOWED_ORIGINS

from personal.routes import router as personal_router
from business.routes import router as business_router
from mail.routes import router as mail_router
from payments.routes import router as payments_router

app = FastAPI(title="Eyemail Dual-DB Backend API", version="4.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# The connector cleanup used to start here as a task every six hours. On a host that
# scales to zero that task simply dies with the instance, so the same work is done by a
# Cloud Scheduler job that calls POST /api/internal/cleanup-connector every six hours.
# Nothing to start here.


@app.options("/mcp/{token}")
async def mcp_preflight(token: str):
    """A browser based client asks first; answer it, or it never sends the real call."""
    return Response(status_code=204, headers={
        "Allow": "POST, OPTIONS",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "content-type, authorization, mcp-protocol-version, mcp-session-id",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
    })


app.include_router(personal_router)
app.include_router(business_router)
app.include_router(mail_router)
app.include_router(payments_router)

@app.get("/")
def root():
    """The base address, so a client that checks the origin is not met with a 404."""
    return {
        "service": "eyemail",
        "status": "ok",
        "connector": "Use the address from Settings, Connections: /mcp/<your-token>",
    }

