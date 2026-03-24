"""
PhishGuard Backend — FastAPI Application
─────────────────────────────────────────
"""
import base64
import os
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import structlog
import uvicorn
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.requests import Request

from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# App services
from app.config import settings
from app.services.visual_analyzer import visual_analyzer
from app.services.threat_intel import compute_meta_score, check_threat_feeds
from app.services.feed_manager import feed_manager

# Logging
structlog.configure(
    processors=[
        structlog.stdlib.add_log_level,
        structlog.dev.ConsoleRenderer(),
    ],
)
logger = structlog.get_logger(__name__)

app = FastAPI(
    title="PhishGuard API",
    description="Real-time phishing detection with visual similarity analysis",
    version="1.0.0",
)

# Rate Limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})

# Privacy Middleware (Phase 8)
try:
    from app.middleware.privacy import PrivacyMiddleware
    app.add_middleware(PrivacyMiddleware)
    logger.info("privacy_middleware_loaded")
except ImportError:
    logger.debug("privacy_middleware_not_found")

# CORS — restricted to extension and local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["chrome-extension://*", "http://localhost:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Serve static dashboard
STATIC_DIR = Path(__file__).parent / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/", include_in_schema=False)
async def serve_dashboard():
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return JSONResponse({"message": "PhishGuard API — visit /docs for API documentation"})

class QuickCheckRequest(BaseModel):
    url: str
    client_score: float = Field(default=0.5, ge=0.0, le=1.0)

class FullAnalysisRequest(BaseModel):
    url: str
    client_score: float = Field(default=0.5, ge=0.0, le=1.0)
    screenshot_base64: Optional[str] = None

@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "services": {
            "visual_analyzer": True,
            "threat_intel": True,
            "feed_manager": True,
            "feed_stats": feed_manager.get_stats(),
        },
    }

@app.post("/api/v1/analyze/quick")
@limiter.limit("30/minute")
async def analyze_quick(request: Request, body: QuickCheckRequest):
    try:
        threat_result = await check_threat_feeds(body.url)
        parsed = urlparse(body.url)
        domain = parsed.netloc or ""
        if feed_manager.is_domain_blocked(domain):
            threat_result["is_known_threat"] = True
            threat_result["source"] = "phishguard_feed"

        meta = compute_meta_score(url=body.url, client_score=body.client_score, threat_feed_result=threat_result)
        return {"url": body.url, "verdict": meta["verdict"], "score": meta["final_score"], "threat_feed": threat_result}
    except Exception as e:
        logger.error("analysis_failed", endpoint="quick", error=str(e))
        raise HTTPException(status_code=500, detail="Internal analysis error")

@app.post("/api/v1/analyze/full")
@limiter.limit("30/minute")
async def analyze_full(request: Request, body: FullAnalysisRequest):
    try:
        threat_result = await check_threat_feeds(body.url)
        parsed = urlparse(body.url)
        domain = parsed.netloc or ""
        if feed_manager.is_domain_blocked(domain):
            threat_result["is_known_threat"] = True

        visual_result = None
        if body.screenshot_base64:
            b64_data = body.screenshot_base64
            if "," in b64_data: b64_data = b64_data.split(",", 1)[1]
            visual_result = await visual_analyzer.analyze_screenshot(base64.b64decode(b64_data), domain)

        meta = compute_meta_score(url=body.url, client_score=body.client_score, threat_feed_result=threat_result, visual_result=visual_result)
        return {"url": body.url, "verdict": meta["verdict"], "score": meta["final_score"], "visual_analysis": visual_result}
    except Exception as e:
        logger.error("analysis_failed", endpoint="full", error=str(e))
        raise HTTPException(status_code=500, detail="Internal analysis error")

@app.post("/api/v1/feed/update")
@limiter.limit("5/minute")
async def update_feeds(request: Request, x_api_key: Optional[str] = Header(None)):
    if settings.ADMIN_API_KEY and x_api_key != settings.ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid or missing API key")
    stats = await feed_manager.update_feeds()
    return {"success": True, "stats": stats}

@app.get("/api/v1/feed/rules")
async def get_feed_rules(limit: int = 5000, offset: int = 0):
    return {"rules": feed_manager.get_rules(limit, offset), "total": feed_manager.total_rules}

@app.on_event("startup")
async def startup_event():
    try:
        await feed_manager.update_feeds()
    except Exception:
        logger.warning("startup_feed_update_failed")

if __name__ == "__main__":
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
