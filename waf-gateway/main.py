"""
WAF Gateway — intercepts all HTTP requests, classifies them via ML service,
enforces rate limiting / IP blocking, proxies allowed requests to backend.
"""
import os
import time
import logging
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

import httpx
from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

ML_SERVICE_URL = os.getenv("ML_SERVICE_URL", "http://ml-service:8001")
BACKEND_URL = os.getenv("BACKEND_URL", "http://backend-app:8002")
LOGGING_SERVICE_URL = os.getenv("LOGGING_SERVICE_URL", "http://logging-service:8003")
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD", "0.75"))
RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW", "60"))  # seconds

# In-memory stores (use Redis in full production)
rate_limit_store: dict[str, list[float]] = defaultdict(list)
blocked_ips: set[str] = set()
AUTO_BLOCK_THRESHOLD = int(os.getenv("AUTO_BLOCK_THRESHOLD", "5"))
malicious_counts: dict[str, int] = defaultdict(int)

http_client: Optional[httpx.AsyncClient] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global http_client
    http_client = httpx.AsyncClient(timeout=10.0)
    yield
    await http_client.aclose()


app = FastAPI(title="AI-Powered WAF Gateway", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    return forwarded.split(",")[0].strip() if forwarded else request.client.host


def is_rate_limited(ip: str) -> bool:
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    rate_limit_store[ip] = [t for t in rate_limit_store[ip] if t > window_start]
    rate_limit_store[ip].append(now)
    return len(rate_limit_store[ip]) > RATE_LIMIT_REQUESTS


def build_request_text(request: Request, body: bytes) -> str:
    parts = [f"{request.method} {request.url.path}"]
    if request.url.query:
        parts.append(f"?{request.url.query}")
    parts.append(f" HTTP/1.1")
    for name, value in request.headers.items():
        if name.lower() not in ("host", "content-length", "connection"):
            parts.append(f" {name}: {value}")
    if body:
        try:
            parts.append(f" {body.decode('utf-8', errors='replace')[:512]}")
        except Exception:
            pass
    return " ".join(parts)


async def classify_request(request_text: str) -> dict:
    try:
        resp = await http_client.post(
            f"{ML_SERVICE_URL}/classify",
            json={"request_text": request_text},
        )
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        logger.error("ML service unreachable: %s", e)
        return {"label": "normal", "label_id": 0, "confidence": 0.5, "is_malicious": False, "method": "fallback"}


async def log_request(
    ip: str,
    method: str,
    path: str,
    payload: str,
    decision: str,
    label: str,
    confidence: float,
    status_code: int,
):
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ip": ip,
        "method": method,
        "endpoint": path,
        "payload": payload[:1024],
        "decision": decision,
        "attack_type": label,
        "confidence": confidence,
        "status_code": status_code,
    }
    try:
        await http_client.post(f"{LOGGING_SERVICE_URL}/logs", json=log_entry)
    except Exception as e:
        logger.warning("Failed to send log: %s", e)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def waf_proxy(request: Request, path: str):
    ip = get_client_ip(request)

    # IP block check
    if ip in blocked_ips:
        await log_request(ip, request.method, f"/{path}", "", "blocked", "blocked_ip", 1.0, 403)
        raise HTTPException(status_code=403, detail="IP address is blocked")

    # Rate limit check
    if is_rate_limited(ip):
        await log_request(ip, request.method, f"/{path}", "", "rate_limited", "rate_limit", 1.0, 429)
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    body = await request.body()
    request_text = build_request_text(request, body)

    classification = await classify_request(request_text)
    label = classification.get("label", "normal")
    confidence = classification.get("confidence", 0.0)
    is_malicious = classification.get("is_malicious", False)

    # Auto-block IPs with repeated attacks
    if is_malicious and confidence >= BLOCK_THRESHOLD:
        malicious_counts[ip] += 1
        if malicious_counts[ip] >= AUTO_BLOCK_THRESHOLD:
            blocked_ips.add(ip)
            logger.warning("Auto-blocked IP %s after %d malicious requests", ip, malicious_counts[ip])

        await log_request(ip, request.method, f"/{path}", request_text, "blocked", label, confidence, 403)
        raise HTTPException(
            status_code=403,
            detail={
                "decision": "blocked",
                "attack_type": label,
                "confidence": confidence,
                "message": "Request blocked by WAF",
            },
        )

    # Proxy to backend
    try:
        backend_url = f"{BACKEND_URL}/{path}"
        if request.url.query:
            backend_url += f"?{request.url.query}"

        headers = dict(request.headers)
        headers.pop("host", None)
        headers["X-WAF-Decision"] = "allowed"
        headers["X-WAF-Label"] = label
        headers["X-WAF-Confidence"] = str(confidence)

        resp = await http_client.request(
            method=request.method,
            url=backend_url,
            headers=headers,
            content=body,
        )
        await log_request(ip, request.method, f"/{path}", request_text, "allowed", label, confidence, resp.status_code)
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            headers=dict(resp.headers),
        )
    except httpx.ConnectError:
        await log_request(ip, request.method, f"/{path}", request_text, "allowed", label, confidence, 502)
        return Response(content=b'{"error":"backend unavailable"}', status_code=502, media_type="application/json")


# Management endpoints
@app.get("/_waf/status")
async def waf_status():
    return {
        "blocked_ips": list(blocked_ips),
        "rate_limit_config": {"requests": RATE_LIMIT_REQUESTS, "window_seconds": RATE_LIMIT_WINDOW},
        "block_threshold": BLOCK_THRESHOLD,
    }


@app.post("/_waf/block/{ip}")
async def block_ip(ip: str):
    blocked_ips.add(ip)
    return {"message": f"IP {ip} blocked"}


@app.delete("/_waf/block/{ip}")
async def unblock_ip(ip: str):
    blocked_ips.discard(ip)
    malicious_counts.pop(ip, None)
    return {"message": f"IP {ip} unblocked"}


@app.get("/health")
async def health():
    return {"status": "ok", "blocked_ips_count": len(blocked_ips)}
