"""
Logging Service — stores WAF request logs in MongoDB and exposes query endpoints.
"""
import os
import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MONGO_URL = os.getenv("MONGO_URL", "mongodb://mongodb:27017")
DB_NAME = "waf_logs"
COLLECTION = "requests"

db_client: Optional[AsyncIOMotorClient] = None


async def wait_for_mongo(client: AsyncIOMotorClient, retries: int = 15, delay: float = 2.0):
    """Retry until MongoDB is reachable — motor connects lazily so we must ping explicitly."""
    for attempt in range(1, retries + 1):
        try:
            await client.admin.command("ping")
            logger.info("MongoDB is ready")
            return
        except Exception as e:
            logger.warning("MongoDB not ready (attempt %d/%d): %s", attempt, retries, e)
            await asyncio.sleep(delay)
    raise RuntimeError("Could not connect to MongoDB after %d attempts" % retries)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global db_client
    db_client = AsyncIOMotorClient(MONGO_URL, serverSelectionTimeoutMS=3000)
    await wait_for_mongo(db_client)
    collection = db_client[DB_NAME][COLLECTION]
    await collection.create_index("timestamp")
    await collection.create_index("ip")
    await collection.create_index("decision")
    await collection.create_index("attack_type")
    logger.info("Indexes ensured on collection '%s'", COLLECTION)
    yield
    db_client.close()


app = FastAPI(title="WAF Logging Service", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


class LogEntry(BaseModel):
    timestamp: str
    ip: str
    method: str = "GET"
    endpoint: str
    payload: str = ""
    decision: str  # allowed | blocked | rate_limited
    attack_type: str = "normal"
    confidence: float = 0.0
    status_code: int = 200


class LogResponse(BaseModel):
    id: str
    timestamp: str
    ip: str
    method: str
    endpoint: str
    payload: str
    decision: str
    attack_type: str
    confidence: float
    status_code: int


def serialize(doc: dict) -> dict:
    doc["id"] = str(doc.pop("_id"))
    return doc


@app.post("/logs", status_code=201)
async def create_log(entry: LogEntry):
    collection = db_client[DB_NAME][COLLECTION]
    result = await collection.insert_one(entry.model_dump())
    return {"id": str(result.inserted_id)}


@app.get("/logs")
async def get_logs(
    limit: int = Query(100, le=500),
    skip: int = Query(0, ge=0),
    decision: Optional[str] = None,
    attack_type: Optional[str] = None,
    ip: Optional[str] = None,
):
    collection = db_client[DB_NAME][COLLECTION]
    query: dict = {}
    if decision:
        query["decision"] = decision
    if attack_type:
        query["attack_type"] = attack_type
    if ip:
        query["ip"] = ip

    cursor = collection.find(query).sort("timestamp", -1).skip(skip).limit(limit)
    docs = await cursor.to_list(length=limit)
    return [serialize(d) for d in docs]


@app.get("/logs/stats")
async def get_stats():
    collection = db_client[DB_NAME][COLLECTION]
    total = await collection.count_documents({})
    blocked = await collection.count_documents({"decision": "blocked"})
    allowed = await collection.count_documents({"decision": "allowed"})
    rate_limited = await collection.count_documents({"decision": "rate_limited"})

    pipeline = [{"$group": {"_id": "$attack_type", "count": {"$sum": 1}}}]
    attack_cursor = collection.aggregate(pipeline)
    attack_counts = {doc["_id"]: doc["count"] async for doc in attack_cursor}

    top_ips_pipeline = [
        {"$match": {"decision": "blocked"}},
        {"$group": {"_id": "$ip", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]
    top_ips_cursor = collection.aggregate(top_ips_pipeline)
    top_ips = [{"ip": d["_id"], "count": d["count"]} async for d in top_ips_cursor]

    return {
        "total": total,
        "blocked": blocked,
        "allowed": allowed,
        "rate_limited": rate_limited,
        "attack_breakdown": attack_counts,
        "top_blocked_ips": top_ips,
    }


@app.get("/logs/recent-attacks")
async def recent_attacks(limit: int = Query(20, le=100)):
    collection = db_client[DB_NAME][COLLECTION]
    cursor = (
        collection.find({"decision": "blocked"})
        .sort("timestamp", -1)
        .limit(limit)
    )
    docs = await cursor.to_list(length=limit)
    return [serialize(d) for d in docs]


@app.get("/health")
async def health():
    try:
        await db_client.admin.command("ping")
        return {"status": "ok", "db": "connected"}
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"MongoDB unreachable: {e}")
