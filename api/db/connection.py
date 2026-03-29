import os
import logging
from motor.motor_asyncio import AsyncIOMotorClient

logger = logging.getLogger("sentinelhive.db")

_client: AsyncIOMotorClient | None = None

def get_client() -> AsyncIOMotorClient:
    global _client
    if _client is None:
        uri = os.environ.get("MONGODB_URI", "mongodb://localhost:27017/sentinelhive")
        logger.info("Connecting to MongoDB at %s", uri.split("@")[-1] if "@" in uri else uri)
        _client = AsyncIOMotorClient(
            uri,
            serverSelectionTimeoutMS=5000,
        )
    return _client

def get_db():
    return get_client()[os.environ.get("MONGODB_DB_NAME", "sentinelhive")]

async def close_client():
    global _client
    if _client is not None:
        _client.close()
        _client = None
