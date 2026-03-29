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
        is_local = "localhost" in uri or "127.0.0.1" in uri
        _client = AsyncIOMotorClient(
            uri,
            serverSelectionTimeoutMS=10000,
            connectTimeoutMS=10000,
            socketTimeoutMS=20000,
            retryWrites=True,
            tls=not is_local,
        )
    return _client

def get_db():
    return get_client()[os.environ.get("MONGODB_DB_NAME", "sentinelhive")]

async def ping_db() -> bool:
    """Test the MongoDB connection. Returns True if reachable."""
    try:
        await get_client().admin.command("ping")
        logger.info("MongoDB ping OK")
        return True
    except Exception as e:
        logger.error("MongoDB ping failed: %s", e)
        return False

async def close_client():
    global _client
    if _client is not None:
        _client.close()
        _client = None
