import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from motor.motor_asyncio import AsyncIOMotorClient


async def init():
    uri = os.environ.get("MONGODB_URI")
    if not uri:
        print("ERROR: MONGODB_URI not set")
        sys.exit(1)

    client = AsyncIOMotorClient(uri)
    db_name = os.environ.get("MONGODB_DB_NAME", "sentinelhive")
    db = client[db_name]

    print(f"Initializing indexes for database: {db_name}")

    # Cases collection
    await db.cases.create_index([("created_at", -1)])
    await db.cases.create_index([("verdict.severity", 1)])
    await db.cases.create_index([("verdict.family", 1)])
    await db.cases.create_index([("status", 1)])
    await db.cases.create_index([("tags", 1)])
    print("  cases indexes created")

    # IOCs collection
    await db.iocs.create_index([("value", 1), ("type", 1)], unique=True)
    await db.iocs.create_index([("families", 1)])
    await db.iocs.create_index([("last_seen", -1)])
    await db.iocs.create_index([("case_ids", 1)])
    print("  iocs indexes created")

    # YARA rules
    await db.yara_rules.create_index([("family", 1)])
    await db.yara_rules.create_index([("status", 1)])
    print("  yara_rules indexes created")

    # Feedback
    await db.feedback.create_index([("case_id", 1)])
    print("  feedback indexes created")

    # Agent performance
    await db.agents.create_index([("_id", 1)])
    print("  agents indexes created")

    print("All indexes created successfully.")
    client.close()


if __name__ == "__main__":
    asyncio.run(init())
