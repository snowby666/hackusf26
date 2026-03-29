from api.db.connection import get_db

async def find_similar_cases(embedding: list[float], limit: int = 5) -> list[dict]:
    db = get_db()
    pipeline = [
        {
            "$vectorSearch": {
                "index": "case_embeddings",
                "path": "embedding",
                "queryVector": embedding,
                "numCandidates": 50,
                "limit": limit,
            }
        },
        {
            "$project": {
                "_id": 1,
                "verdict": 1,
                "file.original_name": 1,
                "score": {"$meta": "vectorSearchScore"}
            }
        }
    ]
    return await db.cases.aggregate(pipeline).to_list(length=limit)

async def search_cases(query: str, filters: dict = None) -> list[dict]:
    db = get_db()
    search_stage = {
        "$search": {
            "index": "default",
            "text": {
                "query": query,
                "path": ["file.original_name", "verdict.family", "tags"],
            }
        }
    }
    pipeline = [search_stage]
    if filters:
        pipeline.append({"$match": filters})
    pipeline.append({"$limit": 20})
    return await db.cases.aggregate(pipeline).to_list(length=20)
