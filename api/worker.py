import os
import asyncio
import logging
from dotenv import load_dotenv

load_dotenv()

from celery import Celery

logger = logging.getLogger(__name__)

redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery(
    "sentinelhive",
    broker=redis_url,
    backend=redis_url,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=2,
    task_routes={
        "api.worker.run_analysis_task": {"queue": "analysis"},
    },
    task_default_queue="default",
)


@celery_app.task(name="api.worker.run_analysis_task", bind=True, max_retries=2,
                 time_limit=900, soft_time_limit=720)
def run_analysis_task(self, case_id: str, sample_path: str):
    logger.info(f"Starting analysis task for case {case_id}")
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            from api.services.pipeline import run_analysis_pipeline
            loop.run_until_complete(run_analysis_pipeline(case_id, sample_path))
        finally:
            loop.close()
        logger.info(f"Analysis task completed for case {case_id}")
    except Exception as exc:
        logger.error(f"Analysis task failed for {case_id}: {exc}")
        raise self.retry(exc=exc, countdown=30)
