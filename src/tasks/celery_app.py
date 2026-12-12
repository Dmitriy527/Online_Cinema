import os

from celery import Celery
from celery.schedules import crontab

celery_app = Celery(
    "theater",
    broker=os.getenv("CELERY_BROKER_URL", "redis://redis:6379/0"),
    backend=os.getenv("CELERY_RESULT_BACKEND", "redis://redis:6379/0"),
    include=["tasks.tokens"],
)

celery_app.conf.update(
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        "delete-expired-tokens-every-hour": {
            "task": "tasks.tokens.delete_expired_tokens",
            "schedule": crontab(minute=1),
        },
    },
)