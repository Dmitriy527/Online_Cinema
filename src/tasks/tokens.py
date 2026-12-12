import logging
from datetime import datetime, timezone

from sqlalchemy import delete
from sqlalchemy.orm import Session

from database.models.accounts import (
    ActivationTokenModel,
    PasswordResetTokenModel,
    RefreshTokenModel,
)
from tasks.celery_app import celery_app
from tasks.db import SyncSessionLocal

logger = logging.getLogger(__name__)


def remove_expired_tokens(session: Session) -> dict[str, int]:
    """Чиста логіка без Celery, щоб її легко тестувати."""
    now = datetime.now(timezone.utc)
    deleted = {}
    for name, model in (
        ("activation", ActivationTokenModel),
        ("password_reset", PasswordResetTokenModel),
        ("refresh", RefreshTokenModel),
    ):
        result = session.execute(delete(model).where(model.expires_at < now))
        deleted[name] = result.rowcount
    session.commit()
    return deleted


@celery_app.task(name="tasks.tokens.delete_expired_tokens")
def delete_expired_tokens() -> dict[str, int]:
    with SyncSessionLocal() as session:
        deleted = remove_expired_tokens(session)
    logger.info("Deleted expired tokens: %s", deleted)
    return deleted