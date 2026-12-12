from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from database.models.base import Base
from database.models.accounts import ActivationTokenModel, UserModel, UserGroupModel
from tasks.tokens import remove_expired_tokens


def test_remove_expired_activation_tokens():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        group = UserGroupModel(name="user")
        session.add(group)
        session.flush()

        user1 = UserModel.create(email="a@test.com", raw_password="StrongPass1!", group_id=group.id)
        user2 = UserModel.create(email="b@test.com", raw_password="StrongPass1!", group_id=group.id)
        session.add_all([user1, user2])
        session.flush()

        now = datetime.now(timezone.utc)
        session.add_all([
            ActivationTokenModel(user_id=user1.id, expires_at=now - timedelta(hours=1)),
            ActivationTokenModel(user_id=user2.id, expires_at=now + timedelta(hours=1)),
        ])
        session.commit()

        deleted = remove_expired_tokens(session)

        assert deleted["activation"] == 1
        assert len(session.scalars(select(ActivationTokenModel)).all()) == 1