"""
Create (or promote) the first administrator account.

Public registration always creates users in the USER group, so the first
ADMIN has to be created from the command line. Run it inside the web container:

    python -m database.create_admin

Credentials are read from the ADMIN_EMAIL and ADMIN_PASSWORD environment
variables. The script is idempotent: running it again does not create
duplicates, it only makes sure the account is an active admin.
"""
import asyncio
import os

from sqlalchemy import select

from database import get_db_contextmanager, UserModel, UserGroupModel, UserGroupEnum, ActivationTokenModel


async def create_admin(email: str, password: str) -> None:
    """
    Create an active ADMIN user, or promote an existing user to ADMIN.

    Args:
        email: Email address of the administrator.
        password: Raw password; it is hashed by ``UserModel.create``.

    Raises:
        RuntimeError: If the ADMIN group does not exist yet (the user groups
            must be seeded first).
    """
    async with get_db_contextmanager() as db:
        # The ADMIN group must already exist (it is created by the groups seed)
        group = await db.scalar(
            select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.ADMIN)
        )
        if not group:
            raise RuntimeError("ADMIN group not found. Seed the user groups first.")

        existing = await db.scalar(select(UserModel).where(UserModel.email == email))
        if existing:
            # The user already exists: promote it and make sure it is active
            user = existing
            user.group_id = group.id
            user.is_active = True
        else:
            # New user: created already active, so no activation email is needed
            user = UserModel.create(email=email, raw_password=password, group_id=group.id)
            user.is_active = True
            db.add(user)

        await db.commit()
        await db.refresh(user)

        # Make sure the admin has an activation token record, creating one only
        # if it is missing (avoids duplicates on repeated runs)
        existing_token = await db.scalar(
            select(ActivationTokenModel).where(ActivationTokenModel.user_id == user.id)
        )
        if not existing_token:
            activation_token = ActivationTokenModel(user_id=user.id)
            db.add(activation_token)
            await db.commit()
            await db.refresh(activation_token)


if __name__ == "__main__":
    # Entry point for `python -m database.create_admin`
    asyncio.run(
        create_admin(os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"])
    )
