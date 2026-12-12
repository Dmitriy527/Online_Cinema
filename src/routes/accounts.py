"""
Account-related routes.

Contains:
- registration, activation and re-sending of the activation token;
- login, logout and access token refresh;
- password change (using the old password) and forgotten-password reset;
- admin operations: token blacklist, group change, manual activation.
"""
from datetime import datetime, timezone
from typing import cast

from fastapi import APIRouter, Depends, status, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, delete
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from config import (
    get_jwt_auth_manager,
    get_settings,
    BaseAppSettings,
    get_accounts_email_notificator
)
from database import (
    get_db,
    accounts_validators,
    UserModel,
    UserGroupModel,
    UserGroupEnum,
    ActivationTokenModel,
    PasswordResetTokenModel,
    RefreshTokenModel,
)
from database.models.accounts import BlackedList
from exceptions import BaseSecurityError
from notifications import EmailSenderInterface
from schemas import (
    UserRegistrationRequestSchema,
    UserRegistrationResponseSchema,
    MessageResponseSchema,
    UserActivationRequestSchema,
    PasswordResetRequestSchema,
    PasswordResetCompleteRequestSchema,
    UserLoginResponseSchema,
    UserLoginRequestSchema,
    TokenRefreshRequestSchema,
    TokenRefreshResponseSchema
)
from schemas.accounts import (
    BlackedListSchema,
    BlackedTokenSchema,
    ResetPasswordForOldSchema,
    UserGroupUpdateSchema,
)
from schemas.user_activity import UserBaseDTO
from security.interfaces import JWTAuthManagerInterface
from user_activity.dependencies import get_user_activity_repository
from user_activity.interfaces import UserActivityRepoInterface

router = APIRouter()

# auto_error=False: we return 401 ourselves (FastAPI would return 403 by default)
bearer_scheme = HTTPBearer(auto_error=False)


# --------------------------------------------------------------------------- #
# Helpers and dependencies
# --------------------------------------------------------------------------- #

def _is_expired(expires_at: datetime) -> bool:
    """
    Check whether a token has expired.

    The DB may return a datetime without timezone info, so a "naive" value
    is treated as UTC to make the comparison safe.
    """
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at < datetime.now(timezone.utc)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
    jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager),
) -> UserModel:
    """
    Dependency: return the current user based on the access token from the
    ``Authorization: Bearer <token>`` header.

    Checks that the token:
    - is provided;
    - is not in the blacklist (e.g. after logout);
    - is valid and not expired;
    - belongs to an existing, activated user.

    Raises:
        HTTPException: 401 if the token is missing, blacklisted, invalid or
            expired; 403 if the account is not activated.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None or not credentials.credentials:
        raise credentials_exception

    raw_token = credentials.credentials

    # A blacklisted token is no longer accepted
    result = await db.execute(
        select(BlackedList).where(BlackedList.token == raw_token)
    )
    if result.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your token is in the blacklist.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = jwt_manager.decode_access_token(raw_token)
    except BaseSecurityError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        ) from e

    user_id = payload.get("user_id")
    if user_id is None:
        raise credentials_exception

    result = await db.execute(select(UserModel).where(UserModel.id == user_id))
    user = result.scalars().first()
    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated.",
        )

    return user


async def require_admin(
    db: AsyncSession = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
) -> UserModel:
    """
    Dependency: allow only users that belong to the ADMIN group.

    Raises:
        HTTPException: 500 if the ADMIN group is missing in the DB (groups
            were not seeded); 403 if the current user is not an admin.
    """
    admin_group = await db.scalar(
        select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.ADMIN)
    )
    if not admin_group:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ADMIN group not found."
        )
    if current_user.group_id != admin_group.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required."
        )
    return current_user


# --------------------------------------------------------------------------- #
# Admin endpoints
# --------------------------------------------------------------------------- #

@router.get(
    "/get_tokens_from_blacklist/",
    response_model=BlackedListSchema,
    summary="Get blacklisted tokens (admin)",
    description=(
        "Return all tokens stored in the blacklist. "
        "Requires the ADMIN group; an empty blacklist returns an empty list."
    ),
    status_code=status.HTTP_200_OK,
)
async def get_tokens_from_blacklist(
        db: AsyncSession = Depends(get_db),
        _admin: UserModel = Depends(require_admin),
) -> BlackedListSchema:
    """
    Return all tokens from the blacklist. Admins only.

    An empty blacklist is not an error, so an empty list is returned.
    """
    result = await db.execute(select(BlackedList.token))
    return BlackedListSchema(our_black_list=list(result.scalars().all()))


@router.post(
    "/put_token_in_blacklist/",
    response_model=MessageResponseSchema,
    summary="Add token to blacklist (admin)",
    description=(
        "Add a token to the blacklist so it can no longer be used. "
        "Requires the ADMIN group; adding an already blacklisted token changes nothing."
    ),
    status_code=status.HTTP_201_CREATED,
)
async def put_token_in_blacklist(
        request: BlackedTokenSchema,
        db: AsyncSession = Depends(get_db),
        _admin: UserModel = Depends(require_admin),
) -> MessageResponseSchema:
    """
    Add a token to the blacklist. Admins only.

    If the token is already blacklisted, nothing changes (idempotent).
    """
    exists = await db.scalar(
        select(BlackedList).where(BlackedList.token == request.token)
    )
    if exists:
        return MessageResponseSchema(message="Token is already in the blacklist.")

    try:
        db.add(BlackedList(token=request.token))
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while adding the token to the blacklist."
        ) from e

    return MessageResponseSchema(message="Token has been added to the blacklist.")


@router.post(
    "/delete_token_from_blacklist/",
    response_model=MessageResponseSchema,
    summary="Remove token from blacklist (admin)",
    description=(
        "Remove a token from the blacklist. Requires the ADMIN group; "
        "returns 404 if the token is not blacklisted."
    ),
    status_code=status.HTTP_200_OK,
)
async def delete_token_from_blacklist(
        request: BlackedTokenSchema,
        db: AsyncSession = Depends(get_db),
        _admin: UserModel = Depends(require_admin),
) -> MessageResponseSchema:
    """
    Remove a token from the blacklist. Admins only.

    Raises:
        HTTPException: 404 if the token is not in the blacklist.
    """
    black_token = await db.scalar(
        select(BlackedList).where(BlackedList.token == request.token)
    )
    if not black_token:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="This token does not exist in the blacklist."
        )

    try:
        await db.delete(black_token)
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while removing the token from the blacklist."
        ) from e

    return MessageResponseSchema(message="Token has been deleted from the blacklist.")


@router.post(
    "/group_and_acctivate/",
    response_model=MessageResponseSchema,
    summary="Change user group and activate account (admin)",
    description=(
        "Change the group of the user with the given email and set the account "
        "activation status manually. Requires the ADMIN group."
    ),
    status_code=status.HTTP_200_OK,
)
async def group_and_acctivate(
        request: UserGroupUpdateSchema,
        db: AsyncSession = Depends(get_db),
        _admin: UserModel = Depends(require_admin),
) -> MessageResponseSchema:
    """
    Change a user's group and manually activate/deactivate the account.
    Admins only.

    The group is taken from the request body (``group``). When the account is
    activated manually, its now-unneeded activation token is removed.

    Raises:
        HTTPException: 404 if the user or the requested group is not found.
    """
    user = await db.scalar(select(UserModel).where(UserModel.email == request.email))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )

    target_group = await db.scalar(
        select(UserGroupModel).where(UserGroupModel.name == request.group)
    )
    if not target_group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested user group not found."
        )

    try:
        user.group_id = target_group.id
        user.is_active = request.is_active
        if request.is_active:
            # Manual activation makes the activation token redundant
            await db.execute(
                delete(ActivationTokenModel).where(ActivationTokenModel.user_id == user.id)
            )
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while updating the user."
        ) from e

    return MessageResponseSchema(message="User group and activation status updated.")


# --------------------------------------------------------------------------- #
# Registration and activation
# --------------------------------------------------------------------------- #

@router.post(
    "/register/",
    response_model=UserRegistrationResponseSchema,
    summary="User Registration",
    description="Register a new user with an email and password.",
    status_code=status.HTTP_201_CREATED
)
async def register_user(
        user_data: UserRegistrationRequestSchema,
        db: AsyncSession = Depends(get_db),
        email_sender: EmailSenderInterface = Depends(get_accounts_email_notificator)
) -> UserRegistrationResponseSchema:
    """
    Register a user (always in the USER group) and send an activation email.

    If the user exists but has not activated the account, registering again
    issues a new activation token when the previous one has expired
    (this is how the activation token is "re-sent").

    Raises:
        HTTPException: 400 if the user is already activated;
            500 if the USER group is missing or on a DB error.
    """
    existing_user = await db.scalar(
        select(UserModel).where(UserModel.email == user_data.email)
    )
    if existing_user and existing_user.is_active is True:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User is already activated."
        )

    user_group = await db.scalar(
        select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.USER)
    )
    if not user_group:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Default user group not found."
        )

    try:
        if not existing_user:
            # New user: create the account and an activation token
            new_user = UserModel.create(
                email=str(user_data.email),
                raw_password=user_data.password,
                group_id=user_group.id,
            )
            db.add(new_user)
            await db.flush()  # needed to get new_user.id for the token
            activation_token = ActivationTokenModel(user_id=new_user.id)
            db.add(activation_token)
        else:
            # Not yet activated: reuse the token or issue a new one
            new_user = existing_user
            activation_token = await db.scalar(
                select(ActivationTokenModel).where(
                    ActivationTokenModel.user_id == new_user.id
                )
            )
            if activation_token is None:
                activation_token = ActivationTokenModel(user_id=new_user.id)
                db.add(activation_token)
            elif _is_expired(activation_token.expires_at):
                await db.execute(
                    delete(ActivationTokenModel).where(
                        ActivationTokenModel.id == activation_token.id
                    )
                )
                activation_token = ActivationTokenModel(user_id=new_user.id)
                db.add(activation_token)

        await db.commit()
        await db.refresh(new_user)
        await db.refresh(activation_token)
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during user creation."
        ) from e

    # Send the email only after the data has been saved successfully
    activation_link = "http://127.0.0.1/accounts/activate/"
    await email_sender.send_activation_email(new_user.email, activation_link)

    return UserRegistrationResponseSchema(
        id=new_user.id,
        email=new_user.email,
        token=activation_token.token,
    )


@router.post(
    "/activate/",
    response_model=MessageResponseSchema,
    summary="Activate User Account",
    description="Activate a user's account using their email and activation token.",
    status_code=status.HTTP_200_OK
)
async def activate_account(
        activation_data: UserActivationRequestSchema,
        db: AsyncSession = Depends(get_db),
        email_sender: EmailSenderInterface = Depends(get_accounts_email_notificator)
) -> MessageResponseSchema:
    """
    Activate an account by email and activation token, delete the used token
    and send a confirmation email.

    Raises:
        HTTPException: 400 if the token is invalid/expired or the account
            is already active.
    """
    stmt = (
        select(ActivationTokenModel)
        .options(joinedload(ActivationTokenModel.user))
        .join(UserModel)
        .where(
            UserModel.email == activation_data.email,
            ActivationTokenModel.token == activation_data.token
        )
    )
    result = await db.execute(stmt)
    token_record = result.scalars().first()

    if not token_record or _is_expired(cast(datetime, token_record.expires_at)):
        # An expired token is useless, so remove it
        if token_record:
            await db.delete(token_record)
            await db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired activation token."
        )

    user = token_record.user
    if user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User account is already active."
        )

    user.is_active = True
    await db.delete(token_record)
    await db.commit()

    login_link = "http://127.0.0.1/accounts/login/"
    await email_sender.send_activation_complete_email(
        str(activation_data.email),
        login_link
    )

    return MessageResponseSchema(message="User account activated successfully.")


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #

@router.post(
    "/reset-for-old-password/",
    response_model=MessageResponseSchema,
    summary="Change password using the old one",
    description=(
        "Change the password of the authenticated user. The old password must be correct, "
        "and the new password must be strong and entered twice identically."
    ),
    status_code=status.HTTP_200_OK
)
async def reset_for_old_password(
        passwords: ResetPasswordForOldSchema,
        db: AsyncSession = Depends(get_db),
        user: UserModel = Depends(get_current_user),
) -> MessageResponseSchema:
    """
    Change the password of the authenticated user who remembers the old one.

    The new password must be strong enough and match its confirmation.

    Raises:
        HTTPException: 401 if the old password is wrong; 400 if the passwords
            do not match or the new one is too weak; 500 on a DB error.
    """
    if not user.verify_password(passwords.old_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid old password.",
        )

    if passwords.new_password != passwords.new_password2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password mismatch."
        )

    # Password strength check (this request schema has no validator for it)
    try:
        accounts_validators.validate_password_strength(passwords.new_password)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        ) from e

    try:
        user.password = passwords.new_password
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while resetting the password."
        ) from e

    return MessageResponseSchema(message="Your password has been reset.")


@router.post(
    "/password-reset/request/",
    response_model=MessageResponseSchema,
    summary="Request Password Reset Token",
    description=(
            "Allows a user to request a password reset token. If the user exists and is active, "
            "a new token will be generated and any existing tokens will be invalidated."
    ),
    status_code=status.HTTP_200_OK,
)
async def request_password_reset_token(
        data: PasswordResetRequestSchema,
        db: AsyncSession = Depends(get_db),
        email_sender: EmailSenderInterface = Depends(get_accounts_email_notificator),
) -> MessageResponseSchema:
    """
    Create a password reset token and email it to the user.

    This endpoint is public: a user who forgot the password cannot be
    authenticated. The response is the same for existing and non-existing
    emails, so it does not reveal who is registered.

    TODO: the token in the response text is for debugging/tests only and
    must be removed in production.
    """
    user = await db.scalar(select(UserModel).filter_by(email=data.email))

    if not user or not user.is_active:
        return MessageResponseSchema(
            message="If you are registered, you will receive an email with instructions."
        )

    # Invalidate all previous tokens of this user
    await db.execute(
        delete(PasswordResetTokenModel).where(PasswordResetTokenModel.user_id == user.id)
    )

    reset_token = PasswordResetTokenModel(user_id=cast(int, user.id))
    db.add(reset_token)
    await db.commit()

    password_reset_complete_link = "http://127.0.0.1/accounts/password-reset-complete/"
    await email_sender.send_password_reset_email(
        str(data.email),
        password_reset_complete_link
    )

    return MessageResponseSchema(
        message=f"If you are registered, you will receive an email with instructions. {reset_token.token}"
    )


@router.post(
    "/reset-password/complete/",
    response_model=MessageResponseSchema,
    summary="Reset User Password",
    description="Reset a user's password if a valid token is provided.",
    status_code=status.HTTP_200_OK
)
async def reset_password(
        data: PasswordResetCompleteRequestSchema,
        db: AsyncSession = Depends(get_db),
        email_sender: EmailSenderInterface = Depends(get_accounts_email_notificator)
) -> MessageResponseSchema:
    """
    Set a new password using the token from the email (no old password needed).

    The endpoint is public, no authentication required. All token errors
    return the same message so an attacker cannot tell what exactly is wrong.

    Raises:
        HTTPException: 400 if the email/token is invalid or the token has
            expired; 500 on a DB error.
    """
    invalid_exc = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Invalid email or token."
    )

    user = await db.scalar(select(UserModel).filter_by(email=data.email))
    if not user or not user.is_active:
        raise invalid_exc

    token_record = await db.scalar(
        select(PasswordResetTokenModel).filter_by(user_id=user.id)
    )

    # Token mismatch: delete the existing one (protection against guessing)
    if not token_record or token_record.token != data.token:
        if token_record:
            await db.delete(token_record)
            await db.commit()
        raise invalid_exc

    # Token expired: delete it and refuse
    if _is_expired(cast(datetime, token_record.expires_at)):
        await db.delete(token_record)
        await db.commit()
        raise invalid_exc

    try:
        user.password = data.password
        await db.delete(token_record)  # the token is single-use
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while resetting the password."
        ) from e

    login_link = "http://127.0.0.1/accounts/login/"
    await email_sender.send_password_reset_complete_email(
        str(data.email),
        login_link
    )

    return MessageResponseSchema(message="Password reset successfully.")


# --------------------------------------------------------------------------- #
# Login, logout, token refresh
# --------------------------------------------------------------------------- #

@router.post(
    "/login/",
    response_model=UserLoginResponseSchema,
    summary="User Login",
    description="Authenticate a user and return access and refresh tokens.",
    status_code=status.HTTP_201_CREATED,
)
async def login_user(
        login_data: UserLoginRequestSchema,
        db: AsyncSession = Depends(get_db),
        settings: BaseAppSettings = Depends(get_settings),
        jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager),
        activity_repo: UserActivityRepoInterface = Depends(get_user_activity_repository),
) -> UserLoginResponseSchema:
    """
    Authenticate a user and issue a pair of JWT tokens (access and refresh).

    The refresh token is stored in the DB so it can be revoked on logout.
    The user activity record is created only after a successful save.

    Raises:
        HTTPException: 401 for a wrong email or password; 403 if the account
            is not activated; 500 on a DB error.
    """
    user = await db.scalar(select(UserModel).filter_by(email=login_data.email))

    # Same message for "no such user" and "wrong password"
    if not user or not user.verify_password(login_data.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated.",
        )

    jwt_refresh_token = jwt_manager.create_refresh_token({"user_id": user.id})

    try:
        refresh_token = RefreshTokenModel.create(
            user_id=user.id,
            days_valid=settings.LOGIN_TIME_DAYS,
            token=jwt_refresh_token
        )
        db.add(refresh_token)
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the request.",
        ) from e

    # Record the activity (MongoDB) only after a successful login
    await activity_repo.create_user_activity(UserBaseDTO.model_validate(user))

    jwt_access_token = jwt_manager.create_access_token({"user_id": user.id})
    return UserLoginResponseSchema(
        access_token=jwt_access_token,
        refresh_token=jwt_refresh_token,
    )


@router.post(
    "/logout/",
    response_model=MessageResponseSchema,
    summary="User Logout",
    description=(
        "Log out the current user: the access token is added to the blacklist "
        "and all refresh tokens of the user are deleted."
    ),
    status_code=status.HTTP_200_OK
)
async def logout_user(
        credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
        db: AsyncSession = Depends(get_db),
        current_user: UserModel = Depends(get_current_user),
) -> MessageResponseSchema:
    """
    Log out: blacklist the current access token and delete the user's
    refresh tokens.

    After this neither the access token nor the refresh token can be used.
    """
    raw_token = credentials.credentials

    # Do not duplicate the token in the blacklist on repeated calls
    exists = await db.scalar(
        select(BlackedList).where(BlackedList.token == raw_token)
    )
    if not exists:
        db.add(BlackedList(token=raw_token))

    # Revoke refresh tokens so a new access token cannot be obtained
    await db.execute(
        delete(RefreshTokenModel).where(RefreshTokenModel.user_id == current_user.id)
    )

    try:
        await db.commit()
    except SQLAlchemyError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the request.",
        ) from e

    return MessageResponseSchema(message="Logged out successfully.")


@router.post(
    "/refresh/",
    response_model=TokenRefreshResponseSchema,
    summary="Refresh Access Token",
    description="Refresh the access token using a valid refresh token.",
    status_code=status.HTTP_200_OK
)
async def refresh_access_token(
        token_data: TokenRefreshRequestSchema,
        db: AsyncSession = Depends(get_db),
        jwt_manager: JWTAuthManagerInterface = Depends(get_jwt_auth_manager),
) -> TokenRefreshResponseSchema:
    """
    Issue a new access token for a valid refresh token.

    The refresh token must be correctly signed, not expired and present in
    the DB (after logout it is no longer there).

    Raises:
        HTTPException: 400 if the token is invalid/expired; 401 if it is not
            in the DB (revoked); 404 if the user is not found; 403 if the
            account is deactivated.
    """
    try:
        decoded_token = jwt_manager.decode_refresh_token(token_data.refresh_token)
        user_id = decoded_token.get("user_id")
    except BaseSecurityError as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(error),
        ) from error

    # The token must exist in the DB, otherwise it was revoked (logout)
    refresh_token_record = await db.scalar(
        select(RefreshTokenModel).filter_by(token=token_data.refresh_token)
    )
    if not refresh_token_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token not found.",
        )

    user = await db.scalar(select(UserModel).filter_by(id=user_id))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated.",
        )

    new_access_token = jwt_manager.create_access_token({"user_id": user_id})

    return TokenRefreshResponseSchema(access_token=new_access_token)
