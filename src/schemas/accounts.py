from typing import List

from pydantic import BaseModel, EmailStr, field_validator

from database import accounts_validators, UserGroupEnum


class BlackedListSchema(BaseModel):
    our_black_list: List[str]


class BaseEmailPasswordSchema(BaseModel):
    email: EmailStr
    password: str

    model_config = {
        "from_attributes": True
    }

    @field_validator("email")
    @classmethod
    def validate_email(cls, value):
        return value.lower()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value):
        return accounts_validators.validate_password_strength(value)


class UserRegistrationRequestSchema(BaseEmailPasswordSchema):
    pass


class PasswordResetRequestSchema(BaseModel):
    email: EmailStr


class PasswordResetCompleteRequestSchema(BaseEmailPasswordSchema):
    token: str


class UserLoginRequestSchema(BaseEmailPasswordSchema):
    pass


class UserLoginResponseSchema(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class UserRegistrationResponseSchema(BaseModel):
    id: int
    email: EmailStr
    token: str

    model_config = {
        "from_attributes": True
    }


class UserActivationRequestSchema(BaseModel):
    email: EmailStr
    token: str


class MessageResponseSchema(BaseModel):
    message: str


class TokenRefreshRequestSchema(BaseModel):
    refresh_token: str


class TokenRefreshResponseSchema(BaseModel):
    access_token: str
    token_type: str = "bearer"



class ResetPasswordForOldSchema(BaseModel):
    """Password change using the old password (the new one is entered twice)."""
    old_password: str
    new_password: str
    new_password2: str


class UserGroupUpdateSchema(PasswordResetRequestSchema):
    """Change a user's group and (optionally) activate the account manually."""
    group: UserGroupEnum
    is_active: bool = True


class BlackedTokenSchema(BaseModel):
    """Request body for adding/removing a token to/from the blacklist."""
    token: str
