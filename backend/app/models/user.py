from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, EmailStr, Field


class UserBase(BaseModel):
    email: EmailStr
    full_name: Optional[str] = None
    roles: List[str] = Field(default_factory=lambda: ["user"])
    is_active: bool = True
    organization_id: str = Field(default="default_org")


class UserCreate(BaseModel):
    email: EmailStr
    password: str
    full_name: Optional[str] = None


class UserResponse(BaseModel):
    user_id: str
    email: EmailStr
    full_name: Optional[str] = None
    roles: List[str]
    is_active: bool
    organization_id: str


class UserInDB(UserBase):
    user_id: str
    hashed_password: str
    created_at: datetime
    updated_at: Optional[datetime] = None


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TokenPayload(BaseModel):
    sub: str
    email: EmailStr
    roles: List[str]
    organization_id: str
    exp: int
