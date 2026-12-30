"""用户账号资源 DTO。"""

from typing import Literal, Optional
from pydantic import BaseModel, Field

UserRole = Literal["admin", "customer"]


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: Optional[str] = None
    display_name: str = Field(..., min_length=1)
    email: str = ""
    department: str = ""
    role: UserRole = "customer"
    enabled: bool = True


class UserUpdateRequest(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    department: Optional[str] = None
    role: Optional[UserRole] = None
    enabled: Optional[bool] = None
    password: Optional[str] = None


class UserResponse(BaseModel):
    id: str
    username: str
    display_name: str
    email: str
    department: str
    role: UserRole
    enabled: bool
    last_login_at: str
    created_at: str
