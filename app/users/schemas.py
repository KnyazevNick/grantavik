from typing import Annotated
from pydantic import BaseModel, Field, ConfigDict, StringConstraints



class UserLogin(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    username: str = Field(min_length=3)
    password: Annotated[
        str,
        StringConstraints(strip_whitespace=False),
    ] = Field(min_length=3)


class UserCreated(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    id: int
    username: str = Field(min_length=3)
    temporary_password: Annotated[
        str,
        StringConstraints(strip_whitespace=False),
    ] = Field(min_length=3)


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    username: str = Field(min_length=3)
    role_name: str


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str


class CurrentUserRead(BaseModel):
    id: int
    username: str
    roles:list[str]

class RoleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str


class TokenRead(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ChangeTemporaryPasswordRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(min_length=3)

    temporary_password: Annotated[
        str,
        StringConstraints(strip_whitespace=False),
    ] = Field(min_length=3)

    new_password: Annotated[
        str,
        StringConstraints(strip_whitespace=False),
    ] = Field(min_length=3)


class ResourceCreate(BaseModel):
    resource_name: str

    owner_id: int

class ChangeResourceOwner(BaseModel):
    resource_id: int

    new_owner_id: int

class SetOwnerRequest(BaseModel):
    new_owner_id: int

class AccessRequestCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    resource_id: int

    reason: str = Field(min_length=10)

    duration_days: int = Field(default=90, gt=0, le=365)


class AccessRequestCreateForSmb(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    user_id: int

    resource_id: int

    reason: str = Field(min_length=10)

    duration_days: int = Field(default=90, gt=0, le=365)


class DecisionReason(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    reason: str = Field(min_length=10)


class SetManagerRequest(BaseModel):
    manager_id: int


class AccessRequestCreated(BaseModel):
    id: int
