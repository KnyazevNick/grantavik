import secrets

from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.users.schemas import (
    UserRead, UserLogin, CreateUserRequest, UserCreated,
    TokenRead, ChangeTemporaryPasswordRequest, ResourceCreate,
    AccessRequestCreate, AccessRequestCreated,
    SetManagerRequest,
    SetOwnerRequest, ChangeResourceOwner, DecisionReason,
    CurrentUserRead,
)

from app.users.services import (
    get_user_by_id, get_user_by_username, get_user_role_names,
    check_user,
    can_create_user_with_role, create_user_with_role,
    change_temporary_password, get_role_by_name, assign_role,
    create_resource, user_itadmin_or_gh_check, get_resources,
    create_request_for_myself, create_request_for_smb,
    get_recipient_requests, get_requester_requests,
    set_user_manager, approve_by_manager,
    change_resource_owner, approve_by_resource_owner,
    confirm_access_granted, get_request_decisions,
    get_pending_requests,
    reject_by_manager, reject_by_resource_owner,
    reject_by_it_admin, get_accesses_for_user,
    confirm_access_revoked, get_revocable_accesses,
    get_subordinates_for_manager, get_managers
)

from app.users.services import (UsernameAlreadyTakenError, PasswordChangeRequiredError,
                                RoleAlreadyAssignedError, ResourceAlreadyExistsError,
                                IncorrectUserIDError, ResourceNotFoundError,
                                TemporaryAndNewPasswordsAreSameError, TemporaryPasswordExpiredError,
                                InvalidManagerError, ManagerCanNotHaveManagerError,
                                RequestNotFoundError, InvalidRequestStatusError,
                                CanNotApproveAnothersRequestError, InvalidResourceOwnerError,
                                InvalidITAdminError, NotEnoughRightsError,
                                AccessGrantNotFoundError, InvalidReasonError,
                                AccessAlreadyRevokedError, AccessRequestCreateForSmb,
                                RequesterAndRecipientSameError
                                )
from app.users.token import create_access_token, decode_access_token



grantavik = FastAPI(title="Grantavik")
bearer = HTTPBearer(auto_error=False)



@grantavik.get('/health')
def health():
    return {"status": "ok"}


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> UserRead:
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
            )

    token = credentials.credentials
    user_id = decode_access_token(token)

    if user_id is None:
        raise HTTPException(
            status_code=401,
            detail="could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
            )

    user = get_user_by_id(user_id)

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
            )

    return user


@grantavik.get('/auth/me')
def get_my_profile(user: UserRead = Depends(get_current_user)) -> CurrentUserRead:
    user_roles = get_user_role_names(user.id)

    return CurrentUserRead(id=user.id, username=user.username, roles=user_roles)


@grantavik.get('/user/getuserbyid')
def find_user_by_id(user_id: int):
    result = get_user_by_id(user_id)
    if result is None:
        raise HTTPException(status_code=404, detail="user not found")
    return result


@grantavik.get('/user/getuserbyusername')
def find_user_by_username(username: str):
    result = get_user_by_username(username)
    if result is None:
        raise HTTPException(status_code=404, detail="user not found")
    return result


@grantavik.post('/users', status_code=201)
def create_user_db(
    user: CreateUserRequest,
    creator: UserRead = Depends(get_current_user),
) -> UserCreated:
    creator_roles = get_user_role_names(creator.id)
    can_create = can_create_user_with_role(creator_roles, user.role_name)
    if not can_create:
        raise HTTPException(
            status_code=403,
            detail="not allowed to create a user with this role",
        )
    temporary_password = secrets.token_urlsafe(12)
    try:
        created_user = create_user_with_role(
            username=user.username,
            password=temporary_password,
            role_name=user.role_name,
        )
    except UsernameAlreadyTakenError as error:
        raise HTTPException(
            status_code=409,
            detail="username is already taken",
        ) from error

    return UserCreated(
        id=created_user.id,
        username=created_user.username,
        temporary_password=temporary_password,
    )


@grantavik.post('/auth/login')
def login(user: UserLogin) -> TokenRead:
    try:
        checked_user = check_user(user)
    except PasswordChangeRequiredError as error:
        raise HTTPException(status_code=403, detail="password change required") from error

    if checked_user is None:
        raise HTTPException(status_code=401, detail="invalid username or password")

    return TokenRead(access_token=create_access_token(checked_user.id))


@grantavik.post('/auth/change-temporary-password', status_code=204)
def auth_change_temp_pass(data: ChangeTemporaryPasswordRequest) -> None:
    try:
        change = change_temporary_password(data)
    except TemporaryAndNewPasswordsAreSameError as error:
        raise HTTPException(
            status_code=400,
            detail="new password must differ from temporary password"
            ) from error
    except TemporaryPasswordExpiredError as error:
        raise HTTPException(status_code=401) from error
    else:
        if change is False:
            raise HTTPException(status_code=401)


@grantavik.post('/users/{username}/roles/assign/{new_role}', status_code=204)
def add_role_to_user(
    username: str,
    new_role: str,
    current_user: UserRead = Depends(get_current_user),
) -> None:
    current_user_roles = get_user_role_names(current_user.id)
    can_add_role = can_create_user_with_role(current_user_roles, new_role)
    if can_add_role is False:
        raise HTTPException(status_code=403)

    user = get_user_by_username(username)
    if user is None:
        raise HTTPException(status_code=404)

    user_roles = get_user_role_names(user.id)
    for user_role in user_roles:
        if user_role == new_role:
            raise HTTPException(status_code=409, detail="user already have this role")

    role = get_role_by_name(new_role)
    if role is None:
        raise HTTPException(status_code=404)

    try:
        assign_role(user.id, role.id)
    except RoleAlreadyAssignedError as error:
        raise HTTPException(
            status_code=409,
            detail="user already have this role",
        ) from error
@grantavik.get('/resources')
def show_all_resources(current_user: UserRead = Depends(get_current_user)) -> list:  #pylint: disable=unused-argument
    return get_resources()


@grantavik.post('/resources', status_code=204)
def add_resource_to_db(
    resource_request: ResourceCreate,
    current_user: UserRead = Depends(get_current_user)
) -> None:
    current_user_roles = get_user_role_names(current_user.id)
    can_create = user_itadmin_or_gh_check(current_user_roles)
    if can_create is False:
        raise HTTPException(
            status_code=403,
            detail="only IT Admin or Global Head can create resources"
        )
    try:
        create_resource(resource_request)
    except ResourceAlreadyExistsError as error:
        raise HTTPException(status_code=409, detail="resource already exists") from error
    except IncorrectUserIDError as error:
        raise HTTPException(status_code=404, detail="resource owner has incorrect ID") from error


@grantavik.post('/access/request/myself', status_code=201, response_model=AccessRequestCreated)
def create_access_request(
    request: AccessRequestCreate,
    creator: UserRead = Depends(get_current_user)
):
    try:
        new_request_id = create_request_for_myself(request, creator.id)
    except ResourceNotFoundError as error:
        raise HTTPException(status_code=404, detail="resource not found") from error
    except InvalidManagerError as error:
        raise HTTPException(status_code=409, detail="you don't have manager") from error

    return {"id": new_request_id}


@grantavik.post('/access/request', status_code=201, response_model=AccessRequestCreated)
def create_access_request_for_smb(
    request: AccessRequestCreateForSmb,
    creator: UserRead = Depends(get_current_user)
):
    try:
        new_request_id = create_request_for_smb(request, creator.id)

    except NotEnoughRightsError as error:
        raise HTTPException(
            status_code=403,
            detail="you must be users manager to create request"
            ) from error

    except RequesterAndRecipientSameError as error:
        raise HTTPException(
            status_code=400,
            detail="can't create request for yourself, try another way"
        ) from error

    except ResourceNotFoundError as error:
        raise HTTPException(status_code=404, detail="resource not found") from error

    except IncorrectUserIDError as error:
        raise HTTPException(status_code=404, detail="user not found") from error

    except InvalidManagerError as error:
        raise HTTPException(status_code=403, detail="you are not users manager") from error

    return {"id": new_request_id}


@grantavik.get('/access/request')
def get_users_requests(user: UserRead = Depends(get_current_user)):
    requests_recipient = get_recipient_requests(user.id)
    requests_requester = get_requester_requests(user.id)
    return {"recipient": requests_recipient, "requester": requests_requester}


@grantavik.get('/users/managers')
def get_all_managers(user: UserRead = Depends(get_current_user)) -> list[UserRead]:
    try:
        return get_managers(user.id)

    except NotEnoughRightsError as error:
        raise HTTPException(
            status_code=403,
            detail="you don't have it_admin or global_head role"
        ) from error


@grantavik.patch('/users/{user_id}/manager', status_code=204)
def assign_manager_to_user(
    user_id: int,
    data: SetManagerRequest,
    current_user: UserRead = Depends(get_current_user)
)-> None:
    can_assign = user_itadmin_or_gh_check(roles=get_user_role_names(current_user.id))
    if can_assign is False:
        raise HTTPException(
            status_code=403,
            detail="you must be it_admin or global head to do this"
            )
    try:
        set_user_manager(user_id, data.manager_id)
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail="a user can not be their own manager"
            ) from error
    except IncorrectUserIDError as error:
        raise HTTPException(
            status_code=404,
            detail="incorrent user or manager id"
            ) from error
    except InvalidManagerError as error:
        raise HTTPException(
            status_code=400,
            detail=f"a user with id {data.manager_id} doesn't have manager role"
            ) from error
    except ManagerCanNotHaveManagerError as error:
        raise HTTPException(
            status_code=400,
            detail="manager can not have manager"
        ) from error


@grantavik.get('/users/me/subordinates')
def get_my_subordinates(user: UserRead = Depends(get_current_user)) -> list[UserRead]:
    try:
        return get_subordinates_for_manager(user.id)

    except NotEnoughRightsError as error:
        raise HTTPException(status_code=403, detail="manager role required") from error


@grantavik.post('/access/request/{request_id}/approve/manager', status_code=204)
def approve_request_by_manager(
    request_id: int,
    reason: DecisionReason,
    user: UserRead = Depends(get_current_user)
) -> None:
    try:
        approve_by_manager(request_id, user.id, reason.reason)
    except InvalidManagerError as error:
        raise HTTPException(
            status_code=403,
            detail="you are not manager"
            ) from error

    except RequestNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail="request not found"
            ) from error

    except CanNotApproveAnothersRequestError as error:
        raise HTTPException(
            status_code=403,
            detail="can not approve another's request"
            ) from error

    except InvalidRequestStatusError as error:
        raise HTTPException(
            status_code=409,
            detail="request doesn't need managers approval"
            ) from error


@grantavik.post('/access/request/{request_id}/reject/manager', status_code=204)
def reject_request_by_manager(
    request_id: int,
    reason: DecisionReason,
    user: UserRead = Depends(get_current_user)
) -> None:
    try:
        reject_by_manager(request_id, user.id, reason.reason)
    except InvalidManagerError as error:
        raise HTTPException(
            status_code=403,
            detail="you are not manager"
            ) from error

    except RequestNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail="request not found"
            ) from error

    except CanNotApproveAnothersRequestError as error:
        raise HTTPException(
            status_code=403,
            detail="can not reject another's request"
            ) from error

    except InvalidRequestStatusError as error:
        raise HTTPException(
            status_code=409,
            detail="request doesn't need managers decision"
            ) from error


@grantavik.patch('/access/request/{request_id}/approve/resource_owner', status_code=204)
def approve_request_by_resource_owner(
    request_id: int,
    reason: DecisionReason,
    user: UserRead = Depends(get_current_user)
) -> None:
    try:
        approve_by_resource_owner(request_id, user.id, reason.reason)
    except InvalidResourceOwnerError as error:
        raise HTTPException(
            status_code=403,
            detail="you are not resource owner"
            ) from error

    except RequestNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail="request not found"
            ) from error

    except CanNotApproveAnothersRequestError as error:
        raise HTTPException(
            status_code=403,
            detail="you are not owner of resource in request"
            ) from error

    except InvalidRequestStatusError as error:
        raise HTTPException(
            status_code=409,
            detail="request doesn't need resource owners approval"
            ) from error


@grantavik.patch('/access/request/{request_id}/reject/resource_owner', status_code=204)
def reject_request_by_resource_owner(
    request_id: int,
    reason: DecisionReason,
    user: UserRead = Depends(get_current_user)
) -> None:
    try:
        reject_by_resource_owner(request_id, user.id, reason.reason)
    except InvalidResourceOwnerError as error:
        raise HTTPException(
            status_code=403,
            detail="you are not resource owner"
            ) from error

    except RequestNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail="request not found"
            ) from error

    except CanNotApproveAnothersRequestError as error:
        raise HTTPException(
            status_code=403,
            detail="you are not owner of resource in request"
            ) from error

    except InvalidRequestStatusError as error:
        raise HTTPException(
            status_code=409,
            detail="request doesn't need resource owners decision"
            ) from error


@grantavik.patch('/access/request/{request_id}/approve/it_admin', status_code=204)
def approve_by_it_admin(
    request_id: int,
    reason: DecisionReason,
    user: UserRead = Depends(get_current_user)
) -> None:
    try:
        confirm_access_granted(request_id, user.id, reason.reason)
    except InvalidITAdminError as error:
        raise HTTPException(status_code=403, detail="you are not it_admin") from error

    except RequestNotFoundError as error:
        raise HTTPException(status_code=404, detail="request not found") from error

    except InvalidRequestStatusError as error:
        raise HTTPException(
            status_code=409,
            detail="request doesn't need it_admin approval"
            ) from error


@grantavik.patch('/access/request/{request_id}/reject/it_admin', status_code=204)
def reject_access_by_it_admin(
    request_id: int,
    reason: DecisionReason,
    user: UserRead = Depends(get_current_user)
) -> None:
    try:
        reject_by_it_admin(request_id, user.id, reason.reason)
    except InvalidITAdminError as error:
        raise HTTPException(status_code=403, detail="you are not it_admin") from error

    except RequestNotFoundError as error:
        raise HTTPException(status_code=404, detail="request not found") from error

    except InvalidRequestStatusError as error:
        raise HTTPException(
            status_code=409,
            detail="request doesn't need it_admin decision"
            ) from error


@grantavik.patch('/resources/{resource_id}/owner', status_code=204)
def change_resource_owner_endpoint(
    resource_id: int,
    data: SetOwnerRequest,
    user: UserRead = Depends(get_current_user),
) -> None:
    if user_itadmin_or_gh_check(get_user_role_names(user.id)) is False:
        raise HTTPException(status_code=403, detail="you are not IT admin or global head")

    scheme = ChangeResourceOwner(
        resource_id=resource_id,
        new_owner_id=data.new_owner_id,
    )
    try:
        change_resource_owner(scheme)
    except ResourceNotFoundError as error:
        raise HTTPException(status_code=404, detail="resource not found") from error

    except IncorrectUserIDError as error:
        raise HTTPException(status_code=404, detail="incorrect user id") from error


@grantavik.get('/access/request/{request_id}/decisions')
def get_request_decisions_endpoint(request_id: int, user: UserRead = Depends(get_current_user)):
    try:
        return get_request_decisions(request_id, user.id)
    except RequestNotFoundError as error:
        raise HTTPException(status_code=404, detail="request not found") from error

    except NotEnoughRightsError as error:
        raise HTTPException(
            status_code=403,
            detail="not enough rights to view decisions for this request"
            ) from error


@grantavik.get('/access/request/pending')
def get_pending_requests_for_current_user(user: UserRead = Depends(get_current_user)):
    return get_pending_requests(user.id)


@grantavik.get('/access/grants/me')
def get_granted_accesses_for_user(user: UserRead = Depends(get_current_user)):
    return get_accesses_for_user(user.id)


@grantavik.get('/access/grants/revocable')
def get_revocable_accesses_endpoint(user: UserRead = Depends(get_current_user)):
    try:
        return get_revocable_accesses(user.id)
    except NotEnoughRightsError as error:
        raise HTTPException(
            status_code=403,
            detail="you must be it_admin or global head to revoke"
        ) from error


@grantavik.patch('/access/revoke/{access_id}', status_code=204)
def revoke_access(
    access_id:int,
    reason: DecisionReason | None = None,
    user: UserRead = Depends(get_current_user),
) -> None:
    try:
        confirm_access_revoked(access_id, user.id, reason.reason if reason is not None else None)
    except AccessGrantNotFoundError as error:
        raise HTTPException(status_code=404) from error

    except NotEnoughRightsError as error:
        raise HTTPException(
            status_code=403,
            detail="you must be global head or who granted access"
            ) from error

    except AccessAlreadyRevokedError as error:
        raise HTTPException(status_code=409, detail="access already revoked") from error

    except InvalidReasonError as error:
        raise HTTPException(status_code=422, detail="you must add reason") from error
