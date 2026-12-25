from datetime import datetime, timezone, timedelta
from secrets import compare_digest

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.users.schemas import (
    UserLogin, UserRead, ChangeTemporaryPasswordRequest, RoleRead,
    ResourceCreate, AccessRequestCreate, ChangeResourceOwner,
    AccessRequestCreateForSmb,
)

from app.users.passwords import hash_password, verify_password
from app.users.models import (
    User, Role, UserRole, Resource, AccessRequest, RequestDecision, AccessGrant,
)

from app.db import SessionFactory
from app.config import settings



class NotEnoughRightsError(Exception):
    pass

class UsernameAlreadyTakenError(Exception):
    pass

class PasswordChangeRequiredError(Exception):
    pass

class TemporaryPasswordExpiredError(Exception):
    pass

class TemporaryAndNewPasswordsAreSameError(Exception):
    pass

class RoleAlreadyAssignedError(Exception):
    pass

class ManagerCanNotHaveManagerError(Exception):
    pass

class InvalidManagerError(Exception):
    pass

class InvalidResourceOwnerError(Exception):
    pass

class InvalidITAdminError(Exception):
    pass

class CanNotApproveAnothersRequestError(Exception):
    pass

class RequestNotFoundError(Exception):
    pass

class AccessGrantNotFoundError(Exception):
    pass

class AccessAlreadyRevokedError(Exception):
    pass

class InvalidRequestStatusError(Exception):
    pass

class ResourceAlreadyExistsError(Exception):
    pass

class IncorrectUserIDError(Exception):
    pass

class ResourceNotFoundError(Exception):
    pass

class InvalidReasonError(Exception):
    pass

class RequesterAndRecipientSameError(Exception):
    pass


STATUS_1 = "pending_manager"
STATUS_2 = "pending_resource_owner"
STATUS_3 = "pending_it_admin"
STATUS_4 = "access_granted!"
STATUS_REJECTED = "access_rejected"



def create_globalhead(user: UserLogin, secret: str) -> UserRead:

    if not settings.bootstrap_secret:
        raise ValueError("Bootstrap authorization failed")

    same = compare_digest(
        secret.encode("utf-8"),
        settings.bootstrap_secret.encode("utf-8"),
    )
    if not same:
        raise ValueError("Bootstrap authorization failed")

    with SessionFactory() as session:
        statement = (
            select(Role)
            .where(Role.name == "global_head")
            .with_for_update()
        )
        role = session.scalar(statement)

        if role is None:
            raise ValueError("failed to find role global_head")
        existing_globalhead_statement = (
            select(UserRole)
            .where(UserRole.role_id == role.id)
        )
        global_head = session.scalar(existing_globalhead_statement)

        if global_head is not None:
            raise ValueError("user with global head is already exist!")

        new_globalhead = User(
            username=user.username,
            password_hash=hash_password(user.password),
        )
        session.add(new_globalhead)

        try:
            session.flush()
            add_user_role_in_session(session, new_globalhead.id, role.id)
            session.commit()
        except IntegrityError as error:
            session.rollback()

            sqlstate = getattr(error.orig, "sqlstate", None)
            diagnostic = getattr(error.orig, "diag", None)
            constraint_name = getattr(diagnostic, "constraint_name", None)

            if sqlstate == "23505" and constraint_name == "users_username_key":
                raise ValueError("Username is already taken") from error

            raise

        return UserRead.model_validate(new_globalhead)


def get_user_by_id(user_id: int) -> UserRead | None:
    """search user by id, return UserRead if found or None"""
    with SessionFactory() as session:
        statement = select(User).where(User.id == user_id)
        user = session.scalar(statement)
        if user is None:
            return None

        return UserRead.model_validate(user)


def get_user_by_username(username: str) -> UserRead | None:
    """search user by username, return UserRead if found or None"""
    with SessionFactory() as session:
        statement = select(User).where(User.username == username)
        user = session.scalar(statement)
        if user is None:
            return None

        return UserRead.model_validate(user)


def get_user_role_names(user_id: int) -> list[str]:
    """Return user roles."""
    with SessionFactory() as session:
        statement = (
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == user_id)
        )
        return session.scalars(statement).all()


def add_user_role_in_session(session: Session, user_id: int, role_id: int) -> None:

    new_role = UserRole(
        user_id=user_id,
        role_id=role_id,
    )
    session.add(new_role)


def assign_role(user_id: int, role_id: int) -> None:
    """CREATES SESSION and assign role to user"""
    with SessionFactory() as session:
        if get_role_name_by_id(role_id) == "manager":
            user = session.get(User, user_id)
            if user is None:
                raise IncorrectUserIDError("user not found")

            user.manager_id = None

        try:
            add_user_role_in_session(session, user_id, role_id)
            session.commit()
        except IntegrityError as error:
            session.rollback()
            sqlstate = getattr(error.orig, "sqlstate", None)
            diagnostic = getattr(error.orig, "diag", None)
            constraint_name = getattr(diagnostic, "constraint_name", None)
            if sqlstate == "23505" and constraint_name == "user_roles_pkey":
                raise RoleAlreadyAssignedError() from error

            raise


def get_role_by_name(role_name: str) -> RoleRead | None:

    with SessionFactory() as session:
        statement = select(Role).where(Role.name == role_name)
        role = session.scalar(statement)
        return RoleRead.model_validate(role)


def get_role_name_by_id(role_id: int) -> str | None:

    with SessionFactory() as session:
        statement = select(Role.name).where(Role.id == role_id)
        role_name = session.scalar(statement)
        return role_name


def check_user(credentials: UserLogin) -> UserRead | None:

    with SessionFactory() as session:
        statement = select(User).where(User.username == credentials.username)
        user = session.scalar(statement)
        if user is None:
            return None
        verify = verify_password(credentials.password, user.password_hash)
        if verify is False:
            return None

        expires_at = user.temporary_password_expires_at
        if expires_at is not None and expires_at <= datetime.now(timezone.utc):
            return None
        if expires_at is not None:
            raise PasswordChangeRequiredError

        return UserRead.model_validate(user)


def can_create_user_with_role(creator_roles: list[str], requested_role: str) -> bool:
    #role and who can create user with this role
    rules = {
        "employee": ["it_admin", "global_head"],
        "manager": ["it_admin", "global_head"],
        "resource_owner": ["it_admin", "global_head"],
        "it_admin": ["global_head"],
        "global_head": [],
    }

    allowed_creator_roles = rules.get(requested_role, [])

    for role in creator_roles:
        if role in allowed_creator_roles:
            return True
    return False


def create_user_with_role(
    username: str,
    password: str,
    role_name: str,
    ) -> UserRead:

    password_hash = hash_password(password)

    with SessionFactory() as session:
        statement = select(Role).where(Role.name == role_name)
        role = session.scalar(statement)
        if role is None:
            raise ValueError("failed to find role")

        expires_at = datetime.now(timezone.utc) + timedelta(hours=24)
        new_user = User(
            username=username,
            password_hash=password_hash,
            temporary_password_expires_at=expires_at,
        )
        session.add(new_user)
        try:
            session.flush()
            add_user_role_in_session(session, new_user.id, role.id)
            user = UserRead.model_validate(new_user)
            session.commit()
        except IntegrityError as error:
            session.rollback()

            sqlstate = getattr(error.orig, "sqlstate", None)
            diagnostic = getattr(error.orig, "diag", None)
            constraint_name = getattr(diagnostic, "constraint_name", None)

            if sqlstate == "23505" and constraint_name == "users_username_key":
                raise UsernameAlreadyTakenError(
                    "Username is already taken",
                ) from error

            raise

        return user


def change_temporary_password(data: ChangeTemporaryPasswordRequest) -> bool:

    with SessionFactory() as session:
        statement = (
            select(User)
            .where(User.username == data.username)
            .with_for_update()
        )
        user = session.scalar(statement)

        if user is None or user.temporary_password_expires_at is None:
            return False

        if not verify_password(data.temporary_password, user.password_hash):
            return False

        now = datetime.now(timezone.utc)
        if user.temporary_password_expires_at <= now:
            raise TemporaryPasswordExpiredError

        if data.temporary_password == data.new_password:
            raise TemporaryAndNewPasswordsAreSameError


        user.password_hash = hash_password(data.new_password)
        user.temporary_password_expires_at = None

        session.commit()
        return True


def create_resource(resource_scheme: ResourceCreate) -> None:

    with SessionFactory() as session:
        owner = get_user_by_id(resource_scheme.owner_id)
        if owner is None:
            raise IncorrectUserIDError

        name_check = select(Resource.name).where(Resource.name == resource_scheme.resource_name)
        check_result = session.scalar(name_check)
        if check_result is not None:
            raise ResourceAlreadyExistsError

        resource = Resource(
            name=resource_scheme.resource_name,
            owner_id=resource_scheme.owner_id,
        )
        resource_owner_roles = get_user_role_names(resource_scheme.owner_id)
        if "resource_owner" not in resource_owner_roles:
            resource_owner_role = get_role_by_name("resource_owner")
            add_user_role_in_session(session, resource_scheme.owner_id, resource_owner_role.id)
        session.add(resource)
        session.commit()


def change_resource_owner(change_scheme: ChangeResourceOwner) -> None:

    new_owner = get_user_by_id(change_scheme.new_owner_id)
    if new_owner is None:
        raise IncorrectUserIDError

    with SessionFactory() as session:
        resource = session.get(Resource, change_scheme.resource_id)
        if resource is None:
            raise ResourceNotFoundError
        resource.owner_id = change_scheme.new_owner_id
        new_owner_roles = get_user_role_names(new_owner.id)
        if "resource_owner" not in new_owner_roles:
            owner_role = get_role_by_name("resource_owner")
            add_user_role_in_session(session, new_owner.id, owner_role.id)
        session.commit()


def user_itadmin_or_gh_check(roles: list[str]) -> bool:

    if "it_admin" in roles or "global_head" in roles:
        return True

    return False


def get_resources() -> list:

    with SessionFactory() as session:
        statement = select(Resource).order_by(Resource.id)
        resources = session.scalars(statement).all()
        return resources


def get_resource_by_id(resource_id: int) -> Resource | None:

    with SessionFactory() as session:
        statement = select(Resource).where(Resource.id == resource_id)
        return session.scalar(statement)


def get_resource_name_by_id(resource_id: int) -> str | None:

    with SessionFactory() as session:
        statement = select(Resource.name).where(Resource.id == resource_id)
        return session.scalar(statement)


def create_request_for_myself(request: AccessRequestCreate, creator_id: int) -> int:

    resource_check = get_resource_name_by_id(request.resource_id)
    if resource_check is None:
        raise ResourceNotFoundError

    with SessionFactory() as session:
        user_roles = get_user_role_names(creator_id)
        if "manager" in user_roles:
            request_status = STATUS_2
        else:
            request_status = STATUS_1
            statement = select(User).where(User.id == creator_id)
            user = session.scalar(statement)
            if user.manager_id is None:
                raise InvalidManagerError

        access_request = AccessRequest(
            resource_id=request.resource_id,
            reason=request.reason,
            duration_days=request.duration_days,
            status=request_status,
            requester_id=creator_id,
            recipient_id=creator_id,
        )

        session.add(access_request)
        session.commit()
        return access_request.id


def get_subordinates_for_manager(manager_id: int) -> list[UserRead]:

    user_roles = get_user_role_names(manager_id)
    if "manager" not in user_roles:
        raise NotEnoughRightsError

    with SessionFactory() as session:
        statement = select(User).where(User.manager_id == manager_id)
        subordinates = session.scalars(statement).all()
        scheme_models = []
        for subordinate in subordinates:
            scheme_models.append(UserRead.model_validate(subordinate))
        return scheme_models


def create_request_for_smb(request: AccessRequestCreateForSmb, creator_id: int) -> int:

    user_roles = get_user_role_names(creator_id)
    if "manager" not in user_roles:
        raise NotEnoughRightsError
    if request.user_id == creator_id:
        raise RequesterAndRecipientSameError
    resource_check = get_resource_name_by_id(request.resource_id)
    if resource_check is None:
        raise ResourceNotFoundError

    with SessionFactory() as session:
        statement = select(User).where(User.id == request.user_id)
        user = session.scalar(statement)
        if user is None:
            raise IncorrectUserIDError
        if user.manager_id != creator_id:
            raise InvalidManagerError

        access_request = AccessRequest(
            resource_id=request.resource_id,
            reason=request.reason,
            duration_days=request.duration_days,
            status=STATUS_2,
            requester_id=creator_id,
            recipient_id=request.user_id,
        )

        session.add(access_request)
        session.flush()
        add_approval_in_session(session, request.reason, "manager", access_request.id, creator_id)
        session.commit()
        return access_request.id


def add_approval_in_session(
    session: Session,
    reason: str,
    stage: str,
    request_id: int,
    user_id: int
) -> None:

    request_decision = RequestDecision(
        request_id=request_id,
        actor_id=user_id,
        stage=stage,
        decision="approved",
        reason=reason,
        decided_at=datetime.now(timezone.utc),
    )
    session.add(request_decision)


def add_rejection_in_session(
    session: Session,
    reason: str,
    stage: str,
    request_id: int,
    user_id: int
) -> None:

    request_decision = RequestDecision(
        request_id=request_id,
        actor_id=user_id,
        stage=stage,
        decision="rejected",
        reason=reason,
        decided_at=datetime.now(timezone.utc),
    )
    session.add(request_decision)


def can_view_request(
    session: Session,
    request: AccessRequest,
    user_id: int,
    user_roles: list[str],
) -> bool:

    if "global_head" in user_roles:
        return True

    if request.recipient_id == user_id or request.requester_id == user_id:
        return True

    if "manager" in user_roles:
        statement = select(User).where(User.id == request.recipient_id)
        recipient = session.scalar(statement)
        if recipient is None:
            raise IncorrectUserIDError
        if recipient.manager_id == user_id:
            return True

    if "resource_owner" in user_roles:
        statement = select(Resource).where(Resource.id == request.resource_id)
        resource = session.scalar(statement)
        if resource is None:
            raise ResourceNotFoundError
        if resource.owner_id == user_id:
            return True

    if "it_admin" in user_roles:
        if request.status in (STATUS_3, STATUS_4):
            return True

        if request.status == STATUS_REJECTED:
            statement = (
                select(RequestDecision)
                .where(RequestDecision.stage == "it_admin")
                .where(RequestDecision.decision == "rejected")
                .where(RequestDecision.request_id == request.id)
            )
            request = session.scalar(statement)
            if request is not None:
                return True

    return False


def get_request_decisions(request_id: int, user_id: int):

    request = get_request_by_id(request_id)
    if request is None:
        raise RequestNotFoundError

    with SessionFactory() as session:
        can_view = can_view_request(
            session,
            request,
            user_id,
            get_user_role_names(user_id)
            )
        if can_view is False:
            raise NotEnoughRightsError

        statement = (
            select(RequestDecision)
            .where(RequestDecision.request_id == request_id)
            .order_by(RequestDecision.decided_at, RequestDecision.id)
            )
        decisions = session.scalars(statement).all()
        return decisions


def approve_by_manager(request_id: int, user_id: int, reason: str) -> None:

    user_roles = get_user_role_names(user_id)
    if "manager" not in user_roles:
        raise InvalidManagerError("you are not manager")

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id).with_for_update()
        request = session.scalar(statement)
        if request is None:
            raise RequestNotFoundError
        statement_for_recipient = select(User).where(User.id == request.recipient_id)
        recipient = session.scalar(statement_for_recipient)

        if recipient.manager_id != user_id:
            raise CanNotApproveAnothersRequestError("you are not manager of recipient")

        if request.status != STATUS_1:
            raise InvalidRequestStatusError("request is not waiting for manager approval")

        request.status = STATUS_2
        add_approval_in_session(session, reason, "manager", request_id, user_id)
        session.commit()


def reject_by_manager(request_id: int, user_id: int, reason: str) -> None:

    user_roles = get_user_role_names(user_id)
    if "manager" not in user_roles:
        raise InvalidManagerError("you are not manager")

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id).with_for_update()
        request = session.scalar(statement)
        if request is None:
            raise RequestNotFoundError
        statement_for_recipient = select(User).where(User.id == request.recipient_id)
        recipient = session.scalar(statement_for_recipient)

        if recipient.manager_id != user_id:
            raise CanNotApproveAnothersRequestError("you are not manager of recipient")

        if request.status != STATUS_1:
            raise InvalidRequestStatusError("request is not waiting for manager approval")

        request.status = STATUS_REJECTED
        add_rejection_in_session(session, reason, "manager", request_id, user_id)
        session.commit()


def approve_by_resource_owner(request_id: int, user_id: int, reason: str) -> None:

    user_roles = get_user_role_names(user_id)
    if "resource_owner" not in user_roles:
        raise InvalidResourceOwnerError("you are not resource owner")

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id).with_for_update()
        request = session.scalar(statement)
        if request is None:
            raise RequestNotFoundError
        statement_for_resource = select(Resource).where(Resource.id == request.resource_id)
        resource = session.scalar(statement_for_resource)

        if resource.owner_id != user_id:
            raise CanNotApproveAnothersRequestError("you are not owner of this resource")

        if request.status != STATUS_2:
            raise InvalidRequestStatusError("request is not waiting for resource owner approval")

        request.status = STATUS_3
        add_approval_in_session(session, reason, "resource_owner", request_id, user_id)
        session.commit()


def reject_by_resource_owner(request_id: int, user_id: int, reason: str) -> None:

    user_roles = get_user_role_names(user_id)
    if "resource_owner" not in user_roles:
        raise InvalidResourceOwnerError("you are not resource owner")

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id).with_for_update()
        request = session.scalar(statement)
        if request is None:
            raise RequestNotFoundError
        statement_for_resource = select(Resource).where(Resource.id == request.resource_id)
        resource = session.scalar(statement_for_resource)

        if resource.owner_id != user_id:
            raise CanNotApproveAnothersRequestError("you are not owner of this resource")

        if request.status != STATUS_2:
            raise InvalidRequestStatusError("request is not waiting for resource owner approval")

        request.status = STATUS_REJECTED
        add_rejection_in_session(session, reason, "resource_owner", request_id, user_id)
        session.commit()


def confirm_access_granted(request_id: int, user_id: int, reason: str) -> None:

    user_roles = get_user_role_names(user_id)
    if "it_admin" not in user_roles:
        raise InvalidITAdminError("you are not IT admin")

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id).with_for_update()
        request = session.scalar(statement)
        if request is None:
            raise RequestNotFoundError

        if request.status != STATUS_3:
            raise InvalidRequestStatusError("request is not waiting for IT admin approval")

        request.status = STATUS_4
        add_approval_in_session(session, reason, "it_admin", request_id, user_id)
        add_grant_in_session(session, request, user_id)
        session.commit()

def add_grant_in_session(session: Session, request: AccessRequest, user_id: int) -> None:

    now = datetime.now(timezone.utc)
    access_grant = AccessGrant(
        request_id=request.id,
        granted_by=user_id,
        granted_at=now,
        expires_at=now + timedelta(days=request.duration_days),
    )
    session.add(access_grant)


def reject_by_it_admin(request_id: int, user_id: int, reason: str) -> None:

    user_roles = get_user_role_names(user_id)
    if "it_admin" not in user_roles:
        raise InvalidITAdminError("you are not IT admin")

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id).with_for_update()
        request = session.scalar(statement)
        if request is None:
            raise RequestNotFoundError

        if request.status != STATUS_3:
            raise InvalidRequestStatusError("request is not waiting for IT admin approval")

        request.status = STATUS_REJECTED
        add_rejection_in_session(session, reason, "it_admin", request_id, user_id)
        session.commit()


def get_request_by_id(request_id: int) -> AccessRequest | None:

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.id == request_id)
        request = session.scalar(statement)
        return request


def get_recipient_requests(user_id: int) -> list:

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.recipient_id == user_id)
        return session.scalars(statement).all()

def get_requester_requests(user_id: int) -> list:

    with SessionFactory() as session:
        statement = select(AccessRequest).where(AccessRequest.requester_id == user_id)
        return session.scalars(statement).all()


def get_managers(user_id: int) -> list[UserRead]:

    can_get = user_itadmin_or_gh_check(get_user_role_names(user_id))
    if can_get is False:
        raise NotEnoughRightsError

    with SessionFactory() as session:
        statement = (
            select(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(Role.name == "manager")
        )
        managers = session.scalars(statement).all()
        scheme_models = []
        for manager in managers:
            scheme_models.append(UserRead.model_validate(manager))

        return scheme_models


def set_user_manager(user_id, manager_id):

    if user_id == manager_id:
        raise ValueError("a user cannot be their own manager")

    with SessionFactory() as session:
        user = session.get(User, user_id)
        manager = session.get(User, manager_id)
        if user is None or manager is None:
            raise IncorrectUserIDError

        manager_roles = get_user_role_names(manager_id)
        if "manager" not in manager_roles:
            raise InvalidManagerError

        user_roles = get_user_role_names(user_id)
        if "manager" in user_roles:
            raise ManagerCanNotHaveManagerError

        user.manager_id = manager_id
        session.commit()


#
def get_pending_manager_requests(
    session: Session,
    user_id: int,
) -> list[dict[str, int | str]]:
    statement = (
        select(AccessRequest, Resource.name, User.username)
        .select_from(AccessRequest)
        .join(User, User.id == AccessRequest.recipient_id)
        .join(Resource, Resource.id == AccessRequest.resource_id)
        .where(
            User.manager_id == user_id,
            AccessRequest.status == STATUS_1,
        )
    )

    rows = session.execute(statement).all()

    return [
        {
            "id": request.id,
            "resource_id": request.resource_id,
            "reason": request.reason,
            "duration_days": request.duration_days,
            "status": request.status,
            "requester_id": request.requester_id,
            "recipient_id": request.recipient_id,
            "resource_name": resource_name,
            "recipient_username": recipient_username,
        }
        for request, resource_name, recipient_username in rows
    ]


def get_pending_resource_owner_requests(
    session: Session,
    user_id: int,
) -> list[dict[str, int | str]]:
    statement = (
        select(AccessRequest, Resource.name, User.username)
        .select_from(AccessRequest)
        .join(Resource, Resource.id == AccessRequest.resource_id)
        .join(User, User.id == AccessRequest.recipient_id)
        .where(
            Resource.owner_id == user_id,
            AccessRequest.status == STATUS_2,
        )
    )

    rows = session.execute(statement).all()

    return [
        {
            "id": request.id,
            "resource_id": request.resource_id,
            "reason": request.reason,
            "duration_days": request.duration_days,
            "status": request.status,
            "requester_id": request.requester_id,
            "recipient_id": request.recipient_id,
            "resource_name": resource_name,
            "recipient_username": recipient_username,
        }
        for request, resource_name, recipient_username in rows
    ]


def get_pending_it_admin_requests(session: Session) -> list[dict[str, int | str]]:
    statement = (
        select(AccessRequest, Resource.name, User.username)
        .select_from(AccessRequest)
        .join(Resource, Resource.id == AccessRequest.resource_id)
        .join(User, User.id == AccessRequest.recipient_id)
        .where(AccessRequest.status == STATUS_3)
    )

    rows = session.execute(statement).all()

    return [
        {
            "id": request.id,
            "resource_id": request.resource_id,
            "reason": request.reason,
            "duration_days": request.duration_days,
            "status": request.status,
            "requester_id": request.requester_id,
            "recipient_id": request.recipient_id,
            "resource_name": resource_name,
            "recipient_username": recipient_username,
        }
        for request, resource_name, recipient_username in rows
    ]


def get_pending_requests(user_id: int):

    manager_requests = []
    resource_owner_requests = []
    it_admin_requests = []
    user_roles = get_user_role_names(user_id)
    with SessionFactory() as session:
        if "manager" in user_roles:
            manager_requests = get_pending_manager_requests(session, user_id)
        if "resource_owner" in user_roles:
            resource_owner_requests = get_pending_resource_owner_requests(session, user_id)
        if "it_admin" in user_roles:
            it_admin_requests = get_pending_it_admin_requests(session)

    return {
        "manager": manager_requests,
        "resource_owner": resource_owner_requests,
        "it_admin": it_admin_requests,
    }


def get_accesses_for_user(user_id: int) -> list[dict]:

    with SessionFactory() as session:
        statement = (
            select(AccessGrant, Resource.name)
            .select_from(AccessGrant)
            .join(AccessRequest, AccessRequest.id == AccessGrant.request_id)
            .join(Resource, Resource.id == AccessRequest.resource_id)
            .where(AccessRequest.recipient_id == user_id)
        )
        accesses = session.execute(statement).all()
        now = datetime.now(timezone.utc)

        return [
            {
                "id": access.id,
                "request_id": access.request_id,
                "granted_by": access.granted_by,
                "granted_at": access.granted_at,
                "expires_at": access.expires_at,
                "resource_name": resource_name,
                "is_expired": access.expires_at <= now,
                "is_revoked": access.revoked_at is not None,
            }
            for access, resource_name in accesses
        ]


def get_revocable_accesses(user_id: int) -> list[dict]:
    user_roles = get_user_role_names(user_id)
    is_global_head = "global_head" in user_roles

    if not is_global_head and "it_admin" not in user_roles:
        raise NotEnoughRightsError

    with SessionFactory() as session:
        statement = (
            select(AccessGrant, Resource.name, User.username)
            .select_from(AccessGrant)
            .join(AccessRequest, AccessRequest.id == AccessGrant.request_id)
            .join(Resource, Resource.id == AccessRequest.resource_id)
            .join(User, User.id == AccessRequest.recipient_id)
            .where(AccessGrant.revoked_at.is_(None))
            .order_by(AccessGrant.granted_at)
        )

        if not is_global_head:
            statement = statement.where(AccessGrant.granted_by == user_id)

        revocable_accesses = session.execute(statement).all()

        return [
            {
                "id": access.id,
                "request_id": access.request_id,
                "granted_by": access.granted_by,
                "granted_at": access.granted_at,
                "expires_at": access.expires_at,
                "resource_name": resource_name,
                "recipient_username": recipient_username,
            }
            for access, resource_name, recipient_username in revocable_accesses
        ]


def confirm_access_revoked(access_id: int, user_id: int, reason: str | None = None) -> None:

    with SessionFactory() as session:
        statement = select(AccessGrant).where(AccessGrant.id == access_id).with_for_update()
        access = session.scalar(statement)
        if access is None:
            raise AccessGrantNotFoundError

        user_roles = get_user_role_names(user_id)
        is_global_head = "global_head" in user_roles
        can_revoke_as_issuer = (
            "it_admin" in user_roles and access.granted_by == user_id
        )

        if not (is_global_head or can_revoke_as_issuer):
            raise NotEnoughRightsError

        if access.revoked_at is not None:
            raise AccessAlreadyRevokedError

        if "global_head" not in user_roles and reason is None:
            raise InvalidReasonError("can not revoke without reason")

        access.revoked_at=datetime.now(timezone.utc)
        access.revoked_by=user_id
        access.revocation_reason=reason
        session.commit()
