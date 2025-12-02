from fastapi import APIRouter, Depends, HTTPException, Request, status
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from pydantic import BaseModel, EmailStr, Field, field_validator
from datetime import datetime
from enum import Enum
import uuid
import re
import logging

from models import UserCreate, UserUpdate, UserResponse
from database import get_database
from auth import get_current_user

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/users", tags=["Users"])

logger = logging.getLogger(__name__)


class UserRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    MEMBER = "member"
    VIEWER = "viewer"


class UserStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    PENDING = "pending"
    SUSPENDED = "suspended"


class UserFilterParams(BaseModel):
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    search: Optional[str] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


class UserListResponse(BaseModel):
    users: List[UserResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class UserProfileUpdate(BaseModel):
    first_name: Optional[str] = Field(None, min_length=1, max_length=50)
    last_name: Optional[str] = Field(None, min_length=1, max_length=50)
    phone: Optional[str] = Field(None, max_length=20)
    avatar_url: Optional[str] = None
    timezone: Optional[str] = Field(None, max_length=50)
    bio: Optional[str] = Field(None, max_length=500)

    @field_validator('first_name', 'last_name', 'bio', mode='before')
    @classmethod
    def sanitize_text_fields(cls, v):
        if v is None:
            return v
        sanitized = re.sub(r'<[^>]*>', '', str(v))
        sanitized = sanitized.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        return sanitized.strip()

    @field_validator('phone', mode='before')
    @classmethod
    def validate_phone(cls, v):
        if v is None:
            return v
        cleaned = re.sub(r'[^\d+\-\s()]', '', str(v))
        return cleaned


class AdminUserUpdate(UserProfileUpdate):
    email: Optional[EmailStr] = None
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    is_verified: Optional[bool] = None


def sanitize_input(text: str) -> str:
    if not text:
        return text
    sanitized = re.sub(r'<[^>]*>', '', text)
    sanitized = sanitized.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    return sanitized.strip()


def log_audit_event(user_id: str, action: str, target_id: str, details: dict, request: Request):
    logger.info(
        f"AUDIT: user={user_id} action={action} target={target_id} "
        f"ip={request.client.host} details={details}"
    )


def check_permission(current_user: dict, required_roles: List[UserRole], target_user_id: Optional[str] = None):
    user_role = UserRole(current_user.get("role", "viewer"))
    
    if user_role in required_roles:
        return True
    
    if target_user_id and current_user.get("id") == target_user_id:
        return True
    
    return False


@router.get("", response_model=UserListResponse)
@limiter.limit("100/minute")
async def list_users(
    request: Request,
    role: Optional[UserRole] = None,
    status: Optional[UserStatus] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    List all users with pagination and filtering.
    
    - **role**: Filter by user role (admin, manager, member, viewer)
    - **status**: Filter by user status (active, inactive, pending, suspended)
    - **search**: Search by name or email
    - **page**: Page number (default: 1)
    - **page_size**: Items per page (default: 20, max: 100)
    """
    if not check_permission(current_user, [UserRole.ADMIN, UserRole.MANAGER]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to list users"
        )
    
    if page < 1:
        page = 1
    if page_size < 1:
        page_size = 20
    if page_size > 100:
        page_size = 100
    
    users_collection = db.get_collection("users")
    all_users = list(users_collection.values())
    
    filtered_users = [u for u in all_users if not u.get("is_deleted", False)]
    
    if role:
        filtered_users = [u for u in filtered_users if u.get("role") == role.value]
    
    if status:
        filtered_users = [u for u in filtered_users if u.get("status") == status.value]
    
    if search:
        search_lower = sanitize_input(search).lower()
        filtered_users = [
            u for u in filtered_users
            if search_lower in u.get("email", "").lower()
            or search_lower in u.get("first_name", "").lower()
            or search_lower in u.get("last_name", "").lower()
            or search_lower in f"{u.get('first_name', '')} {u.get('last_name', '')}".lower()
        ]
    
    filtered_users.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    
    total = len(filtered_users)
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1
    
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated_users = filtered_users[start_idx:end_idx]
    
    user_responses = []
    for user in paginated_users:
        user_response = UserResponse(
            id=user["id"],
            email=user["email"],
            first_name=user.get("first_name", ""),
            last_name=user.get("last_name", ""),
            role=user.get("role", "member"),
            status=user.get("status", "active"),
            avatar_url=user.get("avatar_url"),
            phone=user.get("phone"),
            timezone=user.get("timezone", "UTC"),
            bio=user.get("bio"),
            is_verified=user.get("is_verified", False),
            created_at=user.get("created_at"),
            updated_at=user.get("updated_at"),
            last_login=user.get("last_login")
        )
        user_responses.append(user_response)
    
    logger.info(f"User {current_user['id']} listed users: page={page}, total={total}")
    
    return UserListResponse(
        users=user_responses,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages
    )


@router.get("/me", response_model=UserResponse)
@limiter.limit("100/minute")
async def get_current_user_profile(
    request: Request,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Get the current authenticated user's profile.
    """
    users_collection = db.get_collection("users")
    user = users_collection.get(current_user["id"])
    
    if not user or user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    return UserResponse(
        id=user["id"],
        email=user["email"],
        first_name=user.get("first_name", ""),
        last_name=user.get("last_name", ""),
        role=user.get("role", "member"),
        status=user.get("status", "active"),
        avatar_url=user.get("avatar_url"),
        phone=user.get("phone"),
        timezone=user.get("timezone", "UTC"),
        bio=user.get("bio"),
        is_verified=user.get("is_verified", False),
        created_at=user.get("created_at"),
        updated_at=user.get("updated_at"),
        last_login=user.get("last_login")
    )


@router.put("/me", response_model=UserResponse)
@limiter.limit("100/minute")
async def update_current_user_profile(
    request: Request,
    user_update: UserProfileUpdate,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Update the current authenticated user's profile.
    """
    users_collection = db.get_collection("users")
    user = users_collection.get(current_user["id"])
    
    if not user or user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    update_data = user_update.model_dump(exclude_unset=True)
    
    for key, value in update_data.items():
        if value is not None:
            user[key] = value
    
    user["updated_at"] = datetime.utcnow().isoformat()
    users_collection[current_user["id"]] = user
    
    log_audit_event(
        user_id=current_user["id"],
        action="UPDATE_OWN_PROFILE",
        target_id=current_user["id"],
        details={"updated_fields": list(update_data.keys())},
        request=request
    )
    
    return UserResponse(
        id=user["id"],
        email=user["email"],
        first_name=user.get("first_name", ""),
        last_name=user.get("last_name", ""),
        role=user.get("role", "member"),
        status=user.get("status", "active"),
        avatar_url=user.get("avatar_url"),
        phone=user.get("phone"),
        timezone=user.get("timezone", "UTC"),
        bio=user.get("bio"),
        is_verified=user.get("is_verified", False),
        created_at=user.get("created_at"),
        updated_at=user.get("updated_at"),
        last_login=user.get("last_login")
    )


@router.get("/{user_id}", response_model=UserResponse)
@limiter.limit("100/minute")
async def get_user(
    request: Request,
    user_id: str,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Get a specific user's details by ID.
    
    - Admins and Managers can view any user
    - Regular users can only view their own profile
    """
    is_own_profile = current_user["id"] == user_id
    has_permission = check_permission(current_user, [UserRole.ADMIN, UserRole.MANAGER])
    
    if not is_own_profile and not has_permission:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to view this user"
        )
    
    users_collection = db.get_collection("users")
    user = users_collection.get(user_id)
    
    if not user or user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    logger.info(f"User {current_user['id']} viewed user {user_id}")
    
    return UserResponse(
        id=user["id"],
        email=user["email"],
        first_name=user.get("first_name", ""),
        last_name=user.get("last_name", ""),
        role=user.get("role", "member"),
        status=user.get("status", "active"),
        avatar_url=user.get("avatar_url"),
        phone=user.get("phone"),
        timezone=user.get("timezone", "UTC"),
        bio=user.get("bio"),
        is_verified=user.get("is_verified", False),
        created_at=user.get("created_at"),
        updated_at=user.get("updated_at"),
        last_login=user.get("last_login")
    )


@router.put("/{user_id}", response_model=UserResponse)
@limiter.limit("100/minute")
async def update_user(
    request: Request,
    user_id: str,
    user_update: AdminUserUpdate,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Update a user's profile.
    
    - Admins can update any field for any user
    - Managers can update basic fields for non-admin users
    - Regular users can only update their own basic profile fields
    """
    users_collection = db.get_collection("users")
    user = users_collection.get(user_id)
    
    if not user or user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    is_own_profile = current_user["id"] == user_id
    is_admin = current_user.get("role") == UserRole.ADMIN.value
    is_manager = current_user.get("role") == UserRole.MANAGER.value
    
    update_data = user_update.model_dump(exclude_unset=True)
    
    sensitive_fields = {"role", "status", "is_verified", "email"}
    has_sensitive_updates = bool(sensitive_fields & set(update_data.keys()))
    
    if has_sensitive_updates:
        if not is_admin:
            if is_manager and "role" in update_data:
                if update_data["role"] == UserRole.ADMIN.value:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Managers cannot promote users to admin"
                    )
                if user.get("role") == UserRole.ADMIN.value:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Managers cannot modify admin users"
                    )
            elif not is_manager:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions to update sensitive fields"
                )
    
    if not is_own_profile and not is_admin and not is_manager:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to update this user"
        )
    
    if is_own_profile and not is_admin:
        allowed_self_update = {"first_name", "last_name", "phone", "avatar_url", "timezone", "bio"}
        for field in update_data.keys():
            if field not in allowed_self_update:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Cannot update field: {field}"
                )
    
    if "email" in update_data and update_data["email"] != user["email"]:
        existing_user = next(
            (u for u in users_collection.values() 
             if u.get("email") == update_data["email"] and u["id"] != user_id),
            None
        )
        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email already in use"
            )
    
    for key, value in update_data.items():
        if value is not None:
            user[key] = value
    
    user["updated_at"] = datetime.utcnow().isoformat()
    users_collection[user_id] = user
    
    log_audit_event(
        user_id=current_user["id"],
        action="UPDATE_USER",
        target_id=user_id,
        details={
            "updated_fields": list(update_data.keys()),
            "sensitive_update": has_sensitive_updates
        },
        request=request
    )
    
    return UserResponse(
        id=user["id"],
        email=user["email"],
        first_name=user.get("first_name", ""),
        last_name=user.get("last_name", ""),
        role=user.get("role", "member"),
        status=user.get("status", "active"),
        avatar_url=user.get("avatar_url"),
        phone=user.get("phone"),
        timezone=user.get("timezone", "UTC"),
        bio=user.get("bio"),
        is_verified=user.get("is_verified", False),
        created_at=user.get("created_at"),
        updated_at=user.get("updated_at"),
        last_login=user.get("last_login")
    )


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("100/minute")
async def delete_user(
    request: Request,
    user_id: str,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Soft delete a user (admin only).
    
    This performs a soft delete - the user record is marked as deleted
    but not removed from the database for audit purposes.
    """
    if current_user.get("role") != UserRole.ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can delete users"
        )
    
    if current_user["id"] == user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account"
        )
    
    users_collection = db.get_collection("users")
    user = users_collection.get(user_id)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    if user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    user["is_deleted"] = True
    user["deleted_at"] = datetime.utcnow().isoformat()
    user["deleted_by"] = current_user["id"]
    user["status"] = UserStatus.INACTIVE.value
    user["updated_at"] = datetime.utcnow().isoformat()
    
    users_collection[user_id] = user
    
    tokens_collection = db.get_collection("tokens")
    user_tokens = [
        token_id for token_id, token in tokens_collection.items()
        if token.get("user_id") == user_id and not token.get("is_blacklisted", False)
    ]
    for token_id in user_tokens:
        tokens_collection[token_id]["is_blacklisted"] = True
        tokens_collection[token_id]["blacklisted_at"] = datetime.utcnow().isoformat()
    
    log_audit_event(
        user_id=current_user["id"],
        action="DELETE_USER",
        target_id=user_id,
        details={
            "deleted_user_email": user.get("email"),
            "deleted_user_role": user.get("role"),
            "tokens_invalidated": len(user_tokens)
        },
        request=request
    )
    
    logger.warning(
        f"User {user_id} ({user.get('email')}) soft deleted by admin {current_user['id']}"
    )
    
    return None


@router.get("/{user_id}/time-report")
@limiter.limit("100/minute")
async def get_user_time_report(
    request: Request,
    user_id: str,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    project_id: Optional[str] = None,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Get time tracking report for a specific user.
    
    - **start_date**: Filter entries from this date (ISO format)
    - **end_date**: Filter entries until this date (ISO format)
    - **project_id**: Filter by specific project
    """
    is_own_report = current_user["id"] == user_id
    has_permission = check_permission(current_user, [UserRole.ADMIN, UserRole.MANAGER])
    
    if not is_own_report and not has_permission:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to view this user's time report"
        )
    
    users_collection = db.get_collection("users")
    user = users_collection.get(user_id)
    
    if not user or user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    time_entries_collection = db.get_collection("time_entries")
    user_entries = [
        entry for entry in time_entries_collection.values()
        if entry.get("user_id") == user_id and not entry.get("is_deleted", False)
    ]
    
    if start_date:
        user_entries = [
            e for e in user_entries
            if e.get("date", "") >= start_date
        ]
    
    if end_date:
        user_entries = [
            e for e in user_entries
            if e.get("date", "") <= end_date
        ]
    
    if project_id:
        user_entries = [
            e for e in user_entries
            if e.get("project_id") == project_id
        ]
    
    total_hours = sum(entry.get("hours", 0) for entry in user_entries)
    total_minutes = sum(entry.get("minutes", 0) for entry in user_entries)
    total_hours += total_minutes // 60
    total_minutes = total_minutes % 60
    
    projects_breakdown = {}
    for entry in user_entries:
        proj_id = entry.get("project_id", "unknown")
        if proj_id not in projects_breakdown:
            projects_breakdown[proj_id] = {"hours": 0, "minutes": 0, "entries_count": 0}
        projects_breakdown[proj_id]["hours"] += entry.get("hours", 0)
        projects_breakdown[proj_id]["minutes"] += entry.get("minutes", 0)
        projects_breakdown[proj_id]["entries_count"] += 1
    
    for proj_id in projects_breakdown:
        extra_hours = projects_breakdown[proj_id]["minutes"] // 60
        projects_breakdown[proj_id]["hours"] += extra_hours
        projects_breakdown[proj_id]["minutes"] = projects_breakdown[proj_id]["minutes"] % 60
    
    daily_breakdown = {}
    for entry in user_entries:
        date = entry.get("date", "unknown")
        if date not in daily_breakdown:
            daily_breakdown[date] = {"hours": 0, "minutes": 0}
        daily_breakdown[date]["hours"] += entry.get("hours", 0)
        daily_breakdown[date]["minutes"] += entry.get("minutes", 0)
    
    for date in daily_breakdown:
        extra_hours = daily_breakdown[date]["minutes"] // 60
        daily_breakdown[date]["hours"] += extra_hours
        daily_breakdown[date]["minutes"] = daily_breakdown[date]["minutes"] % 60
    
    logger.info(f"User {current_user['id']} retrieved time report for user {user_id}")
    
    return {
        "user_id": user_id,
        "user_name": f"{user.get('first_name', '')} {user.get('last_name', '')}".strip(),
        "period": {
            "start_date": start_date,
            "end_date": end_date
        },
        "summary": {
            "total_hours": total_hours,
            "total_minutes": total_minutes,
            "total_entries": len(user_entries)
        },
        "by_project": projects_breakdown,
        "by_date": daily_breakdown,
        "generated_at": datetime.utcnow().isoformat()
    }