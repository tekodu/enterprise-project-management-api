from fastapi import APIRouter, Depends, HTTPException, Request, status
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from pydantic import BaseModel, Field, EmailStr
from datetime import datetime
from enum import Enum
import uuid

from models import MemberCreate, MemberUpdate, MemberResponse
from database import get_database
from auth import get_current_user

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/members", tags=["Members"])


class MemberRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    MEMBER = "member"
    VIEWER = "viewer"


class MemberStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    PENDING = "pending"
    SUSPENDED = "suspended"


class MemberCreateSchema(BaseModel):
    user_id: str = Field(..., description="User ID to add as member")
    project_id: str = Field(..., description="Project ID")
    role: MemberRole = Field(default=MemberRole.MEMBER, description="Member role in project")
    hourly_rate: Optional[float] = Field(None, ge=0, description="Hourly rate for time tracking")
    can_manage_tasks: bool = Field(default=False, description="Permission to manage tasks")
    can_invite_members: bool = Field(default=False, description="Permission to invite members")
    can_view_reports: bool = Field(default=True, description="Permission to view reports")


class MemberUpdateSchema(BaseModel):
    role: Optional[MemberRole] = None
    hourly_rate: Optional[float] = Field(None, ge=0)
    can_manage_tasks: Optional[bool] = None
    can_invite_members: Optional[bool] = None
    can_view_reports: Optional[bool] = None
    status: Optional[MemberStatus] = None


class MemberResponseSchema(BaseModel):
    id: str
    user_id: str
    project_id: str
    role: MemberRole
    status: MemberStatus
    hourly_rate: Optional[float]
    can_manage_tasks: bool
    can_invite_members: bool
    can_view_reports: bool
    joined_at: datetime
    updated_at: datetime
    user_email: Optional[str] = None
    user_name: Optional[str] = None


class MemberListResponse(BaseModel):
    items: List[MemberResponseSchema]
    total: int
    page: int
    page_size: int
    total_pages: int


class MemberStatsResponse(BaseModel):
    member_id: str
    total_tasks_assigned: int
    tasks_completed: int
    tasks_in_progress: int
    tasks_overdue: int
    total_hours_logged: float
    average_task_completion_time: Optional[float]


class BulkMemberAddRequest(BaseModel):
    user_ids: List[str] = Field(..., min_length=1, max_length=50)
    role: MemberRole = Field(default=MemberRole.MEMBER)
    project_id: str


class BulkMemberResponse(BaseModel):
    added: List[str]
    failed: List[dict]
    total_added: int
    total_failed: int


members_db: dict = {}
users_db: dict = {}
projects_db: dict = {}
tasks_db: dict = {}
time_entries_db: dict = {}
audit_log: List[dict] = []


def log_audit(action: str, user_id: str, resource_type: str, resource_id: str, details: dict = None):
    audit_log.append({
        "id": str(uuid.uuid4()),
        "action": action,
        "user_id": user_id,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details or {},
        "timestamp": datetime.utcnow().isoformat()
    })


def check_permission(current_user: dict, required_roles: List[str], project_id: str = None) -> bool:
    if current_user.get("role") == "admin":
        return True
    
    if project_id:
        member_key = f"{current_user['id']}_{project_id}"
        member = members_db.get(member_key)
        if member and member.get("role") in required_roles:
            return True
    
    return current_user.get("role") in required_roles


def sanitize_input(text: str) -> str:
    if not text:
        return text
    dangerous_chars = ["<", ">", "&", '"', "'", "/"]
    for char in dangerous_chars:
        text = text.replace(char, "")
    return text.strip()


@router.post("", response_model=MemberResponseSchema, status_code=status.HTTP_201_CREATED)
@limiter.limit("100/minute")
async def create_member(
    request: Request,
    member_data: MemberCreateSchema,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Add a new member to a project.
    Requires Admin, Manager role or project-level invite permission.
    """
    if not check_permission(current_user, ["admin", "manager"], member_data.project_id):
        existing_member_key = f"{current_user['id']}_{member_data.project_id}"
        existing_member = members_db.get(existing_member_key)
        if not existing_member or not existing_member.get("can_invite_members"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You don't have permission to add members to this project"
            )
    
    project = projects_db.get(member_data.project_id)
    if not project:
        project = db.get("projects", {}).get(member_data.project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {member_data.project_id} not found"
        )
    
    user = users_db.get(member_data.user_id)
    if not user:
        user = db.get("users", {}).get(member_data.user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {member_data.user_id} not found"
        )
    
    member_key = f"{member_data.user_id}_{member_data.project_id}"
    if member_key in members_db:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this project"
        )
    
    member_id = str(uuid.uuid4())
    now = datetime.utcnow()
    
    new_member = {
        "id": member_id,
        "user_id": member_data.user_id,
        "project_id": member_data.project_id,
        "role": member_data.role,
        "status": MemberStatus.ACTIVE,
        "hourly_rate": member_data.hourly_rate,
        "can_manage_tasks": member_data.can_manage_tasks,
        "can_invite_members": member_data.can_invite_members,
        "can_view_reports": member_data.can_view_reports,
        "joined_at": now,
        "updated_at": now,
        "user_email": user.get("email"),
        "user_name": user.get("name", user.get("username"))
    }
    
    members_db[member_key] = new_member
    members_db[member_id] = new_member
    
    log_audit(
        action="member_added",
        user_id=current_user["id"],
        resource_type="member",
        resource_id=member_id,
        details={"project_id": member_data.project_id, "added_user_id": member_data.user_id}
    )
    
    return MemberResponseSchema(**new_member)


@router.get("", response_model=MemberListResponse)
@limiter.limit("100/minute")
async def list_members(
    request: Request,
    project_id: Optional[str] = None,
    role: Optional[MemberRole] = None,
    status: Optional[MemberStatus] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    List members with filtering and pagination.
    Filters: project_id, role, status, search (by name/email).
    """
    if page < 1:
        page = 1
    if page_size < 1:
        page_size = 20
    if page_size > 100:
        page_size = 100
    
    all_members = [m for m in members_db.values() if isinstance(m.get("id"), str) and m.get("user_id")]
    seen_ids = set()
    unique_members = []
    for m in all_members:
        if m["id"] not in seen_ids:
            seen_ids.add(m["id"])
            unique_members.append(m)
    
    filtered_members = unique_members
    
    if project_id:
        if not check_permission(current_user, ["admin", "manager", "member", "viewer"], project_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You don't have access to this project"
            )
        filtered_members = [m for m in filtered_members if m.get("project_id") == project_id]
    
    if role:
        filtered_members = [m for m in filtered_members if m.get("role") == role]
    
    if status:
        filtered_members = [m for m in filtered_members if m.get("status") == status]
    
    if search:
        search_lower = search.lower()
        filtered_members = [
            m for m in filtered_members
            if (m.get("user_name") and search_lower in m["user_name"].lower()) or
               (m.get("user_email") and search_lower in m["user_email"].lower())
        ]
    
    total = len(filtered_members)
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1
    
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated_members = filtered_members[start_idx:end_idx]
    
    return MemberListResponse(
        items=[MemberResponseSchema(**m) for m in paginated_members],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages
    )


@router.get("/{member_id}", response_model=MemberResponseSchema)
@limiter.limit("100/minute")
async def get_member(
    request: Request,
    member_id: str,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Get member details by ID.
    """
    member = members_db.get(member_id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Member with ID {member_id} not found"
        )
    
    if not check_permission(current_user, ["admin", "manager", "member", "viewer"], member.get("project_id")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have access to view this member"
        )
    
    return MemberResponseSchema(**member)


@router.put("/{member_id}", response_model=MemberResponseSchema)
@limiter.limit("100/minute")
async def update_member(
    request: Request,
    member_id: str,
    member_update: MemberUpdateSchema,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Update member details.
    Requires Admin or Manager role.
    """
    member = members_db.get(member_id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Member with ID {member_id} not found"
        )
    
    if not check_permission(current_user, ["admin", "manager"], member.get("project_id")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to update this member"
        )
    
    update_data = member_update.model_dump(exclude_unset=True)
    
    if not update_data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No fields to update"
        )
    
    old_values = {k: member.get(k) for k in update_data.keys()}
    
    for key, value in update_data.items():
        member[key] = value
    
    member["updated_at"] = datetime.utcnow()
    
    member_key = f"{member['user_id']}_{member['project_id']}"
    members_db[member_key] = member
    members_db[member_id] = member
    
    log_audit(
        action="member_updated",
        user_id=current_user["id"],
        resource_type="member",
        resource_id=member_id,
        details={"old_values": old_values, "new_values": update_data}
    )
    
    return MemberResponseSchema(**member)


@router.delete("/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("100/minute")
async def remove_member(
    request: Request,
    member_id: str,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Remove a member from a project.
    Requires Admin or Manager role.
    """
    member = members_db.get(member_id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Member with ID {member_id} not found"
        )
    
    if not check_permission(current_user, ["admin", "manager"], member.get("project_id")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to remove this member"
        )
    
    member_key = f"{member['user_id']}_{member['project_id']}"
    
    if member_key in members_db:
        del members_db[member_key]
    if member_id in members_db:
        del members_db[member_id]
    
    log_audit(
        action="member_removed",
        user_id=current_user["id"],
        resource_type="member",
        resource_id=member_id,
        details={"project_id": member.get("project_id"), "removed_user_id": member.get("user_id")}
    )
    
    return None


@router.get("/{member_id}/stats", response_model=MemberStatsResponse)
@limiter.limit("100/minute")
async def get_member_stats(
    request: Request,
    member_id: str,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Get statistics for a specific member.
    Includes task counts, hours logged, and performance metrics.
    """
    member = members_db.get(member_id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Member with ID {member_id} not found"
        )
    
    if not check_permission(current_user, ["admin", "manager"], member.get("project_id")):
        if current_user["id"] != member.get("user_id"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You don't have permission to view these stats"
            )
    
    user_id = member.get("user_id")
    project_id = member.get("project_id")
    
    user_tasks = [
        t for t in tasks_db.values()
        if t.get("assignee_id") == user_id and t.get("project_id") == project_id
    ]
    
    total_tasks = len(user_tasks)
    completed_tasks = len([t for t in user_tasks if t.get("status") == "completed"])
    in_progress_tasks = len([t for t in user_tasks if t.get("status") == "in_progress"])
    overdue_tasks = len([
        t for t in user_tasks
        if t.get("due_date") and datetime.fromisoformat(t["due_date"]) < datetime.utcnow()
        and t.get("status") != "completed"
    ])
    
    user_time_entries = [
        te for te in time_entries_db.values()
        if te.get("user_id") == user_id and te.get("project_id") == project_id
    ]
    total_hours = sum(te.get("hours", 0) for te in user_time_entries)
    
    avg_completion_time = None
    completed_with_time = [
        t for t in user_tasks
        if t.get("status") == "completed" and t.get("completed_at") and t.get("created_at")
    ]
    if completed_with_time:
        total_time = sum(
            (datetime.fromisoformat(t["completed_at"]) - datetime.fromisoformat(t["created_at"])).total_seconds() / 3600
            for t in completed_with_time
        )
        avg_completion_time = total_time / len(completed_with_time)
    
    return MemberStatsResponse(
        member_id=member_id,
        total_tasks_assigned=total_tasks,
        tasks_completed=completed_tasks,
        tasks_in_progress=in_progress_tasks,
        tasks_overdue=overdue_tasks,
        total_hours_logged=round(total_hours, 2),
        average_task_completion_time=round(avg_completion_time, 2) if avg_completion_time else None
    )


@router.put("/{member_id}/role", response_model=MemberResponseSchema)
@limiter.limit("100/minute")
async def update_member_role(
    request: Request,
    member_id: str,
    role: MemberRole,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Update a member's role in the project.
    Requires Admin role.
    """
    member = members_db.get(member_id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Member with ID {member_id} not found"
        )
    
    if not check_permission(current_user, ["admin"], member.get("project_id")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admins can change member roles"
        )
    
    old_role = member.get("role")
    member["role"] = role
    member["updated_at"] = datetime.utcnow()
    
    if role == MemberRole.MANAGER:
        member["can_manage_tasks"] = True
        member["can_invite_members"] = True
        member["can_view_reports"] = True
    elif role == MemberRole.VIEWER:
        member["can_manage_tasks"] = False
        member["can_invite_members"] = False
        member["can_view_reports"] = True
    
    member_key = f"{member['user_id']}_{member['project_id']}"
    members_db[member_key] = member
    members_db[member_id] = member
    
    log_audit(
        action="member_role_changed",
        user_id=current_user["id"],
        resource_type="member",
        resource_id=member_id,
        details={"old_role": old_role, "new_role": role}
    )
    
    return MemberResponseSchema(**member)


@router.post("/bulk", response_model=BulkMemberResponse)
@limiter.limit("50/minute")
async def bulk_add_members(
    request: Request,
    bulk_request: BulkMemberAddRequest,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Add multiple members to a project at once.
    Requires Admin or Manager role.
    """
    if not check_permission(current_user, ["admin", "manager"], bulk_request.project_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to add members to this project"
        )
    
    project = projects_db.get(bulk_request.project_id)
    if not project:
        project = db.get("projects", {}).get(bulk_request.project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {bulk_request.project_id} not found"
        )
    
    added = []
    failed = []
    
    for user_id in bulk_request.user_ids:
        try:
            user = users_db.get(user_id) or db.get("users", {}).get(user_id)
            if not user:
                failed.append({"user_id": user_id, "reason": "User not found"})
                continue
            
            member_key = f"{user_id}_{bulk_request.project_id}"
            if member_key in members_db:
                failed.append({"user_id": user_id, "reason": "Already a member"})
                continue
            
            member_id = str(uuid.uuid4())
            now = datetime.utcnow()
            
            new_member = {
                "id": member_id,
                "user_id": user_id,
                "project_id": bulk_request.project_id,
                "role": bulk_request.role,
                "status": MemberStatus.ACTIVE,
                "hourly_rate": None,
                "can_manage_tasks": bulk_request.role in [MemberRole.ADMIN, MemberRole.MANAGER],
                "can_invite_members": bulk_request.role in [MemberRole.ADMIN, MemberRole.MANAGER],
                "can_view_reports": True,
                "joined_at": now,
                "updated_at": now,
                "user_email": user.get("email"),
                "user_name": user.get("name", user.get("username"))
            }
            
            members_db[member_key] = new_member
            members_db[member_id] = new_member
            added.append(user_id)
            
        except Exception as e:
            failed.append({"user_id": user_id, "reason": str(e)})
    
    log_audit(
        action="bulk_members_added",
        user_id=current_user["id"],
        resource_type="member",
        resource_id=bulk_request.project_id,
        details={"added_count": len(added), "failed_count": len(failed)}
    )
    
    return BulkMemberResponse(
        added=added,
        failed=failed,
        total_added=len(added),
        total_failed=len(failed)
    )


@router.get("/project/{project_id}", response_model=MemberListResponse)
@limiter.limit("100/minute")
async def get_project_members(
    request: Request,
    project_id: str,
    role: Optional[MemberRole] = None,
    page: int = 1,
    page_size: int = 20,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Get all members of a specific project.
    """
    if not check_permission(current_user, ["admin", "manager", "member", "viewer"], project_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have access to this project"
        )
    
    project = projects_db.get(project_id) or db.get("projects", {}).get(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {project_id} not found"
        )
    
    all_members = [m for m in members_db.values() if m.get("project_id") == project_id]
    
    seen_ids = set()
    unique_members = []
    for m in all_members:
        if m["id"] not in seen_ids:
            seen_ids.add(m["id"])
            unique_members.append(m)
    
    if role:
        unique_members = [m for m in unique_members if m.get("role") == role]
    
    total = len(unique_members)
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1
    
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated_members = unique_members[start_idx:end_idx]
    
    return MemberListResponse(
        items=[MemberResponseSchema(**m) for m in paginated_members],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages
    )


@router.put("/{member_id}/permissions", response_model=MemberResponseSchema)
@limiter.limit("100/minute")
async def update_member_permissions(
    request: Request,
    member_id: str,
    can_manage_tasks: Optional[bool] = None,
    can_invite_members: Optional[bool] = None,
    can_view_reports: Optional[bool] = None,
    current_user: dict = Depends(get_current_user),
    db = Depends(get_database)
):
    """
    Update specific permissions for a member.
    Requires Admin or Manager role.
    """
    member = members_db.get(member_id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Member with ID {member_id} not found"
        )
    
    if not check_permission(current_user, ["admin", "manager"], member.get("project_id")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to update member permissions"
        )
    
    old_permissions = {
        "can_manage_tasks": member.get("can_manage_tasks"),
        "can_invite_members": member.get("can_invite_members"),
        "can_view_reports": member.get("can_view_reports")
    }
    
    if can_manage_tasks is not None:
        member["can_manage_tasks"] = can_manage_tasks
    if can_invite_members is not None:
        member["can_invite_members"] = can_invite_members
    if can_view_reports is not None:
        member["can_view_reports"] = can_view_reports
    
    member["updated_at"] = datetime.utcnow()
    
    member_key = f"{member['user_id']}_{member['project_id']}"
    members_db[member_key] = member
    members_db[member_id] = member
    
    new_permissions = {
        "can_manage_tasks": member.get("can_manage_tasks"),
        "can_invite_members": member.get("can_invite_members"),
        "can_view_reports": member.get("can_view_reports")
    }
    
    log_audit(
        action="member_permissions_updated",
        user_id=current_user["id"],
        resource_type="member",
        resource_id=member_id,
        details={"old_permissions": old_permissions, "new_permissions": new_permissions}
    )
    
    return MemberResponseSchema(**member)