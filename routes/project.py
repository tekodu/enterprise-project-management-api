from fastapi import APIRouter, Depends, HTTPException, Request, status, Query
from auth import get_current_user, get_current_active_user
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from pydantic import BaseModel, Field, field_validator
from datetime import datetime, date
from enum import Enum
import uuid
import re
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/projects", tags=["Projects"])


class UserRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    MEMBER = "member"
    VIEWER = "viewer"


class ProjectStatus(str, Enum):
    PLANNING = "planning"
    ACTIVE = "active"
    ON_HOLD = "on_hold"
    COMPLETED = "completed"
    ARCHIVED = "archived"


class MemberRole(str, Enum):
    OWNER = "owner"
    MANAGER = "manager"
    MEMBER = "member"
    VIEWER = "viewer"


class User(BaseModel):
    id: str
    email: str
    username: str
    role: UserRole
    is_active: bool = True


class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=5000)
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    budget: Optional[float] = Field(None, ge=0)

    @field_validator('name', 'description')
    @classmethod
    def sanitize_text(cls, v):
        if v is None:
            return v
        v = re.sub(r'<[^>]*>', '', v)
        v = v.replace('<', '&lt;').replace('>', '&gt;')
        return v.strip()

    @field_validator('end_date')
    @classmethod
    def validate_end_date(cls, v, info):
        if v and info.data.get('start_date') and v < info.data['start_date']:
            raise ValueError('end_date must be after start_date')
        return v


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=5000)
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    budget: Optional[float] = Field(None, ge=0)

    @field_validator('name', 'description')
    @classmethod
    def sanitize_text(cls, v):
        if v is None:
            return v
        v = re.sub(r'<[^>]*>', '', v)
        v = v.replace('<', '&lt;').replace('>', '&gt;')
        return v.strip()


class ProjectStatusUpdate(BaseModel):
    status: ProjectStatus


class ProjectMemberAdd(BaseModel):
    user_id: str
    role: MemberRole = MemberRole.MEMBER


class ProjectMember(BaseModel):
    user_id: str
    username: str
    email: str
    role: MemberRole
    joined_at: datetime


class ProjectResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    status: ProjectStatus
    start_date: Optional[date]
    end_date: Optional[date]
    budget: Optional[float]
    owner_id: str
    created_at: datetime
    updated_at: datetime
    members: List[ProjectMember] = []


class ProjectListResponse(BaseModel):
    items: List[ProjectResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class ProjectStats(BaseModel):
    project_id: str
    total_tasks: int
    completed_tasks: int
    in_progress_tasks: int
    pending_tasks: int
    overdue_tasks: int
    total_time_logged_hours: float
    budget_used: float
    budget_remaining: Optional[float]
    team_size: int
    completion_percentage: float


class Milestone(BaseModel):
    id: str
    name: str
    description: Optional[str]
    due_date: date
    status: str
    completed_at: Optional[datetime]


class TimelineEvent(BaseModel):
    id: str
    event_type: str
    title: str
    description: Optional[str]
    date: datetime
    user_id: Optional[str]
    user_name: Optional[str]


class ProjectTimeline(BaseModel):
    project_id: str
    milestones: List[Milestone]
    events: List[TimelineEvent]


class InMemoryDatabase:
    def __init__(self):
        self.projects: dict = {}
        self.project_members: dict = {}
        self.users: dict = {}
        self.tasks: dict = {}
        self.time_entries: dict = {}
        self.milestones: dict = {}
        self.audit_logs: list = []
        
        self._seed_data()
    
    def _seed_data(self):
        admin_user = User(
            id="user-001",
            email="admin@example.com",
            username="admin",
            role=UserRole.ADMIN
        )
        manager_user = User(
            id="user-002",
            email="manager@example.com",
            username="manager",
            role=UserRole.MANAGER
        )
        member_user = User(
            id="user-003",
            email="member@example.com",
            username="member",
            role=UserRole.MEMBER
        )
        self.users[admin_user.id] = admin_user
        self.users[manager_user.id] = manager_user
        self.users[member_user.id] = member_user


db = InMemoryDatabase()


def get_database():
    return db


async def get_current_user(request: Request) -> User:
    """Validate JWT token and return current user."""
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization header"
        )
    
    token = auth_header.split(" ")[1]
    
    try:
        # Import from central auth module
        from auth import verify_token, get_user_by_id
        payload = verify_token(token, token_type="access")
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload"
            )
        
        # Get user from database
        user_data = get_user_by_id(user_id)
        if not user_data:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found"
            )
        
        # Convert to User model
        return User(
            id=user_data.get("id"),
            email=user_data.get("email"),
            username=user_data.get("email", "").split("@")[0],
            role=UserRole(user_data.get("role", "member")),
            is_active=user_data.get("is_active", True)
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Token validation failed: {str(e)}"
        )


def check_permission(user: User, required_roles: List[UserRole]):
    if user.role not in required_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions"
        )


def check_project_access(user: User, project_id: str, required_roles: List[MemberRole] = None):
    database = get_database()
    
    if project_id not in database.projects:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    project = database.projects[project_id]
    
    if user.role == UserRole.ADMIN:
        return project
    
    if project.get("owner_id") == user.id:
        return project
    
    member_key = f"{project_id}:{user.id}"
    if member_key in database.project_members:
        member = database.project_members[member_key]
        if required_roles and member["role"] not in [r.value for r in required_roles]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient project permissions"
            )
        return project
    
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied to this project"
    )


def log_audit(user_id: str, action: str, resource_type: str, resource_id: str, details: dict = None):
    database = get_database()
    audit_entry = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details or {},
        "timestamp": datetime.utcnow().isoformat()
    }
    database.audit_logs.append(audit_entry)
    logger.info(f"AUDIT: {action} on {resource_type}/{resource_id} by {user_id}")


@router.post("", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("100/minute")
async def create_project(
    request: Request,
    project_data: ProjectCreate,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    check_permission(current_user, [UserRole.ADMIN, UserRole.MANAGER])
    
    project_id = str(uuid.uuid4())
    now = datetime.utcnow()
    
    project = {
        "id": project_id,
        "name": project_data.name,
        "description": project_data.description,
        "status": ProjectStatus.PLANNING.value,
        "start_date": project_data.start_date.isoformat() if project_data.start_date else None,
        "end_date": project_data.end_date.isoformat() if project_data.end_date else None,
        "budget": project_data.budget,
        "owner_id": current_user.id,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
        "is_archived": False
    }
    
    database.projects[project_id] = project
    
    member_key = f"{project_id}:{current_user.id}"
    database.project_members[member_key] = {
        "project_id": project_id,
        "user_id": current_user.id,
        "role": MemberRole.OWNER.value,
        "joined_at": now.isoformat()
    }
    
    log_audit(current_user.id, "CREATE", "project", project_id, {"name": project_data.name})
    
    members = get_project_members(project_id, database)
    
    return ProjectResponse(
        id=project["id"],
        name=project["name"],
        description=project["description"],
        status=ProjectStatus(project["status"]),
        start_date=date.fromisoformat(project["start_date"]) if project["start_date"] else None,
        end_date=date.fromisoformat(project["end_date"]) if project["end_date"] else None,
        budget=project["budget"],
        owner_id=project["owner_id"],
        created_at=datetime.fromisoformat(project["created_at"]),
        updated_at=datetime.fromisoformat(project["updated_at"]),
        members=members
    )


def get_project_members(project_id: str, database: InMemoryDatabase) -> List[ProjectMember]:
    members = []
    for key, member in database.project_members.items():
        if member["project_id"] == project_id:
            user = database.users.get(member["user_id"])
            if user:
                members.append(ProjectMember(
                    user_id=member["user_id"],
                    username=user.username,
                    email=user.email,
                    role=MemberRole(member["role"]),
                    joined_at=datetime.fromisoformat(member["joined_at"])
                ))
    return members


@router.get("", response_model=ProjectListResponse)
@limiter.limit("100/minute")
async def list_projects(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[ProjectStatus] = None,
    start_date_from: Optional[date] = None,
    start_date_to: Optional[date] = None,
    search: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    projects = []
    
    for project_id, project in database.projects.items():
        if project.get("is_archived", False):
            continue
        
        if current_user.role != UserRole.ADMIN:
            member_key = f"{project_id}:{current_user.id}"
            if project["owner_id"] != current_user.id and member_key not in database.project_members:
                continue
        
        if status and project["status"] != status.value:
            continue
        
        if start_date_from and project.get("start_date"):
            proj_start = date.fromisoformat(project["start_date"])
            if proj_start < start_date_from:
                continue
        
        if start_date_to and project.get("start_date"):
            proj_start = date.fromisoformat(project["start_date"])
            if proj_start > start_date_to:
                continue
        
        if search:
            search_lower = search.lower()
            if search_lower not in project["name"].lower() and \
               (not project.get("description") or search_lower not in project["description"].lower()):
                continue
        
        projects.append(project)
    
    projects.sort(key=lambda x: x["created_at"], reverse=True)
    
    total = len(projects)
    total_pages = (total + page_size - 1) // page_size
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated_projects = projects[start_idx:end_idx]
    
    response_items = []
    for project in paginated_projects:
        members = get_project_members(project["id"], database)
        response_items.append(ProjectResponse(
            id=project["id"],
            name=project["name"],
            description=project["description"],
            status=ProjectStatus(project["status"]),
            start_date=date.fromisoformat(project["start_date"]) if project.get("start_date") else None,
            end_date=date.fromisoformat(project["end_date"]) if project.get("end_date") else None,
            budget=project.get("budget"),
            owner_id=project["owner_id"],
            created_at=datetime.fromisoformat(project["created_at"]),
            updated_at=datetime.fromisoformat(project["updated_at"]),
            members=members
        ))
    
    return ProjectListResponse(
        items=response_items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages
    )


@router.get("/{project_id}", response_model=ProjectResponse)
@limiter.limit("100/minute")
async def get_project(
    request: Request,
    project_id: str,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id)
    
    members = get_project_members(project_id, database)
    
    return ProjectResponse(
        id=project["id"],
        name=project["name"],
        description=project["description"],
        status=ProjectStatus(project["status"]),
        start_date=date.fromisoformat(project["start_date"]) if project.get("start_date") else None,
        end_date=date.fromisoformat(project["end_date"]) if project.get("end_date") else None,
        budget=project.get("budget"),
        owner_id=project["owner_id"],
        created_at=datetime.fromisoformat(project["created_at"]),
        updated_at=datetime.fromisoformat(project["updated_at"]),
        members=members
    )


@router.put("/{project_id}", response_model=ProjectResponse)
@limiter.limit("100/minute")
async def update_project(
    request: Request,
    project_id: str,
    project_data: ProjectUpdate,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id, [MemberRole.OWNER, MemberRole.MANAGER])
    
    update_data = project_data.model_dump(exclude_unset=True)
    
    if "start_date" in update_data and update_data["start_date"]:
        update_data["start_date"] = update_data["start_date"].isoformat()
    if "end_date" in update_data and update_data["end_date"]:
        update_data["end_date"] = update_data["end_date"].isoformat()
    
    for key, value in update_data.items():
        project[key] = value
    
    project["updated_at"] = datetime.utcnow().isoformat()
    database.projects[project_id] = project
    
    log_audit(current_user.id, "UPDATE", "project", project_id, update_data)
    
    members = get_project_members(project_id, database)
    
    return ProjectResponse(
        id=project["id"],
        name=project["name"],
        description=project["description"],
        status=ProjectStatus(project["status"]),
        start_date=date.fromisoformat(project["start_date"]) if project.get("start_date") else None,
        end_date=date.fromisoformat(project["end_date"]) if project.get("end_date") else None,
        budget=project.get("budget"),
        owner_id=project["owner_id"],
        created_at=datetime.fromisoformat(project["created_at"]),
        updated_at=datetime.fromisoformat(project["updated_at"]),
        members=members
    )


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("100/minute")
async def archive_project(
    request: Request,
    project_id: str,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id, [MemberRole.OWNER])
    
    if current_user.role not in [UserRole.ADMIN, UserRole.MANAGER] and project["owner_id"] != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only project owner or admin can archive the project"
        )
    
    project["is_archived"] = True
    project["status"] = ProjectStatus.ARCHIVED.value
    project["updated_at"] = datetime.utcnow().isoformat()
    database.projects[project_id] = project
    
    log_audit(current_user.id, "ARCHIVE", "project", project_id)
    
    return None


@router.post("/{project_id}/members", response_model=ProjectMember, status_code=status.HTTP_201_CREATED)
@limiter.limit("100/minute")
async def add_project_member(
    request: Request,
    project_id: str,
    member_data: ProjectMemberAdd,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id, [MemberRole.OWNER, MemberRole.MANAGER])
    
    if member_data.user_id not in database.users:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    member_key = f"{project_id}:{member_data.user_id}"
    if member_key in database.project_members:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this project"
        )
    
    user = database.users[member_data.user_id]
    now = datetime.utcnow()
    
    database.project_members[member_key] = {
        "project_id": project_id,
        "user_id": member_data.user_id,
        "role": member_data.role.value,
        "joined_at": now.isoformat()
    }
    
    log_audit(current_user.id, "ADD_MEMBER", "project", project_id, {
        "user_id": member_data.user_id,
        "role": member_data.role.value
    })
    
    return ProjectMember(
        user_id=member_data.user_id,
        username=user.username,
        email=user.email,
        role=member_data.role,
        joined_at=now
    )


@router.delete("/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("100/minute")
async def remove_project_member(
    request: Request,
    project_id: str,
    user_id: str,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id, [MemberRole.OWNER, MemberRole.MANAGER])
    
    member_key = f"{project_id}:{user_id}"
    if member_key not in database.project_members:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Member not found in project"
        )
    
    member = database.project_members[member_key]
    if member["role"] == MemberRole.OWNER.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot remove project owner"
        )
    
    del database.project_members[member_key]
    
    log_audit(current_user.id, "REMOVE_MEMBER", "project", project_id, {"user_id": user_id})
    
    return None


@router.get("/{project_id}/stats", response_model=ProjectStats)
@limiter.limit("100/minute")
async def get_project_stats(
    request: Request,
    project_id: str,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id)
    
    total_tasks = 0
    completed_tasks = 0
    in_progress_tasks = 0
    pending_tasks = 0
    overdue_tasks = 0
    
    now = datetime.utcnow()
    
    for task_id, task in database.tasks.items():
        if task.get("project_id") == project_id:
            total_tasks += 1
            task_status = task.get("status", "pending")
            
            if task_status == "completed":
                completed_tasks += 1
            elif task_status == "in_progress":
                in_progress_tasks += 1
            else:
                pending_tasks += 1
            
            if task.get("due_date") and task_status != "completed":
                due_date = datetime.fromisoformat(task["due_date"])
                if due_date < now:
                    overdue_tasks += 1
    
    total_time_hours = 0.0
    for entry_id, entry in database.time_entries.items():
        if entry.get("project_id") == project_id:
            total_time_hours += entry.get("hours", 0)
    
    team_size = sum(1 for key in database.project_members if key.startswith(f"{project_id}:"))
    
    budget = project.get("budget")
    budget_used = total_time_hours * 100
    budget_remaining = budget - budget_used if budget else None
    
    completion_percentage = (completed_tasks / total_tasks * 100) if total_tasks > 0 else 0.0
    
    return ProjectStats(
        project_id=project_id,
        total_tasks=total_tasks,
        completed_tasks=completed_tasks,
        in_progress_tasks=in_progress_tasks,
        pending_tasks=pending_tasks,
        overdue_tasks=overdue_tasks,
        total_time_logged_hours=total_time_hours,
        budget_used=budget_used,
        budget_remaining=budget_remaining,
        team_size=team_size,
        completion_percentage=round(completion_percentage, 2)
    )


@router.put("/{project_id}/status", response_model=ProjectResponse)
@limiter.limit("100/minute")
async def update_project_status(
    request: Request,
    project_id: str,
    status_data: ProjectStatusUpdate,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id, [MemberRole.OWNER, MemberRole.MANAGER])
    
    old_status = project["status"]
    project["status"] = status_data.status.value
    project["updated_at"] = datetime.utcnow().isoformat()
    database.projects[project_id] = project
    
    log_audit(current_user.id, "UPDATE_STATUS", "project", project_id, {
        "old_status": old_status,
        "new_status": status_data.status.value
    })
    
    members = get_project_members(project_id, database)
    
    return ProjectResponse(
        id=project["id"],
        name=project["name"],
        description=project["description"],
        status=ProjectStatus(project["status"]),
        start_date=date.fromisoformat(project["start_date"]) if project.get("start_date") else None,
        end_date=date.fromisoformat(project["end_date"]) if project.get("end_date") else None,
        budget=project.get("budget"),
        owner_id=project["owner_id"],
        created_at=datetime.fromisoformat(project["created_at"]),
        updated_at=datetime.fromisoformat(project["updated_at"]),
        members=members
    )


@router.get("/{project_id}/timeline", response_model=ProjectTimeline)
@limiter.limit("100/minute")
async def get_project_timeline(
    request: Request,
    project_id: str,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id)
    
    milestones = []
    for milestone_id, milestone in database.milestones.items():
        if milestone.get("project_id") == project_id:
            milestones.append(Milestone(
                id=milestone["id"],
                name=milestone["name"],
                description=milestone.get("description"),
                due_date=date.fromisoformat(milestone["due_date"]),
                status=milestone.get("status", "pending"),
                completed_at=datetime.fromisoformat(milestone["completed_at"]) if milestone.get("completed_at") else None
            ))
    
    milestones.sort(key=lambda x: x.due_date)
    
    events = []
    
    events.append(TimelineEvent(
        id=str(uuid.uuid4()),
        event_type="project_created",
        title="Project Created",
        description=f"Project '{project['name']}' was created",
        date=datetime.fromisoformat(project["created_at"]),
        user_id=project["owner_id"],
        user_name=database.users.get(project["owner_id"], User(id="", email="", username="Unknown", role=UserRole.MEMBER)).username
    ))
    
    for audit in database.audit_logs:
        if audit.get("resource_type") == "project" and audit.get("resource_id") == project_id:
            user = database.users.get(audit["user_id"])
            events.append(TimelineEvent(
                id=audit["id"],
                event_type=audit["action"].lower(),
                title=f"Project {audit['action'].replace('_', ' ').title()}",
                description=str(audit.get("details", {})),
                date=datetime.fromisoformat(audit["timestamp"]),
                user_id=audit["user_id"],
                user_name=user.username if user else "Unknown"
            ))
    
    events.sort(key=lambda x: x.date, reverse=True)
    
    return ProjectTimeline(
        project_id=project_id,
        milestones=milestones,
        events=events[:50]
    )


@router.get("/{project_id}/time-report")
@limiter.limit("100/minute")
async def get_project_time_report(
    request: Request,
    project_id: str,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    current_user: User = Depends(get_current_user),
    database: InMemoryDatabase = Depends(get_database)
):
    project = check_project_access(current_user, project_id)
    
    time_entries = []
    total_hours = 0.0
    hours_by_user = {}
    hours_by_task = {}
    
    for entry_id, entry in database.time_entries.items():
        if entry.get("project_id") != project_id:
            continue
        
        entry_date = date.fromisoformat(entry["date"]) if entry.get("date") else None
        
        if start_date and entry_date and entry_date < start_date:
            continue
        if end_date and entry_date and entry_date > end_date:
            continue
        
        hours = entry.get("hours", 0)
        total_hours += hours
        
        user_id = entry.get("user_id")
        if user_id:
            hours_by_user[user_id] = hours_by_user.get(user_id, 0) + hours
        
        task_id = entry.get("task_id")
        if task_id:
            hours_by_task[task_id] = hours_by_task.get(task_id, 0) + hours
        
        time_entries.append(entry)
    
    user_breakdown = []
    for user_id, hours in hours_by_user.items():
        user = database.users.get(user_id)
        user_breakdown.append({
            "user_id": user_id,
            "username": user.username if user else "Unknown",
            "hours": hours
        })
    
    return {
        "project_id": project_id,
        "project_name": project["name"],
        "total_hours": total_hours,
        "start_date": start_date.isoformat() if start_date else None,
        "end_date": end_date.isoformat() if end_date else None,
        "entries_count": len(time_entries),
        "hours_by_user": user_breakdown,
        "hours_by_task": hours_by_task
    }