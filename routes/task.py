from fastapi import APIRouter, Depends, HTTPException, Request, status, UploadFile, File, Query
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from pydantic import BaseModel, Field, field_validator
from datetime import datetime
from enum import Enum
import uuid
import re
import html

from models import TaskCreate, TaskUpdate, TaskResponse
from database import get_database
from auth import get_current_user

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/tasks", tags=["Tasks"])


class TaskStatus(str, Enum):
    TODO = "todo"
    IN_PROGRESS = "in_progress"
    IN_REVIEW = "in_review"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


class TaskPriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CommentCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=5000)
    
    @field_validator('content')
    @classmethod
    def sanitize_content(cls, v: str) -> str:
        return html.escape(v.strip())


class CommentResponse(BaseModel):
    id: str
    task_id: str
    user_id: str
    user_name: str
    content: str
    created_at: datetime
    updated_at: Optional[datetime] = None


class AttachmentResponse(BaseModel):
    id: str
    task_id: str
    filename: str
    file_size: int
    content_type: str
    uploaded_by: str
    uploaded_at: datetime
    url: str


class TaskHistoryResponse(BaseModel):
    id: str
    task_id: str
    user_id: str
    user_name: str
    action: str
    field_changed: Optional[str] = None
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    timestamp: datetime


class TaskAssignRequest(BaseModel):
    user_id: str


class TaskStatusUpdate(BaseModel):
    status: TaskStatus


class TaskCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = Field(None, max_length=10000)
    status: TaskStatus = TaskStatus.TODO
    priority: TaskPriority = TaskPriority.MEDIUM
    assignee_id: Optional[str] = None
    due_date: Optional[datetime] = None
    estimated_hours: Optional[float] = Field(None, ge=0, le=10000)
    tags: List[str] = Field(default_factory=list)
    parent_task_id: Optional[str] = None
    
    @field_validator('title', 'description')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return html.escape(v.strip())
    
    @field_validator('tags')
    @classmethod
    def sanitize_tags(cls, v: List[str]) -> List[str]:
        return [html.escape(tag.strip()) for tag in v if tag.strip()]


class TaskUpdateRequest(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=500)
    description: Optional[str] = Field(None, max_length=10000)
    status: Optional[TaskStatus] = None
    priority: Optional[TaskPriority] = None
    assignee_id: Optional[str] = None
    due_date: Optional[datetime] = None
    estimated_hours: Optional[float] = Field(None, ge=0, le=10000)
    tags: Optional[List[str]] = None
    
    @field_validator('title', 'description')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return html.escape(v.strip())


class TaskDetailResponse(BaseModel):
    id: str
    project_id: str
    title: str
    description: Optional[str] = None
    status: TaskStatus
    priority: TaskPriority
    assignee_id: Optional[str] = None
    assignee_name: Optional[str] = None
    reporter_id: str
    reporter_name: str
    due_date: Optional[datetime] = None
    estimated_hours: Optional[float] = None
    actual_hours: float = 0
    tags: List[str] = []
    parent_task_id: Optional[str] = None
    subtask_count: int = 0
    comment_count: int = 0
    attachment_count: int = 0
    created_at: datetime
    updated_at: datetime


def get_user_key(request: Request) -> str:
    user = getattr(request.state, 'current_user', None)
    if user:
        return f"user:{user.get('id', get_remote_address(request))}"
    return get_remote_address(request)


def log_audit(db: dict, user_id: str, action: str, resource_type: str, resource_id: str, details: dict = None):
    audit_entry = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details or {},
        "timestamp": datetime.utcnow(),
        "ip_address": None
    }
    if "audit_logs" not in db:
        db["audit_logs"] = []
    db["audit_logs"].append(audit_entry)


def log_task_history(db: dict, task_id: str, user_id: str, user_name: str, action: str, 
                     field_changed: str = None, old_value: str = None, new_value: str = None):
    history_entry = {
        "id": str(uuid.uuid4()),
        "task_id": task_id,
        "user_id": user_id,
        "user_name": user_name,
        "action": action,
        "field_changed": field_changed,
        "old_value": old_value,
        "new_value": new_value,
        "timestamp": datetime.utcnow()
    }
    if "task_history" not in db:
        db["task_history"] = []
    db["task_history"].append(history_entry)


def create_notification(db: dict, user_id: str, notification_type: str, title: str, message: str, 
                       resource_type: str = None, resource_id: str = None):
    notification = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "type": notification_type,
        "title": title,
        "message": message,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "read": False,
        "created_at": datetime.utcnow()
    }
    if "notifications" not in db:
        db["notifications"] = []
    db["notifications"].append(notification)


def check_project_access(db: dict, project_id: str, user: dict, required_roles: List[str] = None) -> dict:
    projects = db.get("projects", {})
    project = projects.get(project_id)
    
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    if project.get("archived", False):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Project is archived"
        )
    
    user_role = user.get("role", "")
    if user_role == "Admin":
        return project
    
    project_members = db.get("project_members", {})
    member_key = f"{project_id}:{user['id']}"
    member = project_members.get(member_key)
    
    if not member and project.get("owner_id") != user["id"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have access to this project"
        )
    
    if required_roles:
        member_role = member.get("role") if member else ("Owner" if project.get("owner_id") == user["id"] else None)
        if member_role not in required_roles and user_role != "Admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This action requires one of the following roles: {', '.join(required_roles)}"
            )
    
    return project


def check_task_access(db: dict, task_id: str, user: dict, require_edit: bool = False) -> tuple:
    tasks = db.get("tasks", {})
    task = tasks.get(task_id)
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found"
        )
    
    if task.get("deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found"
        )
    
    project = check_project_access(db, task["project_id"], user)
    
    if require_edit:
        user_role = user.get("role", "")
        if user_role == "Viewer":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Viewers cannot modify tasks"
            )
    
    return task, project


@router.get("/{task_id}", response_model=TaskDetailResponse)
@limiter.limit("100/minute")
async def get_task(
    request: Request,
    task_id: str,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user)
    
    users = db.get("users", {})
    assignee = users.get(task.get("assignee_id")) if task.get("assignee_id") else None
    reporter = users.get(task.get("reporter_id", ""))
    
    tasks = db.get("tasks", {})
    subtask_count = sum(1 for t in tasks.values() 
                       if t.get("parent_task_id") == task_id and not t.get("deleted", False))
    
    comments = db.get("task_comments", {})
    comment_count = sum(1 for c in comments.values() if c.get("task_id") == task_id)
    
    attachments = db.get("task_attachments", {})
    attachment_count = sum(1 for a in attachments.values() if a.get("task_id") == task_id)
    
    time_entries = db.get("time_entries", {})
    actual_hours = sum(e.get("hours", 0) for e in time_entries.values() 
                      if e.get("task_id") == task_id)
    
    return TaskDetailResponse(
        id=task["id"],
        project_id=task["project_id"],
        title=task["title"],
        description=task.get("description"),
        status=task.get("status", TaskStatus.TODO),
        priority=task.get("priority", TaskPriority.MEDIUM),
        assignee_id=task.get("assignee_id"),
        assignee_name=assignee.get("name") if assignee else None,
        reporter_id=task.get("reporter_id", ""),
        reporter_name=reporter.get("name", "Unknown") if reporter else "Unknown",
        due_date=task.get("due_date"),
        estimated_hours=task.get("estimated_hours"),
        actual_hours=actual_hours,
        tags=task.get("tags", []),
        parent_task_id=task.get("parent_task_id"),
        subtask_count=subtask_count,
        comment_count=comment_count,
        attachment_count=attachment_count,
        created_at=task["created_at"],
        updated_at=task["updated_at"]
    )


@router.put("/{task_id}", response_model=TaskDetailResponse)
@limiter.limit("100/minute")
async def update_task(
    request: Request,
    task_id: str,
    task_update: TaskUpdateRequest,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user, require_edit=True)
    
    update_data = task_update.model_dump(exclude_unset=True)
    
    if not update_data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No fields to update"
        )
    
    users = db.get("users", {})
    
    if "assignee_id" in update_data and update_data["assignee_id"]:
        assignee = users.get(update_data["assignee_id"])
        if not assignee:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Assignee user not found"
            )
    
    for field, new_value in update_data.items():
        old_value = task.get(field)
        if old_value != new_value:
            log_task_history(
                db, task_id, current_user["id"], current_user.get("name", "Unknown"),
                "field_updated", field, str(old_value) if old_value else None, 
                str(new_value) if new_value else None
            )
    
    task.update(update_data)
    task["updated_at"] = datetime.utcnow()
    
    db["tasks"][task_id] = task
    
    log_audit(db, current_user["id"], "update", "task", task_id, {"fields": list(update_data.keys())})
    
    if "assignee_id" in update_data and update_data["assignee_id"]:
        if update_data["assignee_id"] != current_user["id"]:
            create_notification(
                db, update_data["assignee_id"], "task_assigned",
                "Task Assigned", f"You have been assigned to task: {task['title']}",
                "task", task_id
            )
    
    return await get_task(request, task_id, current_user, db)


@router.delete("/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("100/minute")
async def delete_task(
    request: Request,
    task_id: str,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user, require_edit=True)
    
    user_role = current_user.get("role", "")
    project_members = db.get("project_members", {})
    member_key = f"{task['project_id']}:{current_user['id']}"
    member = project_members.get(member_key)
    
    can_delete = (
        user_role == "Admin" or
        project.get("owner_id") == current_user["id"] or
        task.get("reporter_id") == current_user["id"] or
        (member and member.get("role") in ["Owner", "Manager"])
    )
    
    if not can_delete:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to delete this task"
        )
    
    task["deleted"] = True
    task["deleted_at"] = datetime.utcnow()
    task["deleted_by"] = current_user["id"]
    task["updated_at"] = datetime.utcnow()
    
    db["tasks"][task_id] = task
    
    log_task_history(
        db, task_id, current_user["id"], current_user.get("name", "Unknown"),
        "task_deleted"
    )
    
    log_audit(db, current_user["id"], "delete", "task", task_id)
    
    return None


@router.put("/{task_id}/assign", response_model=TaskDetailResponse)
@limiter.limit("100/minute")
async def assign_task(
    request: Request,
    task_id: str,
    assign_request: TaskAssignRequest,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user, require_edit=True)
    
    users = db.get("users", {})
    assignee = users.get(assign_request.user_id)
    
    if not assignee:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    project_members = db.get("project_members", {})
    member_key = f"{task['project_id']}:{assign_request.user_id}"
    is_member = (
        project_members.get(member_key) or 
        project.get("owner_id") == assign_request.user_id or
        assignee.get("role") == "Admin"
    )
    
    if not is_member:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User is not a member of this project"
        )
    
    old_assignee_id = task.get("assignee_id")
    task["assignee_id"] = assign_request.user_id
    task["updated_at"] = datetime.utcnow()
    
    db["tasks"][task_id] = task
    
    old_assignee = users.get(old_assignee_id) if old_assignee_id else None
    log_task_history(
        db, task_id, current_user["id"], current_user.get("name", "Unknown"),
        "assignee_changed", "assignee_id",
        old_assignee.get("name") if old_assignee else None,
        assignee.get("name")
    )
    
    log_audit(db, current_user["id"], "assign", "task", task_id, 
              {"assignee_id": assign_request.user_id})
    
    if assign_request.user_id != current_user["id"]:
        create_notification(
            db, assign_request.user_id, "task_assigned",
            "Task Assigned", f"You have been assigned to task: {task['title']}",
            "task", task_id
        )
    
    return await get_task(request, task_id, current_user, db)


@router.put("/{task_id}/status", response_model=TaskDetailResponse)
@limiter.limit("100/minute")
async def update_task_status(
    request: Request,
    task_id: str,
    status_update: TaskStatusUpdate,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user, require_edit=True)
    
    old_status = task.get("status", TaskStatus.TODO)
    new_status = status_update.status
    
    if old_status == new_status:
        return await get_task(request, task_id, current_user, db)
    
    task["status"] = new_status
    task["updated_at"] = datetime.utcnow()
    
    if new_status == TaskStatus.COMPLETED:
        task["completed_at"] = datetime.utcnow()
        task["completed_by"] = current_user["id"]
    
    db["tasks"][task_id] = task
    
    log_task_history(
        db, task_id, current_user["id"], current_user.get("name", "Unknown"),
        "status_changed", "status", old_status, new_status
    )
    
    log_audit(db, current_user["id"], "status_change", "task", task_id,
              {"old_status": old_status, "new_status": new_status})
    
    if task.get("reporter_id") and task["reporter_id"] != current_user["id"]:
        create_notification(
            db, task["reporter_id"], "task_status_changed",
            "Task Status Updated", 
            f"Task '{task['title']}' status changed to {new_status}",
            "task", task_id
        )
    
    return await get_task(request, task_id, current_user, db)


@router.post("/{task_id}/comments", response_model=CommentResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("100/minute")
async def add_comment(
    request: Request,
    task_id: str,
    comment: CommentCreate,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user)
    
    comment_id = str(uuid.uuid4())
    now = datetime.utcnow()
    
    new_comment = {
        "id": comment_id,
        "task_id": task_id,
        "user_id": current_user["id"],
        "user_name": current_user.get("name", "Unknown"),
        "content": comment.content,
        "created_at": now,
        "updated_at": None
    }
    
    if "task_comments" not in db:
        db["task_comments"] = {}
    db["task_comments"][comment_id] = new_comment
    
    log_task_history(
        db, task_id, current_user["id"], current_user.get("name", "Unknown"),
        "comment_added"
    )
    
    log_audit(db, current_user["id"], "create", "comment", comment_id, {"task_id": task_id})
    
    if task.get("assignee_id") and task["assignee_id"] != current_user["id"]:
        create_notification(
            db, task["assignee_id"], "task_comment",
            "New Comment", f"New comment on task: {task['title']}",
            "task", task_id
        )
    
    if task.get("reporter_id") and task["reporter_id"] != current_user["id"] and task["reporter_id"] != task.get("assignee_id"):
        create_notification(
            db, task["reporter_id"], "task_comment",
            "New Comment", f"New comment on task: {task['title']}",
            "task", task_id
        )
    
    return CommentResponse(**new_comment)


@router.get("/{task_id}/comments", response_model=List[CommentResponse])
@limiter.limit("100/minute")
async def list_comments(
    request: Request,
    task_id: str,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user)
    
    comments = db.get("task_comments", {})
    task_comments = [c for c in comments.values() if c.get("task_id") == task_id]
    
    task_comments.sort(key=lambda x: x["created_at"], reverse=True)
    
    paginated_comments = task_comments[skip:skip + limit]
    
    return [CommentResponse(**c) for c in paginated_comments]


@router.post("/{task_id}/attachments", response_model=AttachmentResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("50/minute")
async def upload_attachment(
    request: Request,
    task_id: str,
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user, require_edit=True)
    
    max_file_size = 50 * 1024 * 1024
    content = await file.read()
    file_size = len(content)
    
    if file_size > max_file_size:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File size exceeds maximum allowed (50MB)"
        )
    
    allowed_extensions = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.png', '.jpg', '.jpeg', '.gif', '.txt', '.csv', '.zip'}
    filename = file.filename or "unnamed"
    ext = '.' + filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    
    if ext and ext not in allowed_extensions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File type not allowed. Allowed types: {', '.join(allowed_extensions)}"
        )
    
    attachment_id = str(uuid.uuid4())
    now = datetime.utcnow()
    
    safe_filename = re.sub(r'[^\w\-_\.]', '_', filename)
    
    attachment = {
        "id": attachment_id,
        "task_id": task_id,
        "filename": safe_filename,
        "original_filename": filename,
        "file_size": file_size,
        "content_type": file.content_type or "application/octet-stream",
        "uploaded_by": current_user["id"],
        "uploaded_at": now,
        "url": f"/api/v1/attachments/{attachment_id}/download",
        "content": content
    }
    
    if "task_attachments" not in db:
        db["task_attachments"] = {}
    db["task_attachments"][attachment_id] = attachment
    
    log_task_history(
        db, task_id, current_user["id"], current_user.get("name", "Unknown"),
        "attachment_added", "attachment", None, safe_filename
    )
    
    log_audit(db, current_user["id"], "upload", "attachment", attachment_id, 
              {"task_id": task_id, "filename": safe_filename})
    
    return AttachmentResponse(
        id=attachment["id"],
        task_id=attachment["task_id"],
        filename=attachment["filename"],
        file_size=attachment["file_size"],
        content_type=attachment["content_type"],
        uploaded_by=attachment["uploaded_by"],
        uploaded_at=attachment["uploaded_at"],
        url=attachment["url"]
    )


@router.get("/{task_id}/attachments", response_model=List[AttachmentResponse])
@limiter.limit("100/minute")
async def list_attachments(
    request: Request,
    task_id: str,
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user)
    
    attachments = db.get("task_attachments", {})
    task_attachments = [a for a in attachments.values() if a.get("task_id") == task_id]
    
    task_attachments.sort(key=lambda x: x["uploaded_at"], reverse=True)
    
    return [
        AttachmentResponse(
            id=a["id"],
            task_id=a["task_id"],
            filename=a["filename"],
            file_size=a["file_size"],
            content_type=a["content_type"],
            uploaded_by=a["uploaded_by"],
            uploaded_at=a["uploaded_at"],
            url=a["url"]
        )
        for a in task_attachments
    ]


@router.get("/{task_id}/history", response_model=List[TaskHistoryResponse])
@limiter.limit("100/minute")
async def get_task_history(
    request: Request,
    task_id: str,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    db: dict = Depends(get_database)
):
    task, project = check_task_access(db, task_id, current_user)
    
    history = db.get("task_history", [])
    task_history = [h for h in history if h.get("task_id") == task_id]
    
    task_history.sort(key=lambda x: x["timestamp"], reverse=True)
    
    paginated_history = task_history[skip:skip + limit]
    
    return [TaskHistoryResponse(**h) for h in paginated_history]