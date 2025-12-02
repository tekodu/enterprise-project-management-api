from fastapi import APIRouter, Depends, HTTPException, Request, status
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from datetime import datetime
from pydantic import BaseModel, Field
from enum import Enum
import uuid

from models import NotificationCreate, NotificationUpdate, NotificationResponse
from database import get_database
from auth import get_current_user

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/notifications", tags=["Notifications"])


class NotificationType(str, Enum):
    TASK_ASSIGNED = "task_assigned"
    TASK_UPDATED = "task_updated"
    TASK_COMMENTED = "task_commented"
    PROJECT_INVITATION = "project_invitation"
    MENTION = "mention"
    DEADLINE_REMINDER = "deadline_reminder"
    STATUS_CHANGE = "status_change"
    SYSTEM = "system"


class NotificationPreferences(BaseModel):
    email_notifications: bool = True
    push_notifications: bool = True
    task_assigned: bool = True
    task_updated: bool = True
    task_commented: bool = True
    project_invitation: bool = True
    mentions: bool = True
    deadline_reminders: bool = True
    daily_digest: bool = False
    weekly_summary: bool = True


class NotificationPreferencesUpdate(BaseModel):
    email_notifications: Optional[bool] = None
    push_notifications: Optional[bool] = None
    task_assigned: Optional[bool] = None
    task_updated: Optional[bool] = None
    task_commented: Optional[bool] = None
    project_invitation: Optional[bool] = None
    mentions: Optional[bool] = None
    deadline_reminders: Optional[bool] = None
    daily_digest: Optional[bool] = None
    weekly_summary: Optional[bool] = None


class NotificationListResponse(BaseModel):
    notifications: List[NotificationResponse]
    total: int
    unread_count: int
    page: int
    page_size: int


class MarkReadResponse(BaseModel):
    id: str
    read: bool
    read_at: Optional[datetime]


class MarkAllReadResponse(BaseModel):
    marked_count: int
    message: str


class DeleteNotificationResponse(BaseModel):
    id: str
    deleted: bool
    message: str


@router.get("", response_model=NotificationListResponse)
@limiter.limit("100/minute")
async def list_notifications(
    request: Request,
    page: int = 1,
    page_size: int = 20,
    unread_only: bool = False,
    notification_type: Optional[NotificationType] = None,
    current_user: dict = Depends(get_current_user)
):
    """
    List all notifications for the current user with pagination and filtering.
    
    - **page**: Page number (default: 1)
    - **page_size**: Number of items per page (default: 20, max: 100)
    - **unread_only**: Filter to show only unread notifications
    - **notification_type**: Filter by notification type
    """
    db = get_database()
    user_id = current_user["id"]
    
    if page < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Page number must be greater than 0"
        )
    
    if page_size < 1 or page_size > 100:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Page size must be between 1 and 100"
        )
    
    all_notifications = db.get("notifications", {})
    user_notifications = [
        n for n in all_notifications.values()
        if n.get("user_id") == user_id and not n.get("deleted", False)
    ]
    
    if unread_only:
        user_notifications = [n for n in user_notifications if not n.get("read", False)]
    
    if notification_type:
        user_notifications = [
            n for n in user_notifications 
            if n.get("type") == notification_type.value
        ]
    
    user_notifications.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    
    total = len(user_notifications)
    unread_count = len([n for n in user_notifications if not n.get("read", False)])
    
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated_notifications = user_notifications[start_idx:end_idx]
    
    notification_responses = []
    for n in paginated_notifications:
        notification_responses.append(NotificationResponse(
            id=n["id"],
            user_id=n["user_id"],
            type=n["type"],
            title=n["title"],
            message=n["message"],
            read=n.get("read", False),
            read_at=n.get("read_at"),
            data=n.get("data", {}),
            created_at=n["created_at"],
            updated_at=n.get("updated_at")
        ))
    
    return NotificationListResponse(
        notifications=notification_responses,
        total=total,
        unread_count=unread_count,
        page=page,
        page_size=page_size
    )


@router.put("/{notification_id}/read", response_model=MarkReadResponse)
@limiter.limit("100/minute")
async def mark_notification_as_read(
    request: Request,
    notification_id: str,
    current_user: dict = Depends(get_current_user)
):
    """
    Mark a specific notification as read.
    
    - **notification_id**: The ID of the notification to mark as read
    """
    db = get_database()
    user_id = current_user["id"]
    
    notifications = db.get("notifications", {})
    
    if notification_id not in notifications:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Notification with id '{notification_id}' not found"
        )
    
    notification = notifications[notification_id]
    
    if notification.get("user_id") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this notification"
        )
    
    if notification.get("deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Notification with id '{notification_id}' not found"
        )
    
    read_at = datetime.utcnow()
    notification["read"] = True
    notification["read_at"] = read_at.isoformat()
    notification["updated_at"] = read_at.isoformat()
    
    notifications[notification_id] = notification
    db["notifications"] = notifications
    
    return MarkReadResponse(
        id=notification_id,
        read=True,
        read_at=read_at
    )


@router.put("/read-all", response_model=MarkAllReadResponse)
@limiter.limit("100/minute")
async def mark_all_notifications_as_read(
    request: Request,
    current_user: dict = Depends(get_current_user)
):
    """
    Mark all unread notifications as read for the current user.
    """
    db = get_database()
    user_id = current_user["id"]
    
    notifications = db.get("notifications", {})
    
    read_at = datetime.utcnow()
    marked_count = 0
    
    for notification_id, notification in notifications.items():
        if (notification.get("user_id") == user_id and 
            not notification.get("read", False) and 
            not notification.get("deleted", False)):
            notification["read"] = True
            notification["read_at"] = read_at.isoformat()
            notification["updated_at"] = read_at.isoformat()
            marked_count += 1
    
    db["notifications"] = notifications
    
    return MarkAllReadResponse(
        marked_count=marked_count,
        message=f"Successfully marked {marked_count} notification(s) as read"
    )


@router.delete("/{notification_id}", response_model=DeleteNotificationResponse)
@limiter.limit("100/minute")
async def delete_notification(
    request: Request,
    notification_id: str,
    current_user: dict = Depends(get_current_user)
):
    """
    Delete a specific notification (soft delete).
    
    - **notification_id**: The ID of the notification to delete
    """
    db = get_database()
    user_id = current_user["id"]
    
    notifications = db.get("notifications", {})
    
    if notification_id not in notifications:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Notification with id '{notification_id}' not found"
        )
    
    notification = notifications[notification_id]
    
    if notification.get("user_id") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to delete this notification"
        )
    
    if notification.get("deleted", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Notification with id '{notification_id}' not found"
        )
    
    notification["deleted"] = True
    notification["deleted_at"] = datetime.utcnow().isoformat()
    notification["updated_at"] = datetime.utcnow().isoformat()
    
    notifications[notification_id] = notification
    db["notifications"] = notifications
    
    audit_log = {
        "id": str(uuid.uuid4()),
        "action": "notification_deleted",
        "user_id": user_id,
        "resource_type": "notification",
        "resource_id": notification_id,
        "timestamp": datetime.utcnow().isoformat(),
        "ip_address": get_remote_address(request)
    }
    
    audit_logs = db.get("audit_logs", [])
    audit_logs.append(audit_log)
    db["audit_logs"] = audit_logs
    
    return DeleteNotificationResponse(
        id=notification_id,
        deleted=True,
        message="Notification successfully deleted"
    )


@router.get("/preferences", response_model=NotificationPreferences)
@limiter.limit("100/minute")
async def get_notification_preferences(
    request: Request,
    current_user: dict = Depends(get_current_user)
):
    """
    Get notification preferences for the current user.
    """
    db = get_database()
    user_id = current_user["id"]
    
    preferences = db.get("notification_preferences", {})
    
    user_preferences = preferences.get(user_id)
    
    if not user_preferences:
        default_preferences = NotificationPreferences()
        preferences[user_id] = {
            "user_id": user_id,
            "email_notifications": default_preferences.email_notifications,
            "push_notifications": default_preferences.push_notifications,
            "task_assigned": default_preferences.task_assigned,
            "task_updated": default_preferences.task_updated,
            "task_commented": default_preferences.task_commented,
            "project_invitation": default_preferences.project_invitation,
            "mentions": default_preferences.mentions,
            "deadline_reminders": default_preferences.deadline_reminders,
            "daily_digest": default_preferences.daily_digest,
            "weekly_summary": default_preferences.weekly_summary,
            "created_at": datetime.utcnow().isoformat(),
            "updated_at": datetime.utcnow().isoformat()
        }
        db["notification_preferences"] = preferences
        user_preferences = preferences[user_id]
    
    return NotificationPreferences(
        email_notifications=user_preferences.get("email_notifications", True),
        push_notifications=user_preferences.get("push_notifications", True),
        task_assigned=user_preferences.get("task_assigned", True),
        task_updated=user_preferences.get("task_updated", True),
        task_commented=user_preferences.get("task_commented", True),
        project_invitation=user_preferences.get("project_invitation", True),
        mentions=user_preferences.get("mentions", True),
        deadline_reminders=user_preferences.get("deadline_reminders", True),
        daily_digest=user_preferences.get("daily_digest", False),
        weekly_summary=user_preferences.get("weekly_summary", True)
    )


@router.put("/preferences", response_model=NotificationPreferences)
@limiter.limit("100/minute")
async def update_notification_preferences(
    request: Request,
    preferences_update: NotificationPreferencesUpdate,
    current_user: dict = Depends(get_current_user)
):
    """
    Update notification preferences for the current user.
    
    Only provided fields will be updated. Omitted fields will retain their current values.
    """
    db = get_database()
    user_id = current_user["id"]
    
    preferences = db.get("notification_preferences", {})
    
    if user_id not in preferences:
        default_prefs = NotificationPreferences()
        preferences[user_id] = {
            "user_id": user_id,
            "email_notifications": default_prefs.email_notifications,
            "push_notifications": default_prefs.push_notifications,
            "task_assigned": default_prefs.task_assigned,
            "task_updated": default_prefs.task_updated,
            "task_commented": default_prefs.task_commented,
            "project_invitation": default_prefs.project_invitation,
            "mentions": default_prefs.mentions,
            "deadline_reminders": default_prefs.deadline_reminders,
            "daily_digest": default_prefs.daily_digest,
            "weekly_summary": default_prefs.weekly_summary,
            "created_at": datetime.utcnow().isoformat(),
            "updated_at": datetime.utcnow().isoformat()
        }
    
    user_preferences = preferences[user_id]
    
    update_data = preferences_update.model_dump(exclude_unset=True)
    
    for field, value in update_data.items():
        if value is not None:
            user_preferences[field] = value
    
    user_preferences["updated_at"] = datetime.utcnow().isoformat()
    
    preferences[user_id] = user_preferences
    db["notification_preferences"] = preferences
    
    audit_log = {
        "id": str(uuid.uuid4()),
        "action": "notification_preferences_updated",
        "user_id": user_id,
        "resource_type": "notification_preferences",
        "resource_id": user_id,
        "changes": update_data,
        "timestamp": datetime.utcnow().isoformat(),
        "ip_address": get_remote_address(request)
    }
    
    audit_logs = db.get("audit_logs", [])
    audit_logs.append(audit_log)
    db["audit_logs"] = audit_logs
    
    return NotificationPreferences(
        email_notifications=user_preferences.get("email_notifications", True),
        push_notifications=user_preferences.get("push_notifications", True),
        task_assigned=user_preferences.get("task_assigned", True),
        task_updated=user_preferences.get("task_updated", True),
        task_commented=user_preferences.get("task_commented", True),
        project_invitation=user_preferences.get("project_invitation", True),
        mentions=user_preferences.get("mentions", True),
        deadline_reminders=user_preferences.get("deadline_reminders", True),
        daily_digest=user_preferences.get("daily_digest", False),
        weekly_summary=user_preferences.get("weekly_summary", True)
    )