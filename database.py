from collections import deque
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta, timezone
import uuid
from passlib.context import CryptContext
import threading
from enum import Enum

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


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


class TaskStatus(str, Enum):
    TODO = "todo"
    IN_PROGRESS = "in_progress"
    IN_REVIEW = "in_review"
    COMPLETED = "completed"
    BLOCKED = "blocked"


class TaskPriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class NotificationType(str, Enum):
    TASK_ASSIGNED = "task_assigned"
    TASK_UPDATED = "task_updated"
    COMMENT_ADDED = "comment_added"
    PROJECT_INVITATION = "project_invitation"
    DEADLINE_REMINDER = "deadline_reminder"
    MENTION = "mention"


class DatabaseError(Exception):
    """Base database error"""
    pass


class NotFoundError(DatabaseError):
    """Resource not found"""
    pass


class DuplicateError(DatabaseError):
    """Duplicate resource"""
    pass


class ValidationError(DatabaseError):
    """Validation error"""
    pass


class AuthorizationError(DatabaseError):
    """Authorization error"""
    pass


class InMemoryDatabase:
    def __init__(self):
        self._lock = threading.RLock()
        
        # Primary storage
        self._users: Dict[str, Dict[str, Any]] = {}
        self._projects: Dict[str, Dict[str, Any]] = {}
        self._tasks: Dict[str, Dict[str, Any]] = {}
        self._members: Dict[str, Dict[str, Any]] = {}  # Project memberships
        self._time_entries: Dict[str, Dict[str, Any]] = {}
        self._comments: Dict[str, Dict[str, Any]] = {}
        self._attachments: Dict[str, Dict[str, Any]] = {}
        self._notifications: Dict[str, Dict[str, Any]] = {}
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._api_keys: Dict[str, Dict[str, Any]] = {}
        self._task_history: Dict[str, List[Dict[str, Any]]] = {}
        self._audit_logs: List[Dict[str, Any]] = []
        self._milestones: Dict[str, Dict[str, Any]] = {}
        self._notification_preferences: Dict[str, Dict[str, Any]] = {}
        
        # Token management
        self._blacklisted_tokens: set = set()
        self._refresh_tokens: Dict[str, Dict[str, Any]] = {}
        self._password_reset_tokens: Dict[str, Dict[str, Any]] = {}
        self._email_verification_tokens: Dict[str, Dict[str, Any]] = {}
        
        # Rate limiting
        self._rate_limits: Dict[str, deque] = {}
        
        # Indexes for faster lookups
        self._email_index: Dict[str, str] = {}  # email -> user_id
        self._project_tasks_index: Dict[str, List[str]] = {}  # project_id -> [task_ids]
        self._user_tasks_index: Dict[str, List[str]] = {}  # user_id -> [task_ids]
        self._project_members_index: Dict[str, List[str]] = {}  # project_id -> [member_ids]
        self._user_projects_index: Dict[str, List[str]] = {}  # user_id -> [project_ids]
        self._task_comments_index: Dict[str, List[str]] = {}  # task_id -> [comment_ids]
        self._task_attachments_index: Dict[str, List[str]] = {}  # task_id -> [attachment_ids]
        self._user_notifications_index: Dict[str, List[str]] = {}  # user_id -> [notification_ids]
        self._user_time_entries_index: Dict[str, List[str]] = {}  # user_id -> [time_entry_ids]
        self._project_time_entries_index: Dict[str, List[str]] = {}  # project_id -> [time_entry_ids]
        self._api_key_index: Dict[str, str] = {}  # api_key -> api_key_id

    def _generate_id(self) -> str:
        return str(uuid.uuid4())

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def _hash_password(self, password: str) -> str:
        return pwd_context.hash(password)

    def _verify_password(self, plain_password: str, hashed_password: str) -> bool:
        return pwd_context.verify(plain_password, hashed_password)

    def _sanitize_input(self, text: str) -> str:
        """Basic XSS protection"""
        if not text:
            return text
        dangerous_chars = {'<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#x27;', '/': '&#x2F;'}
        for char, replacement in dangerous_chars.items():
            text = text.replace(char, replacement)
        return text

    def _add_audit_log(self, action: str, resource_type: str, resource_id: str, 
                       user_id: Optional[str], details: Optional[Dict] = None):
        log_entry = {
            "id": self._generate_id(),
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "user_id": user_id,
            "details": details or {},
            "timestamp": self._now().isoformat()
        }
        self._audit_logs.append(log_entry)

    # ==================== USER MANAGEMENT ====================

    def create_user(self, email: str, password: str, first_name: str, last_name: str,
                    role: str = UserRole.MEMBER, **kwargs) -> Dict[str, Any]:
        with self._lock:
            email = email.lower().strip()
            
            if email in self._email_index:
                raise DuplicateError(f"User with email {email} already exists")
            
            if len(password) < 8:
                raise ValidationError("Password must be at least 8 characters")
            
            user_id = self._generate_id()
            now = self._now()
            
            user = {
                "id": user_id,
                "email": email,
                "password_hash": self._hash_password(password),
                "first_name": self._sanitize_input(first_name),
                "last_name": self._sanitize_input(last_name),
                "role": role,
                "is_active": True,
                "is_verified": False,
                "is_deleted": False,
                "avatar_url": kwargs.get("avatar_url"),
                "phone": kwargs.get("phone"),
                "department": kwargs.get("department"),
                "job_title": kwargs.get("job_title"),
                "timezone": kwargs.get("timezone", "UTC"),
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "last_login": None,
                "deleted_at": None
            }
            
            self._users[user_id] = user
            self._email_index[email] = user_id
            self._user_tasks_index[user_id] = []
            self._user_projects_index[user_id] = []
            self._user_notifications_index[user_id] = []
            self._user_time_entries_index[user_id] = []
            
            # Create default notification preferences
            self._notification_preferences[user_id] = {
                "user_id": user_id,
                "email_notifications": True,
                "push_notifications": True,
                "task_assigned": True,
                "task_updated": True,
                "comment_added": True,
                "project_invitation": True,
                "deadline_reminder": True,
                "mention": True,
                "created_at": now.isoformat(),
                "updated_at": now.isoformat()
            }
            
            self._add_audit_log("create", "user", user_id, user_id, {"email": email})
            
            return self._get_user_response(user)

    def get_user(self, user_id: str, include_deleted: bool = False) -> Dict[str, Any]:
        with self._lock:
            if user_id not in self._users:
                raise NotFoundError(f"User {user_id} not found")
            
            user = self._users[user_id]
            
            if user["is_deleted"] and not include_deleted:
                raise NotFoundError(f"User {user_id} not found")
            
            return self._get_user_response(user)

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            email = email.lower().strip()
            user_id = self._email_index.get(email)
            
            if not user_id:
                return None
            
            user = self._users.get(user_id)
            if not user or user["is_deleted"]:
                return None
            
            return user.copy()

    def list_users(self, skip: int = 0, limit: int = 20, 
                   role: Optional[str] = None, is_active: Optional[bool] = None,
                   search: Optional[str] = None, include_deleted: bool = False) -> Tuple[List[Dict], int]:
        with self._lock:
            users = []
            
            for user in self._users.values():
                if user["is_deleted"] and not include_deleted:
                    continue
                
                if role and user["role"] != role:
                    continue
                
                if is_active is not None and user["is_active"] != is_active:
                    continue
                
                if search:
                    search_lower = search.lower()
                    if (search_lower not in user["email"].lower() and
                        search_lower not in user["first_name"].lower() and
                        search_lower not in user["last_name"].lower()):
                        continue
                
                users.append(self._get_user_response(user))
            
            users.sort(key=lambda x: x["created_at"], reverse=True)
            total = len(users)
            
            return users[skip:skip + limit], total

    def update_user(self, user_id: str, **kwargs) -> Dict[str, Any]:
        with self._lock:
            if user_id not in self._users:
                raise NotFoundError(f"User {user_id} not found")
            
            user = self._users[user_id]
            
            if user["is_deleted"]:
                raise NotFoundError(f"User {user_id} not found")
            
            updatable_fields = ["first_name", "last_name", "phone", "department", 
                               "job_title", "timezone", "avatar_url", "is_active", "role"]
            
            for field in updatable_fields:
                if field in kwargs and kwargs[field] is not None:
                    if field in ["first_name", "last_name", "department", "job_title"]:
                        user[field] = self._sanitize_input(kwargs[field])
                    else:
                        user[field] = kwargs[field]
            
            if "password" in kwargs and kwargs["password"]:
                if len(kwargs["password"]) < 8:
                    raise ValidationError("Password must be at least 8 characters")
                user["password_hash"] = self._hash_password(kwargs["password"])
            
            user["updated_at"] = self._now().isoformat()
            
            self._add_audit_log("update", "user", user_id, kwargs.get("updated_by", user_id))
            
            return self._get_user_response(user)

    def delete_user(self, user_id: str, deleted_by: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if user_id not in self._users:
                raise NotFoundError(f"User {user_id} not found")
            
            user = self._users[user_id]
            
            if user["is_deleted"]:
                raise NotFoundError(f"User {user_id} not found")
            
            now = self._now()
            user["is_deleted"] = True
            user["is_active"] = False
            user["deleted_at"] = now.isoformat()
            user["updated_at"] = now.isoformat()
            
            self._add_audit_log("delete", "user", user_id, deleted_by or user_id)
            
            return self._get_user_response(user)

    def _get_user_response(self, user: Dict[str, Any]) -> Dict[str, Any]:
        response = user.copy()
        response.pop("password_hash", None)
        return response

    def verify_user_password(self, user_id: str, password: str) -> bool:
        with self._lock:
            if user_id not in self._users:
                return False
            
            user = self._users[user_id]
            return self._verify_password(password, user["password_hash"])

    def update_last_login(self, user_id: str):
        with self._lock:
            if user_id in self._users:
                self._users[user_id]["last_login"] = self._now().isoformat()

    def verify_user_email(self, user_id: str):
        with self._lock:
            if user_id in self._users:
                self._users[user_id]["is_verified"] = True
                self._users[user_id]["updated_at"] = self._now().isoformat()

    # ==================== SESSION MANAGEMENT ====================

    def create_session(self, user_id: str, access_token: str, refresh_token: str,
                       ip_address: Optional[str] = None, user_agent: Optional[str] = None,
                       expires_at: Optional[datetime] = None) -> Dict[str, Any]:
        with self._lock:
            session_id = self._generate_id()
            now = self._now()
            
            session = {
                "id": session_id,
                "user_id": user_id,
                "access_token": access_token,
                "refresh_token": refresh_token,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "is_active": True,
                "created_at": now.isoformat(),
                "expires_at": expires_at.isoformat() if expires_at else None,
                "last_activity": now.isoformat()
            }
            
            self._sessions[session_id] = session
            self._refresh_tokens[refresh_token] = {
                "session_id": session_id,
                "user_id": user_id,
                "created_at": now.isoformat(),
                "expires_at": expires_at.isoformat() if expires_at else None
            }
            
            return session

    def get_session(self, session_id: str) -> Dict[str, Any]:
        with self._lock:
            if session_id not in self._sessions:
                raise NotFoundError(f"Session {session_id} not found")
            return self._sessions[session_id].copy()

    def get_session_by_refresh_token(self, refresh_token: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            token_data = self._refresh_tokens.get(refresh_token)
            if not token_data:
                return None
            
            session = self._sessions.get(token_data["session_id"])
            if not session or not session["is_active"]:
                return None
            
            return session.copy()

    def list_sessions(self, user_id: str, skip: int = 0, limit: int = 20) -> Tuple[List[Dict], int]:
        with self._lock:
            sessions = [s.copy() for s in self._sessions.values() 
                       if s["user_id"] == user_id and s["is_active"]]
            sessions.sort(key=lambda x: x["created_at"], reverse=True)
            total = len(sessions)
            return sessions[skip:skip + limit], total

    def update_session(self, session_id: str, **kwargs) -> Dict[str, Any]:
        with self._lock:
            if session_id not in self._sessions:
                raise NotFoundError(f"Session {session_id} not found")
            
            session = self._sessions[session_id]
            
            for key, value in kwargs.items():
                if key in session:
                    session[key] = value
            
            session["last_activity"] = self._now().isoformat()
            
            return session.copy()

    def delete_session(self, session_id: str) -> Dict[str, Any]:
        with self._lock:
            if session_id not in self._sessions:
                raise NotFoundError(f"Session {session_id} not found")
            
            session = self._sessions[session_id]
            session["is_active"] = False
            
            # Blacklist the tokens
            self._blacklisted_tokens.add(session["access_token"])
            if session["refresh_token"] in self._refresh_tokens:
                del self._refresh_tokens[session["refresh_token"]]
            
            return session.copy()

    def blacklist_token(self, token: str):
        with self._lock:
            self._blacklisted_tokens.add(token)

    def is_token_blacklisted(self, token: str) -> bool:
        with self._lock:
            return token in self._blacklisted_tokens

    def invalidate_user_sessions(self, user_id: str):
        with self._lock:
            for session in self._sessions.values():
                if session["user_id"] == user_id and session["is_active"]:
                    session["is_active"] = False
                    self._blacklisted_tokens.add(session["access_token"])
                    if session["refresh_token"] in self._refresh_tokens:
                        del self._refresh_tokens[session["refresh_token"]]

    # ==================== PASSWORD RESET ====================

    def create_password_reset_token(self, user_id: str, token: str, 
                                    expires_at: datetime) -> Dict[str, Any]:
        with self._lock:
            now = self._now()
            token_data = {
                "token": token,
                "user_id": user_id,
                "created_at": now.isoformat(),
                "expires_at": expires_at.isoformat(),
                "used": False
            }
            self._password_reset_tokens[token] = token_data
            return token_data

    def get_password_reset_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._password_reset_tokens.get(token)

    def use_password_reset_token(self, token: str):
        with self._lock:
            if token in self._password_reset_tokens:
                self._password_reset_tokens[token]["used"] = True

    def create_email_verification_token(self, user_id: str, token: str,
                                        expires_at: datetime) -> Dict[str, Any]:
        with self._lock:
            now = self._now()
            token_data = {
                "token": token,
                "user_id": user_id,
                "created_at": now.isoformat(),
                "expires_at": expires_at.isoformat(),
                "used": False
            }
            self._email_verification_tokens[token] = token_data
            return token_data

    def get_email_verification_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._email_verification_tokens.get(token)

    def use_email_verification_token(self, token: str):
        with self._lock:
            if token in self._email_verification_tokens:
                self._email_verification_tokens[token]["used"] = True

    # ==================== API KEY MANAGEMENT ====================

    def create_api_key(self, user_id: str, name: str, key: str, 
                       permissions: List[str] = None) -> Dict[str, Any]:
        with self._lock:
            api_key_id = self._generate_id()
            now = self._now()
            
            api_key_data = {
                "id": api_key_id,
                "user_id": user_id,
                "name": self._sanitize_input(name),
                "key_hash": self._hash_password(key),
                "key_prefix": key[:8],
                "permissions": permissions or [],
                "is_active": True,
                "created_at": now.isoformat(),
                "last_used": None
            }
            
            self._api_keys[api_key_id] = api_key_data
            self._api_key_index[key] = api_key_id
            
            return api_key_data

    def get_api_key_by_key(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            api_key_id = self._api_key_index.get(key)
            if not api_key_id:
                return None
            
            api_key_data = self._api_keys.get(api_key_id)
            if not api_key_data or not api_key_data["is_active"]:
                return None
            
            api_key_data["last_used"] = self._now().isoformat()
            return api_key_data.copy()

    # ==================== PROJECT MANAGEMENT ====================

    def create_project(self, name: str, owner_id: str, description: Optional[str] = None,
                       **kwargs) -> Dict[str, Any]:
        with self._lock:
            project_id = self._generate_id()
            now = self._now()
            
            project = {
                "id": project_id,
                "name": self._sanitize_input(name),
                "description": self._sanitize_input(description) if description else None,
                "owner_id": owner_id,
                "status": kwargs.get("status", ProjectStatus.PLANNING),
                "priority": kwargs.get("priority", "medium"),
                "start_date": kwargs.get("start_date"),
                "end_date": kwargs.get("end_date"),
                "budget": kwargs.get("budget"),
                "is_archived": False,
                "tags": kwargs.get("tags", []),
                "settings": kwargs.get("settings", {}),
                "created_at": now.isoformat(),
                "updated_at": now.isoformat()
            }
            
            self._projects[project_id] = project
            self._project_tasks_index[project_id] = []
            self._project_members_index[project_id] = []
            self._project_time_entries_index[project_id] = []
            
            # Add owner as a member
            self._add_project_member(project_id, owner_id, "owner")
            
            self._add_audit_log("create", "project", project_id, owner_id, {"name": name})
            
            return project.copy()

    def get_project(self, project_id: str, include_archived: bool = False) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            project = self._projects[project_id]
            
            if project["is_archived"] and not include_archived:
                raise NotFoundError(f"Project {project_id} not found")
            
            result = project.copy()
            result["members"] = self._get_project_members(project_id)
            result["task_count"] = len(self._project_tasks_index.get(project_id, []))
            
            return result

    def list_projects(self, skip: int = 0, limit: int = 20,
                      status: Optional[str] = None, owner_id: Optional[str] = None,
                      user_id: Optional[str] = None, start_date: Optional[str] = None,
                      end_date: Optional[str] = None, search: Optional[str] = None,
                      include_archived: bool = False) -> Tuple[List[Dict], int]:
        with self._lock:
            projects = []
            
            for project in self._projects.values():
                if project["is_archived"] and not include_archived:
                    continue
                
                if status and project["status"] != status:
                    continue
                
                if owner_id and project["owner_id"] != owner_id:
                    continue
                
                if user_id:
                    member_ids = [m["user_id"] for m in self._get_project_members(project["id"])]
                    if user_id not in member_ids:
                        continue
                
                if start_date and project.get("start_date"):
                    if project["start_date"] < start_date:
                        continue
                
                if end_date and project.get("end_date"):
                    if project["end_date"] > end_date:
                        continue
                
                if search:
                    search_lower = search.lower()
                    if (search_lower not in project["name"].lower() and
                        (not project["description"] or search_lower not in project["description"].lower())):
                        continue
                
                result = project.copy()
                result["member_count"] = len(self._project_members_index.get(project["id"], []))
                result["task_count"] = len(self._project_tasks_index.get(project["id"], []))
                projects.append(result)
            
            projects.sort(key=lambda x: x["created_at"], reverse=True)
            total = len(projects)
            
            return projects[skip:skip + limit], total

    def update_project(self, project_id: str, updated_by: str, **kwargs) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            project = self._projects[project_id]
            
            if project["is_archived"]:
                raise ValidationError("Cannot update archived project")
            
            updatable_fields = ["name", "description", "status", "priority", 
                               "start_date", "end_date", "budget", "tags", "settings"]
            
            for field in updatable_fields:
                if field in kwargs and kwargs[field] is not None:
                    if field in ["name", "description"]:
                        project[field] = self._sanitize_input(kwargs[field])
                    else:
                        project[field] = kwargs[field]
            
            project["updated_at"] = self._now().isoformat()
            
            self._add_audit_log("update", "project", project_id, updated_by)
            
            return project.copy()

    def delete_project(self, project_id: str, deleted_by: str) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            project = self._projects[project_id]
            project["is_archived"] = True
            project["status"] = ProjectStatus.ARCHIVED
            project["updated_at"] = self._now().isoformat()
            
            self._add_audit_log("archive", "project", project_id, deleted_by)
            
            return project.copy()

    def update_project_status(self, project_id: str, status: str, updated_by: str) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            project = self._projects[project_id]
            old_status = project["status"]
            project["status"] = status
            project["updated_at"] = self._now().isoformat()
            
            self._add_audit_log("status_change", "project", project_id, updated_by,
                               {"old_status": old_status, "new_status": status})
            
            return project.copy()

    def get_project_stats(self, project_id: str) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            task_ids = self._project_tasks_index.get(project_id, [])
            tasks = [self._tasks[tid] for tid in task_ids if tid in self._tasks]
            
            status_counts = {}
            priority_counts = {}
            total_estimated_hours = 0
            total_logged_hours = 0
            
            for task in tasks:
                status = task["status"]
                status_counts[status] = status_counts.get(status, 0) + 1
                
                priority = task.get("priority", "medium")
                priority_counts[priority] = priority_counts.get(priority, 0) + 1
                
                if task.get("estimated_hours"):
                    total_estimated_hours += task["estimated_hours"]
            
            # Calculate logged hours
            time_entry_ids = self._project_time_entries_index.get(project_id, [])
            for te_id in time_entry_ids:
                if te_id in self._time_entries:
                    total_logged_hours += self._time_entries[te_id].get("hours", 0)
            
            completed_tasks = status_counts.get(TaskStatus.COMPLETED, 0)
            total_tasks = len(tasks)
            completion_percentage = (completed_tasks / total_tasks * 100) if total_tasks > 0 else 0
            
            return {
                "project_id": project_id,
                "total_tasks": total_tasks,
                "status_breakdown": status_counts,
                "priority_breakdown": priority_counts,
                "completion_percentage": round(completion_percentage, 2),
                "total_estimated_hours": total_estimated_hours,
                "total_logged_hours": total_logged_hours,
                "member_count": len(self._project_members_index.get(project_id, [])),
                "overdue_tasks": sum(1 for t in tasks if t.get("due_date") and 
                                    t["due_date"] < self._now().isoformat() and 
                                    t["status"] != TaskStatus.COMPLETED)
            }

    def get_project_timeline(self, project_id: str) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            project = self._projects[project_id]
            
            # Get milestones
            milestones = [m.copy() for m in self._milestones.values() 
                         if m["project_id"] == project_id]
            milestones.sort(key=lambda x: x.get("due_date", ""))
            
            # Get tasks with due dates
            task_ids = self._project_tasks_index.get(project_id, [])
            tasks_with_dates = []
            for tid in task_ids:
                if tid in self._tasks:
                    task = self._tasks[tid]
                    if task.get("due_date"):
                        tasks_with_dates.append({
                            "id": task["id"],
                            "title": task["title"],
                            "due_date": task["due_date"],
                            "status": task["status"],
                            "type": "task"
                        })
            
            tasks_with_dates.sort(key=lambda x: x["due_date"])
            
            return {
                "project_id": project_id,
                "start_date": project.get("start_date"),
                "end_date": project.get("end_date"),
                "milestones": milestones,
                "tasks": tasks_with_dates
            }

    # ==================== PROJECT MEMBER MANAGEMENT ====================

    def _add_project_member(self, project_id: str, user_id: str, role: str) -> Dict[str, Any]:
        member_id = self._generate_id()
        now = self._now()
        
        member = {
            "id": member_id,
            "project_id": project_id,
            "user_id": user_id,
            "role": role,
            "joined_at": now.isoformat()
        }
        
        self._members[member_id] = member
        
        if project_id not in self._project_members_index:
            self._project_members_index[project_id] = []
        self._project_members_index[project_id].append(member_id)
        
        if user_id not in self._user_projects_index:
            self._user_projects_index[user_id] = []
        self._user_projects_index[user_id].append(project_id)
        
        return member

    def create_member(self, project_id: str, user_id: str, role: str = "member",
                      added_by: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            if user_id not in self._users:
                raise NotFoundError(f"User {user_id} not found")
            
            # Check if already a member
            existing_members = self._get_project_members(project_id)
            for m in existing_members:
                if m["user_id"] == user_id:
                    raise DuplicateError(f"User {user_id} is already a member of project {project_id}")
            
            member = self._add_project_member(project_id, user_id, role)
            
            self._add_audit_log("add_member", "project", project_id, added_by,
                               {"user_id": user_id, "role": role})
            
            # Create notification
            self.create_notification(
                user_id=user_id,
                type=NotificationType.PROJECT_INVITATION,
                title="Project Invitation",
                message=f"You have been added to project {self._projects[project_id]['name']}",
                resource_type="project",
                resource_id=project_id
            )
            
            return member

    def get_member(self, member_id: str) -> Dict[str, Any]:
        with self._lock:
            if member_id not in self._members:
                raise NotFoundError(f"Member {member_id} not found")
            return self._members[member_id].copy()

    def _get_project_members(self, project_id: str) -> List[Dict[str, Any]]:
        member_ids = self._project_members_index.get(project_id, [])
        members = []
        
        for mid in member_ids:
            if mid in self._members:
                member = self._members[mid].copy()
                user = self._users.get(member["user_id"])
                if user and not user["is_deleted"]:
                    member["user"] = self._get_user_response(user)
                    members.append(member)
        
        return members

    def list_members(self, project_id: str, skip: int = 0, limit: int = 50) -> Tuple[List[Dict], int]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            members = self._get_project_members(project_id)
            total = len(members)
            
            return members[skip:skip + limit], total

    def update_member(self, member_id: str, role: str, updated_by: str) -> Dict[str, Any]:
        with self._lock:
            if member_id not in self._members:
                raise NotFoundError(f"Member {member_id} not found")
            
            member = self._members[member_id]
            member["role"] = role
            
            self._add_audit_log("update_member", "project", member["project_id"], updated_by,
                               {"member_id": member_id, "role": role})
            
            return member.copy()

    def delete_member(self, project_id: str, user_id: str, removed_by: str) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            member_id = None
            for mid in self._project_members_index.get(project_id, []):
                if mid in self._members and self._members[mid]["user_id"] == user_id:
                    member_id = mid
                    break
            
            if not member_id:
                raise NotFoundError(f"User {user_id} is not a member of project {project_id}")
            
            member = self._members[member_id]
            
            # Remove from indexes
            self._project_members_index[project_id].remove(member_id)
            if project_id in self._user_projects_index.get(user_id, []):
                self._user_projects_index[user_id].remove(project_id)
            
            del self._members[member_id]
            
            self._add_audit_log("remove_member", "project", project_id, removed_by,
                               {"user_id": user_id})
            
            return member

    def is_project_member(self, project_id: str, user_id: str) -> bool:
        with self._lock:
            for mid in self._project_members_index.get(project_id, []):
                if mid in self._members and self._members[mid]["user_id"] == user_id:
                    return True
            return False

    def get_member_role(self, project_id: str, user_id: str) -> Optional[str]:
        with self._lock:
            for mid in self._project_members_index.get(project_id, []):
                if mid in self._members and self._members[mid]["user_id"] == user_id:
                    return self._members[mid]["role"]
            return None

    # ==================== TASK MANAGEMENT ====================

    def create_task(self, project_id: str, title: str, created_by: str,
                    **kwargs) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            task_id = self._generate_id()
            now = self._now()
            
            task = {
                "id": task_id,
                "project_id": project_id,
                "title": self._sanitize_input(title),
                "description": self._sanitize_input(kwargs.get("description", "")),
                "status": kwargs.get("status", TaskStatus.TODO),
                "priority": kwargs.get("priority", TaskPriority.MEDIUM),
                "assignee_id": kwargs.get("assignee_id"),
                "reporter_id": created_by,
                "due_date": kwargs.get("due_date"),
                "estimated_hours": kwargs.get("estimated_hours"),
                "tags": kwargs.get("tags", []),
                "parent_task_id": kwargs.get("parent_task_id"),
                "order": kwargs.get("order", 0),
                "created_by": created_by,
                "created_at": now.isoformat(),
                "updated_at": now.isoformat()
            }
            
            self._tasks[task_id] = task
            self._project_tasks_index[project_id].append(task_id)
            self._task_comments_index[task_id] = []
            self._task_attachments_index[task_id] = []
            self._task_history[task_id] = []
            
            if task["assignee_id"]:
                if task["assignee_id"] not in self._user_tasks_index:
                    self._user_tasks_index[task["assignee_id"]] = []
                self._user_tasks_index[task["assignee_id"]].append(task_id)
                
                # Notify assignee
                if task["assignee_id"] != created_by:
                    self.create_notification(
                        user_id=task["assignee_id"],
                        type=NotificationType.TASK_ASSIGNED,
                        title="Task Assigned",
                        message=f"You have been assigned to task: {title}",
                        resource_type="task",
                        resource_id=task_id
                    )
            
            self._add_task_history(task_id, "created", created_by, None, task)
            self._add_audit_log("create", "task", task_id, created_by, {"title": title})
            
            return task.copy()

    def get_task(self, task_id: str) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            task = self._tasks[task_id].copy()
            task["comment_count"] = len(self._task_comments_index.get(task_id, []))
            task["attachment_count"] = len(self._task_attachments_index.get(task_id, []))
            
            if task["assignee_id"] and task["assignee_id"] in self._users:
                task["assignee"] = self._get_user_response(self._users[task["assignee_id"]])
            
            return task

    def list_tasks(self, project_id: Optional[str] = None, skip: int = 0, limit: int = 50,
                   status: Optional[str] = None, priority: Optional[str] = None,
                   assignee_id: Optional[str] = None, search: Optional[str] = None,
                   due_before: Optional[str] = None, due_after: Optional[str] = None,
                   tags: Optional[List[str]] = None) -> Tuple[List[Dict], int]:
        with self._lock:
            tasks = []
            
            if project_id:
                task_ids = self._project_tasks_index.get(project_id, [])
                task_list = [self._tasks[tid] for tid in task_ids if tid in self._tasks]
            else:
                task_list = list(self._tasks.values())
            
            for task in task_list:
                if status and task["status"] != status:
                    continue
                
                if priority and task["priority"] != priority:
                    continue
                
                if assignee_id and task["assignee_id"] != assignee_id:
                    continue
                
                if due_before and task.get("due_date"):
                    if task["due_date"] > due_before:
                        continue
                
                if due_after and task.get("due_date"):
                    if task["due_date"] < due_after:
                        continue
                
                if tags:
                    task_tags = task.get("tags", [])
                    if not any(tag in task_tags for tag in tags):
                        continue
                
                if search:
                    search_lower = search.lower()
                    if (search_lower not in task["title"].lower() and
                        search_lower not in (task.get("description") or "").lower()):
                        continue
                
                result = task.copy()
                result["comment_count"] = len(self._task_comments_index.get(task["id"], []))
                result["attachment_count"] = len(self._task_attachments_index.get(task["id"], []))
                tasks.append(result)
            
            tasks.sort(key=lambda x: (x.get("order", 0), x["created_at"]))
            total = len(tasks)
            
            return tasks[skip:skip + limit], total

    def update_task(self, task_id: str, updated_by: str, **kwargs) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            task = self._tasks[task_id]
            old_task = task.copy()
            
            updatable_fields = ["title", "description", "status", "priority", 
                               "due_date", "estimated_hours", "tags", "order", "parent_task_id"]
            
            changes = {}
            for field in updatable_fields:
                if field in kwargs and kwargs[field] is not None:
                    old_value = task.get(field)
                    if field in ["title", "description"]:
                        new_value = self._sanitize_input(kwargs[field])
                    else:
                        new_value = kwargs[field]
                    
                    if old_value != new_value:
                        changes[field] = {"old": old_value, "new": new_value}
                        task[field] = new_value
            
            task["updated_at"] = self._now().isoformat()
            
            if changes:
                self._add_task_history(task_id, "updated", updated_by, old_task, task, changes)
                
                # Notify assignee of updates
                if task["assignee_id"] and task["assignee_id"] != updated_by:
                    self.create_notification(
                        user_id=task["assignee_id"],
                        type=NotificationType.TASK_UPDATED,
                        title="Task Updated",
                        message=f"Task '{task['title']}' has been updated",
                        resource_type="task",
                        resource_id=task_id
                    )
            
            self._add_audit_log("update", "task", task_id, updated_by, changes)
            
            return task.copy()

    def delete_task(self, task_id: str, deleted_by: str) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            task = self._tasks[task_id]
            
            # Remove from indexes
            project_id = task["project_id"]
            if task_id in self._project_tasks_index.get(project_id, []):
                self._project_tasks_index[project_id].remove(task_id)
            
            if task["assignee_id"]:
                if task_id in self._user_tasks_index.get(task["assignee_id"], []):
                    self._user_tasks_index[task["assignee_id"]].remove(task_id)
            
            # Delete related data
            for comment_id in self._task_comments_index.get(task_id, []):
                if comment_id in self._comments:
                    del self._comments[comment_id]
            
            for attachment_id in self._task_attachments_index.get(task_id, []):
                if attachment_id in self._attachments:
                    del self._attachments[attachment_id]
            
            del self._task_comments_index[task_id]
            del self._task_attachments_index[task_id]
            del self._task_history[task_id]
            del self._tasks[task_id]
            
            self._add_audit_log("delete", "task", task_id, deleted_by, {"title": task["title"]})
            
            return task

    def assign_task(self, task_id: str, assignee_id: Optional[str], assigned_by: str) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            if assignee_id and assignee_id not in self._users:
                raise NotFoundError(f"User {assignee_id} not found")
            
            task = self._tasks[task_id]
            old_assignee = task["assignee_id"]
            
            # Update indexes
            if old_assignee:
                if task_id in self._user_tasks_index.get(old_assignee, []):
                    self._user_tasks_index[old_assignee].remove(task_id)
            
            if assignee_id:
                if assignee_id not in self._user_tasks_index:
                    self._user_tasks_index[assignee_id] = []
                self._user_tasks_index[assignee_id].append(task_id)
            
            task["assignee_id"] = assignee_id
            task["updated_at"] = self._now().isoformat()
            
            self._add_task_history(task_id, "assigned", assigned_by, 
                                  {"assignee_id": old_assignee}, 
                                  {"assignee_id": assignee_id})
            
            # Notify new assignee
            if assignee_id and assignee_id != assigned_by:
                self.create_notification(
                    user_id=assignee_id,
                    type=NotificationType.TASK_ASSIGNED,
                    title="Task Assigned",
                    message=f"You have been assigned to task: {task['title']}",
                    resource_type="task",
                    resource_id=task_id
                )
            
            self._add_audit_log("assign", "task", task_id, assigned_by,
                               {"old_assignee": old_assignee, "new_assignee": assignee_id})
            
            return task.copy()

    def update_task_status(self, task_id: str, status: str, updated_by: str) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            task = self._tasks[task_id]
            old_status = task["status"]
            task["status"] = status
            task["updated_at"] = self._now().isoformat()
            
            self._add_task_history(task_id, "status_change", updated_by,
                                  {"status": old_status}, {"status": status})
            
            self._add_audit_log("status_change", "task", task_id, updated_by,
                               {"old_status": old_status, "new_status": status})
            
            return task.copy()

    def _add_task_history(self, task_id: str, action: str, user_id: str,
                          old_values: Any = None, new_values: Any = None,
                          changes: Dict = None):
        history_entry = {
            "id": self._generate_id(),
            "task_id": task_id,
            "action": action,
            "user_id": user_id,
            "old_values": old_values,
            "new_values": new_values,
            "changes": changes,
            "timestamp": self._now().isoformat()
        }
        
        if task_id not in self._task_history:
            self._task_history[task_id] = []
        self._task_history[task_id].append(history_entry)

    def get_task_history(self, task_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            history = self._task_history.get(task_id, [])
            result = []
            
            for entry in history:
                entry_copy = entry.copy()
                if entry["user_id"] and entry["user_id"] in self._users:
                    entry_copy["user"] = self._get_user_response(self._users[entry["user_id"]])
                result.append(entry_copy)
            
            result.sort(key=lambda x: x["timestamp"], reverse=True)
            return result

    # ==================== COMMENT MANAGEMENT ====================

    def create_comment(self, task_id: str, user_id: str, content: str,
                       **kwargs) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            comment_id = self._generate_id()
            now = self._now()
            
            comment = {
                "id": comment_id,
                "task_id": task_id,
                "user_id": user_id,
                "content": self._sanitize_input(content),
                "parent_comment_id": kwargs.get("parent_comment_id"),
                "is_edited": False,
                "created_at": now.isoformat(),
                "updated_at": now.isoformat()
            }
            
            self._comments[comment_id] = comment
            self._task_comments_index[task_id].append(comment_id)
            
            # Notify task assignee
            task = self._tasks[task_id]
            if task["assignee_id"] and task["assignee_id"] != user_id:
                self.create_notification(
                    user_id=task["assignee_id"],
                    type=NotificationType.COMMENT_ADDED,
                    title="New Comment",
                    message=f"New comment on task: {task['title']}",
                    resource_type="task",
                    resource_id=task_id
                )
            
            # Check for mentions
            self._process_mentions(content, task_id, user_id)
            
            return self._get_comment_response(comment)

    def get_comment(self, comment_id: str) -> Dict[str, Any]:
        with self._lock:
            if comment_id not in self._comments:
                raise NotFoundError(f"Comment {comment_id} not found")
            return self._get_comment_response(self._comments[comment_id])

    def list_comments(self, task_id: str, skip: int = 0, limit: int = 50) -> Tuple[List[Dict], int]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            comment_ids = self._task_comments_index.get(task_id, [])
            comments = []
            
            for cid in comment_ids:
                if cid in self._comments:
                    comments.append(self._get_comment_response(self._comments[cid]))
            
            comments.sort(key=lambda x: x["created_at"])
            total = len(comments)
            
            return comments[skip:skip + limit], total

    def update_comment(self, comment_id: str, content: str, updated_by: str) -> Dict[str, Any]:
        with self._lock:
            if comment_id not in self._comments:
                raise NotFoundError(f"Comment {comment_id} not found")
            
            comment = self._comments[comment_id]
            
            if comment["user_id"] != updated_by:
                raise AuthorizationError("Cannot edit another user's comment")
            
            comment["content"] = self._sanitize_input(content)
            comment["is_edited"] = True
            comment["updated_at"] = self._now().isoformat()
            
            return self._get_comment_response(comment)

    def delete_comment(self, comment_id: str, deleted_by: str) -> Dict[str, Any]:
        with self._lock:
            if comment_id not in self._comments:
                raise NotFoundError(f"Comment {comment_id} not found")
            
            comment = self._comments[comment_id]
            task_id = comment["task_id"]
            
            if task_id in self._task_comments_index:
                self._task_comments_index[task_id].remove(comment_id)
            
            del self._comments[comment_id]
            
            return comment

    def _get_comment_response(self, comment: Dict[str, Any]) -> Dict[str, Any]:
        result = comment.copy()
        if comment["user_id"] and comment["user_id"] in self._users:
            result["user"] = self._get_user_response(self._users[comment["user_id"]])
        return result

    def _process_mentions(self, content: str, task_id: str, author_id: str):
        """Process @mentions in content and create notifications"""
        import re
        mentions = re.findall(r'@(\w+)', content)
        
        for mention in mentions:
            # Find user by email prefix or name
            for user in self._users.values():
                if (mention.lower() in user["email"].lower() or 
                    mention.lower() in user["first_name"].lower()):
                    if user["id"] != author_id:
                        self.create_notification(
                            user_id=user["id"],
                            type=NotificationType.MENTION,
                            title="You were mentioned",
                            message=f"You were mentioned in a comment on task",
                            resource_type="task",
                            resource_id=task_id
                        )
                    break

    # ==================== ATTACHMENT MANAGEMENT ====================

    def create_attachment(self, task_id: str, user_id: str, filename: str,
                          file_size: int, content_type: str, **kwargs) -> Dict[str, Any]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            attachment_id = self._generate_id()
            now = self._now()
            
            attachment = {
                "id": attachment_id,
                "task_id": task_id,
                "user_id": user_id,
                "filename": self._sanitize_input(filename),
                "file_size": file_size,
                "content_type": content_type,
                "storage_path": kwargs.get("storage_path", f"/attachments/{attachment_id}"),
                "created_at": now.isoformat()
            }
            
            self._attachments[attachment_id] = attachment
            self._task_attachments_index[task_id].append(attachment_id)
            
            return attachment.copy()

    def get_attachment(self, attachment_id: str) -> Dict[str, Any]:
        with self._lock:
            if attachment_id not in self._attachments:
                raise NotFoundError(f"Attachment {attachment_id} not found")
            return self._attachments[attachment_id].copy()

    def list_attachments(self, task_id: str, skip: int = 0, limit: int = 50) -> Tuple[List[Dict], int]:
        with self._lock:
            if task_id not in self._tasks:
                raise NotFoundError(f"Task {task_id} not found")
            
            attachment_ids = self._task_attachments_index.get(task_id, [])
            attachments = []
            
            for aid in attachment_ids:
                if aid in self._attachments:
                    attachment = self._attachments[aid].copy()
                    if attachment["user_id"] and attachment["user_id"] in self._users:
                        attachment["user"] = self._get_user_response(self._users[attachment["user_id"]])
                    attachments.append(attachment)
            
            attachments.sort(key=lambda x: x["created_at"], reverse=True)
            total = len(attachments)
            
            return attachments[skip:skip + limit], total

    def delete_attachment(self, attachment_id: str, deleted_by: str) -> Dict[str, Any]:
        with self._lock:
            if attachment_id not in self._attachments:
                raise NotFoundError(f"Attachment {attachment_id} not found")
            
            attachment = self._attachments[attachment_id]
            task_id = attachment["task_id"]
            
            if task_id in self._task_attachments_index:
                self._task_attachments_index[task_id].remove(attachment_id)
            
            del self._attachments[attachment_id]
            
            return attachment

    # ==================== TIME ENTRY MANAGEMENT ====================

    def create_time_entry(self, user_id: str, project_id: str, hours: float,
                          date: str, **kwargs) -> Dict[str, Any]:
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            if user_id not in self._users:
                raise NotFoundError(f"User {user_id} not found")
            
            if hours <= 0 or hours > 24:
                raise ValidationError("Hours must be between 0 and 24")
            
            time_entry_id = self._generate_id()
            now = self._now()
            
            time_entry = {
                "id": time_entry_id,
                "user_id": user_id,
                "project_id": project_id,
                "task_id": kwargs.get("task_id"),
                "hours": hours,
                "date": date,
                "description": self._sanitize_input(kwargs.get("description", "")),
                "is_billable": kwargs.get("is_billable", True),
                "created_at": now.isoformat(),
                "updated_at": now.isoformat()
            }
            
            self._time_entries[time_entry_id] = time_entry
            
            if user_id not in self._user_time_entries_index:
                self._user_time_entries_index[user_id] = []
            self._user_time_entries_index[user_id].append(time_entry_id)
            
            if project_id not in self._project_time_entries_index:
                self._project_time_entries_index[project_id] = []
            self._project_time_entries_index[project_id].append(time_entry_id)
            
            return time_entry.copy()

    def get_time_entry(self, time_entry_id: str) -> Dict[str, Any]:
        with self._lock:
            if time_entry_id not in self._time_entries:
                raise NotFoundError(f"Time entry {time_entry_id} not found")
            return self._time_entries[time_entry_id].copy()

    def list_time_entries(self, skip: int = 0, limit: int = 50,
                          user_id: Optional[str] = None, project_id: Optional[str] = None,
                          task_id: Optional[str] = None, start_date: Optional[str] = None,
                          end_date: Optional[str] = None) -> Tuple[List[Dict], int]:
        with self._lock:
            entries = []
            
            for entry in self._time_entries.values():
                if user_id and entry["user_id"] != user_id:
                    continue
                
                if project_id and entry["project_id"] != project_id:
                    continue
                
                if task_id and entry["task_id"] != task_id:
                    continue
                
                if start_date and entry["date"] < start_date:
                    continue
                
                if end_date and entry["date"] > end_date:
                    continue
                
                entry_copy = entry.copy()
                if entry["user_id"] in self._users:
                    entry_copy["user"] = self._get_user_response(self._users[entry["user_id"]])
                if entry["project_id"] in self._projects:
                    entry_copy["project"] = {
                        "id": entry["project_id"],
                        "name": self._projects[entry["project_id"]].get("name", "")
                    }
                entries.append(entry_copy)
            
            entries.sort(key=lambda x: x["date"], reverse=True)
            total = len(entries)
            
            return entries[skip:skip + limit], total

    def get_project_time_report(self, project_id: str, start_date: str = None, 
                                 end_date: str = None) -> Dict[str, Any]:
        """Get time report for a project."""
        with self._lock:
            if project_id not in self._projects:
                raise NotFoundError(f"Project {project_id} not found")
            
            time_entry_ids = self._project_time_entries_index.get(project_id, [])
            total_hours = 0.0
            billable_hours = 0.0
            entries_by_user = {}
            entries_by_date = {}
            
            for te_id in time_entry_ids:
                if te_id not in self._time_entries:
                    continue
                entry = self._time_entries[te_id]
                
                # Apply date filters
                if start_date and entry["date"] < start_date:
                    continue
                if end_date and entry["date"] > end_date:
                    continue
                
                hours = entry.get("hours", 0)
                total_hours += hours
                
                if entry.get("is_billable", True):
                    billable_hours += hours
                
                # Group by user
                user_id = entry["user_id"]
                entries_by_user[user_id] = entries_by_user.get(user_id, 0) + hours
                
                # Group by date
                date = entry["date"]
                entries_by_date[date] = entries_by_date.get(date, 0) + hours
            
            return {
                "project_id": project_id,
                "total_hours": round(total_hours, 2),
                "billable_hours": round(billable_hours, 2),
                "non_billable_hours": round(total_hours - billable_hours, 2),
                "entries_by_user": entries_by_user,
                "entries_by_date": entries_by_date,
                "start_date": start_date,
                "end_date": end_date
            }

    def get_user_time_report(self, user_id: str, start_date: str = None,
                              end_date: str = None) -> Dict[str, Any]:
        """Get time report for a user."""
        with self._lock:
            if user_id not in self._users:
                raise NotFoundError(f"User {user_id} not found")
            
            time_entry_ids = self._user_time_entries_index.get(user_id, [])
            total_hours = 0.0
            billable_hours = 0.0
            entries_by_project = {}
            entries_by_date = {}
            
            for te_id in time_entry_ids:
                if te_id not in self._time_entries:
                    continue
                entry = self._time_entries[te_id]
                
                # Apply date filters
                if start_date and entry["date"] < start_date:
                    continue
                if end_date and entry["date"] > end_date:
                    continue
                
                hours = entry.get("hours", 0)
                total_hours += hours
                
                if entry.get("is_billable", True):
                    billable_hours += hours
                
                # Group by project
                project_id = entry["project_id"]
                entries_by_project[project_id] = entries_by_project.get(project_id, 0) + hours
                
                # Group by date
                date = entry["date"]
                entries_by_date[date] = entries_by_date.get(date, 0) + hours
            
            return {
                "user_id": user_id,
                "total_hours": round(total_hours, 2),
                "billable_hours": round(billable_hours, 2),
                "non_billable_hours": round(total_hours - billable_hours, 2),
                "entries_by_project": entries_by_project,
                "entries_by_date": entries_by_date,
                "start_date": start_date,
                "end_date": end_date
            }


# Database instance and helper functions
db = InMemoryDatabase()

def get_database():
    """Get the database instance."""
    return db

def init_database():
    """Initialize database (placeholder for startup logic)."""
    pass

def close_database():
    """Close database (placeholder for cleanup logic)."""
    pass
