from pydantic import BaseModel, Field, field_validator, EmailStr, SecretStr
from typing import Optional, List, Any, Dict
from datetime import datetime, date
from enum import Enum
import re


# ============================================================================
# ENUMS
# ============================================================================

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


class ProjectStatus(str, Enum):
    PLANNING = "planning"
    ACTIVE = "active"
    ON_HOLD = "on_hold"
    COMPLETED = "completed"
    ARCHIVED = "archived"
    CANCELLED = "cancelled"


class ProjectPriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TaskStatus(str, Enum):
    TODO = "todo"
    IN_PROGRESS = "in_progress"
    IN_REVIEW = "in_review"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class TaskPriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    URGENT = "urgent"


class TaskType(str, Enum):
    FEATURE = "feature"
    BUG = "bug"
    IMPROVEMENT = "improvement"
    DOCUMENTATION = "documentation"
    RESEARCH = "research"
    MAINTENANCE = "maintenance"


class NotificationType(str, Enum):
    TASK_ASSIGNED = "task_assigned"
    TASK_UPDATED = "task_updated"
    TASK_COMPLETED = "task_completed"
    TASK_COMMENT = "task_comment"
    PROJECT_INVITATION = "project_invitation"
    PROJECT_UPDATE = "project_update"
    MENTION = "mention"
    DEADLINE_REMINDER = "deadline_reminder"
    SYSTEM = "system"


class NotificationPriority(str, Enum):
    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"


class MemberRole(str, Enum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"
    VIEWER = "viewer"


class TimeEntryType(str, Enum):
    REGULAR = "regular"
    OVERTIME = "overtime"
    BILLABLE = "billable"
    NON_BILLABLE = "non_billable"


class AuditAction(str, Enum):
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    LOGIN = "login"
    LOGOUT = "logout"
    PASSWORD_RESET = "password_reset"
    ROLE_CHANGE = "role_change"
    STATUS_CHANGE = "status_change"


# ============================================================================
# BASE MODELS & MIXINS
# ============================================================================

class TimestampMixin(BaseModel):
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1, description="Page number")
    page_size: int = Field(default=20, ge=1, le=100, description="Items per page")
    
    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


class PaginatedResponse(BaseModel):
    items: List[Any]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_previous: bool


class ErrorDetail(BaseModel):
    field: Optional[str] = None
    message: str
    code: str


class ErrorResponse(BaseModel):
    error: str
    message: str
    details: Optional[List[ErrorDetail]] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    request_id: Optional[str] = None


class SuccessResponse(BaseModel):
    success: bool = True
    message: str
    data: Optional[Dict[str, Any]] = None


# ============================================================================
# AUTH MODELS
# ============================================================================

class AuthRegister(BaseModel):
    email: EmailStr = Field(..., description="User email address")
    password: str = Field(..., min_length=8, max_length=128, description="User password")
    confirm_password: str = Field(..., description="Password confirmation")
    first_name: str = Field(..., min_length=1, max_length=50)
    last_name: str = Field(..., min_length=1, max_length=50)
    
    @field_validator('password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v
    
    @field_validator('confirm_password')
    @classmethod
    def passwords_match(cls, v: str, info) -> str:
        if 'password' in info.data and v != info.data['password']:
            raise ValueError('Passwords do not match')
        return v
    
    @field_validator('first_name', 'last_name')
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        # XSS protection - remove potentially dangerous characters
        sanitized = re.sub(r'[<>"\'/;()&]', '', v)
        return sanitized.strip()


class AuthLogin(BaseModel):
    email: EmailStr = Field(..., description="User email address")
    password: str = Field(..., description="User password")
    remember_me: bool = Field(default=False, description="Extended session duration")


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Access token expiry in seconds")
    refresh_expires_in: int = Field(..., description="Refresh token expiry in seconds")
    user: "UserResponse"


class AuthRefreshRequest(BaseModel):
    refresh_token: str = Field(..., description="Refresh token")


class AuthRefreshResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class AuthLogoutRequest(BaseModel):
    refresh_token: Optional[str] = Field(None, description="Refresh token to blacklist")
    all_sessions: bool = Field(default=False, description="Logout from all sessions")


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str = Field(..., description="Password reset token")
    new_password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str
    
    @field_validator('new_password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v
    
    @field_validator('confirm_password')
    @classmethod
    def passwords_match(cls, v: str, info) -> str:
        if 'new_password' in info.data and v != info.data['new_password']:
            raise ValueError('Passwords do not match')
        return v


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str
    
    @field_validator('new_password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v


class EmailVerificationRequest(BaseModel):
    token: str


class APIKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    expires_at: Optional[datetime] = None
    scopes: List[str] = Field(default_factory=list)


class APIKeyResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    key_prefix: str = Field(..., description="First 8 characters of the key")
    created_at: datetime
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    scopes: List[str]
    is_active: bool


class APIKeyCreatedResponse(APIKeyResponse):
    api_key: str = Field(..., description="Full API key - only shown once")


# ============================================================================
# SESSION MODELS
# ============================================================================

class SessionInDB(BaseModel):
    id: str
    user_id: str
    access_token_jti: str
    refresh_token_jti: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    device_info: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    expires_at: datetime
    last_activity: datetime = Field(default_factory=datetime.utcnow)
    is_active: bool = True


class SessionResponse(BaseModel):
    id: str
    ip_address: Optional[str]
    user_agent: Optional[str]
    device_info: Optional[str]
    created_at: datetime
    last_activity: datetime
    is_current: bool = False


class TokenBlacklistInDB(BaseModel):
    jti: str
    token_type: str  # "access" or "refresh"
    user_id: str
    blacklisted_at: datetime = Field(default_factory=datetime.utcnow)
    expires_at: datetime
    reason: Optional[str] = None


# ============================================================================
# USER MODELS
# ============================================================================

class UserBase(BaseModel):
    email: EmailStr
    first_name: str = Field(..., min_length=1, max_length=50)
    last_name: str = Field(..., min_length=1, max_length=50)
    
    @field_validator('first_name', 'last_name')
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        sanitized = re.sub(r'[<>"\'/;()&]', '', v)
        return sanitized.strip()


class UserCreate(UserBase):
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = Field(default=UserRole.MEMBER)
    
    @field_validator('password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v


class UserUpdate(BaseModel):
    first_name: Optional[str] = Field(None, min_length=1, max_length=50)
    last_name: Optional[str] = Field(None, min_length=1, max_length=50)
    phone: Optional[str] = Field(None, max_length=20)
    avatar_url: Optional[str] = Field(None, max_length=500)
    timezone: Optional[str] = Field(None, max_length=50)
    language: Optional[str] = Field(None, max_length=10)
    job_title: Optional[str] = Field(None, max_length=100)
    department: Optional[str] = Field(None, max_length=100)
    bio: Optional[str] = Field(None, max_length=1000)
    
    @field_validator('first_name', 'last_name', 'job_title', 'department', 'bio')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        sanitized = re.sub(r'[<>"\'/;()&]', '', v)
        return sanitized.strip()
    
    @field_validator('phone')
    @classmethod
    def validate_phone(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        # Remove all non-digit characters except + for country code
        cleaned = re.sub(r'[^\d+]', '', v)
        if len(cleaned) < 10 or len(cleaned) > 15:
            raise ValueError('Invalid phone number format')
        return cleaned
    
    @field_validator('avatar_url')
    @classmethod
    def validate_url(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        if not v.startswith(('http://', 'https://')):
            raise ValueError('Invalid URL format')
        return v


class UserAdminUpdate(UserUpdate):
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    is_verified: Optional[bool] = None


class UserResponse(BaseModel):
    id: str
    email: str
    first_name: str
    last_name: str
    full_name: str
    role: UserRole
    status: UserStatus
    avatar_url: Optional[str] = None
    phone: Optional[str] = None
    timezone: Optional[str] = None
    language: Optional[str] = None
    job_title: Optional[str] = None
    department: Optional[str] = None
    bio: Optional[str] = None
    is_verified: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class UserSummary(BaseModel):
    id: str
    email: str
    first_name: str
    last_name: str
    full_name: str
    avatar_url: Optional[str] = None
    role: UserRole


class UserInDB(UserBase, TimestampMixin):
    id: str
    password_hash: str
    role: UserRole = UserRole.MEMBER
    status: UserStatus = UserStatus.PENDING
    phone: Optional[str] = None
    avatar_url: Optional[str] = None
    timezone: str = "UTC"
    language: str = "en"
    job_title: Optional[str] = None
    department: Optional[str] = None
    bio: Optional[str] = None
    is_verified: bool = False
    email_verification_token: Optional[str] = None
    email_verification_expires: Optional[datetime] = None
    password_reset_token: Optional[str] = None
    password_reset_expires: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    failed_login_attempts: int = 0
    locked_until: Optional[datetime] = None
    is_deleted: bool = False
    deleted_at: Optional[datetime] = None
    
    @property
    def full_name(self) -> str:
        return f"{self.first_name} {self.last_name}"


class UserListFilter(BaseModel):
    search: Optional[str] = Field(None, max_length=100)
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    department: Optional[str] = None
    is_verified: Optional[bool] = None
    created_after: Optional[datetime] = None
    created_before: Optional[datetime] = None


class UserListResponse(PaginatedResponse):
    items: List[UserResponse]


# ============================================================================
# PROJECT MODELS
# ============================================================================

class ProjectBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=5000)
    
    @field_validator('name', 'description')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        # XSS protection
        sanitized = re.sub(r'<script[^>]*>.*?</script>', '', v, flags=re.IGNORECASE | re.DOTALL)
        sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
        return sanitized.strip()


class ProjectCreate(ProjectBase):
    key: str = Field(..., min_length=2, max_length=10, pattern=r'^[A-Z][A-Z0-9]*$')
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    priority: ProjectPriority = ProjectPriority.MEDIUM
    budget: Optional[float] = Field(None, ge=0)
    tags: List[str] = Field(default_factory=list)
    
    @field_validator('end_date')
    @classmethod
    def validate_end_date(cls, v: Optional[date], info) -> Optional[date]:
        if v and 'start_date' in info.data and info.data['start_date']:
            if v < info.data['start_date']:
                raise ValueError('End date must be after start date')
        return v
    
    @field_validator('tags')
    @classmethod
    def validate_tags(cls, v: List[str]) -> List[str]:
        if len(v) > 20:
            raise ValueError('Maximum 20 tags allowed')
        return [tag.strip().lower() for tag in v if tag.strip()]


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=5000)
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    priority: Optional[ProjectPriority] = None
    budget: Optional[float] = Field(None, ge=0)
    tags: Optional[List[str]] = None
    
    @field_validator('name', 'description')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        sanitized = re.sub(r'<script[^>]*>.*?</script>', '', v, flags=re.IGNORECASE | re.DOTALL)
        sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
        return sanitized.strip()


class ProjectStatusUpdate(BaseModel):
    status: ProjectStatus
    reason: Optional[str] = Field(None, max_length=500)


class ProjectResponse(BaseModel):
    id: str
    key: str
    name: str
    description: Optional[str]
    status: ProjectStatus
    priority: ProjectPriority
    start_date: Optional[date]
    end_date: Optional[date]
    budget: Optional[float]
    tags: List[str]
    owner: UserSummary
    member_count: int
    task_count: int
    completed_task_count: int
    progress_percentage: float
    created_at: datetime
    updated_at: datetime


class ProjectDetailResponse(ProjectResponse):
    members: List["MemberResponse"]
    recent_activity: List["ProjectActivityResponse"]


class ProjectSummary(BaseModel):
    id: str
    key: str
    name: str
    status: ProjectStatus
    priority: ProjectPriority


class ProjectInDB(ProjectBase, TimestampMixin):
    id: str
    key: str
    status: ProjectStatus = ProjectStatus.PLANNING
    priority: ProjectPriority = ProjectPriority.MEDIUM
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    budget: Optional[float] = None
    tags: List[str] = Field(default_factory=list)
    owner_id: str
    is_archived: bool = False
    archived_at: Optional[datetime] = None
    archived_by: Optional[str] = None


class ProjectListFilter(BaseModel):
    search: Optional[str] = Field(None, max_length=100)
    status: Optional[List[ProjectStatus]] = None
    priority: Optional[List[ProjectPriority]] = None
    owner_id: Optional[str] = None
    start_date_from: Optional[date] = None
    start_date_to: Optional[date] = None
    end_date_from: Optional[date] = None
    end_date_to: Optional[date] = None
    tags: Optional[List[str]] = None
    is_member: Optional[bool] = None


class ProjectListResponse(PaginatedResponse):
    items: List[ProjectResponse]


class ProjectStatsResponse(BaseModel):
    project_id: str
    total_tasks: int
    tasks_by_status: Dict[str, int]
    tasks_by_priority: Dict[str, int]
    total_time_logged_hours: float
    budget_used: Optional[float]
    budget_remaining: Optional[float]
    member_count: int
    overdue_tasks: int
    tasks_due_this_week: int
    average_task_completion_days: float
    velocity_last_7_days: int
    velocity_last_30_days: int


class ProjectTimelineResponse(BaseModel):
    project_id: str
    milestones: List["MilestoneResponse"]
    start_date: Optional[date]
    end_date: Optional[date]
    current_phase: Optional[str]


class MilestoneResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    due_date: date
    status: str
    completed_at: Optional[datetime]
    tasks_total: int
    tasks_completed: int


class ProjectActivityResponse(BaseModel):
    id: str
    action: str
    description: str
    user: UserSummary
    created_at: datetime
    metadata: Optional[Dict[str, Any]] = None


# ============================================================================
# MEMBER MODELS
# ============================================================================

class MemberAdd(BaseModel):
    user_id: str
    role: MemberRole = MemberRole.MEMBER
    
    @field_validator('user_id')
    @classmethod
    def validate_user_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError('User ID is required')
        return v.strip()


class MemberUpdate(BaseModel):
    role: MemberRole


class MemberResponse(BaseModel):
    id: str
    user: UserSummary
    role: MemberRole
    joined_at: datetime
    invited_by: Optional[UserSummary] = None


class MemberInDB(BaseModel):
    id: str
    project_id: str
    user_id: str
    role: MemberRole = MemberRole.MEMBER
    joined_at: datetime = Field(default_factory=datetime.utcnow)
    invited_by: Optional[str] = None


# ============================================================================
# TASK MODELS
# ============================================================================

class TaskBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    description: Optional[str] = Field(None, max_length=10000)
    
    @field_validator('title', 'description')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        sanitized = re.sub(r'<script[^>]*>.*?</script>', '', v, flags=re.IGNORECASE | re.DOTALL)
        sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
        return sanitized.strip()


class TaskCreate(TaskBase):
    task_type: TaskType = TaskType.FEATURE
    priority: TaskPriority = TaskPriority.MEDIUM
    assignee_id: Optional[str] = None
    due_date: Optional[datetime] = None
    estimated_hours: Optional[float] = Field(None, ge=0, le=1000)
    labels: List[str] = Field(default_factory=list)
    parent_task_id: Optional[str] = None
    
    @field_validator('labels')
    @classmethod
    def validate_labels(cls, v: List[str]) -> List[str]:
        if len(v) > 10:
            raise ValueError('Maximum 10 labels allowed')
        return [label.strip().lower() for label in v if label.strip()]


class TaskUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=300)
    description: Optional[str] = Field(None, max_length=10000)
    task_type: Optional[TaskType] = None
    priority: Optional[TaskPriority] = None
    due_date: Optional[datetime] = None
    estimated_hours: Optional[float] = Field(None, ge=0, le=1000)
    labels: Optional[List[str]] = None
    
    @field_validator('title', 'description')
    @classmethod
    def sanitize_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        sanitized = re.sub(r'<script[^>]*>.*?</script>', '', v, flags=re.IGNORECASE | re.DOTALL)
        sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
        return sanitized.strip()


class TaskAssign(BaseModel):
    assignee_id: Optional[str] = Field(None, description="User ID to assign, null to unassign")


class TaskStatusUpdate(BaseModel):
    status: TaskStatus
    comment: Optional[str] = Field(None, max_length=1000)


class TaskResponse(BaseModel):
    id: str
    task_number: int
    title: str
    description: Optional[str]
    task_type: TaskType
    status: TaskStatus
    priority: TaskPriority
    project: ProjectSummary
    assignee: Optional[UserSummary]
    reporter: UserSummary
    due_date: Optional[datetime]
    estimated_hours: Optional[float]
    logged_hours: float
    labels: List[str]
    parent_task_id: Optional[str]
    subtask_count: int
    comment_count: int
    attachment_count: int
    created_at: datetime
    updated_at: datetime


class TaskDetailResponse(TaskResponse):
    subtasks: List["TaskSummary"]
    watchers: List[UserSummary]


class TaskSummary(BaseModel):
    id: str
    task_number: int
    title: str
    status: TaskStatus
    priority: TaskPriority
    assignee: Optional[UserSummary]


class TaskInDB(TaskBase, TimestampMixin):
    id: str
    task_number: int
    project_id: str
    task_type: TaskType = TaskType.FEATURE
    status: TaskStatus = TaskStatus.TODO
    priority: TaskPriority = TaskPriority.MEDIUM
    assignee_id: Optional[str] = None
    reporter_id: str
    due_date: Optional[datetime] = None
    estimated_hours: Optional[float] = None
    labels: List[str] = Field(default_factory=list)
    parent_task_id: Optional[str] = None
    is_deleted: bool = False
    deleted_at: Optional[datetime] = None
    deleted_by: Optional[str] = None


class TaskListFilter(BaseModel):
    search: Optional[str] = Field(None, max_length=100)
    status: Optional[List[TaskStatus]] = None
    priority: Optional[List[TaskPriority]] = None
    task_type: Optional[List[TaskType]] = None
    assignee_id: Optional[str] = None
    reporter_id: Optional[str] = None
    labels: Optional[List[str]] = None
    due_date_from: Optional[datetime] = None
    due_date_to: Optional[datetime] = None
    is_overdue: Optional[bool] = None
    has_subtasks: Optional[bool] = None


class TaskListResponse(PaginatedResponse):
    items: List[TaskResponse]


# ============================================================================
# COMMENT MODELS
# ============================================================================

class CommentCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=5000)
    mentions: List[str] = Field(default_factory=list, description="User IDs mentioned")
    
    @field_validator('content')
    @classmethod
    def sanitize_content(cls, v: str) -> str:
        sanitized = re.sub(r'<script[^>]*>.*?</script>', '', v, flags=re.IGNORECASE | re.DOTALL)
        sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
        return sanitized.strip()


class CommentUpdate(BaseModel):
    content: str = Field(..., min_length=1, max_length=5000)
    
    @field_validator('content')
    @classmethod
    def sanitize_content(cls, v: str) -> str:
        sanitized = re.sub(r'<script[^>]*>.*?</script>', '', v, flags=re.IGNORECASE | re.DOTALL)
        sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
        return sanitized.strip()


class CommentResponse(BaseModel):
    id: str
    content: str
    author: UserSummary
    mentions: List[UserSummary]
    is_edited: bool
    created_at: datetime
    updated_at: datetime


class CommentInDB(BaseModel):
    id: str
    task_id: str
    author_id: str
    content: str
    mentions: List[str] = Field(default_factory=list)
    is_edited: bool = False
    is_deleted: bool = False
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class CommentListResponse(PaginatedResponse):
    items: List[CommentResponse]


# ============================================================================
# ATTACHMENT MODELS
# ============================================================================

class AttachmentCreate(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content_type: str = Field(..., max_length=100)
    size_bytes: int = Field(..., gt=0, le=104857600)  # Max 100MB
    
    @field_validator('filename')
    @classmethod
    def validate_filename(cls, v: str) -> str:
        # Prevent path traversal
        if '..' in v or '/' in v or '\\' in v:
            raise ValueError('Invalid filename')
        # Check for dangerous extensions
        dangerous_extensions = ['.exe', '.bat', '.cmd', '.sh', '.ps1', '.vbs']
        if any(v.lower().endswith(ext) for ext in dangerous_extensions):
            raise ValueError('File type not allowed')
        return v


class AttachmentResponse(BaseModel):
    id: str
    filename: str
    content_type: str
    size_bytes: int
    download_url: str
    uploaded_by: UserSummary
    created_at: datetime


class AttachmentInDB(BaseModel):
    id: str
    task_id: str
    filename: str
    original_filename: str
    content_type: str
    size_bytes: int
    storage_path: str
    uploaded_by: str
    created_at: datetime = Field(default_factory=datetime.utcnow)
    is_deleted: bool = False


class AttachmentListResponse(PaginatedResponse):
    items: List[AttachmentResponse]


# ============================================================================
# TASK HISTORY MODELS
# ============================================================================

class TaskHistoryEntry(BaseModel):
    id: str
    task_id: str
    user: UserSummary
    action: str
    field_name: Optional[str]
    old_value: Optional[str]
    new_value: Optional[str]
    created_at: datetime


class TaskHistoryInDB(BaseModel):
    id: str
    task_id: str
    user_id: str
    action: str
    field_name: Optional[str] = None
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


class TaskHistoryResponse(PaginatedResponse):
    items: List[TaskHistoryEntry]


# ============================================================================
# TIME ENTRY MODELS
# ============================================================================

class TimeEntryCreate(BaseModel):
    task_id: str
    hours: float = Field(..., gt=0, le=24)
    date: date
    description: Optional[str] = Field(None, max_length=1000)
    entry_type: TimeEntryType = TimeEntryType.REGULAR
    
    @field_validator('description')
    @classmethod
    def sanitize_description(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        sanitized = re.sub(r'[<>]', '', v)
        return sanitized.strip()


class TimeEntryUpdate(BaseModel):
    hours: Optional[float] = Field(None, gt=0, le=24)
    date: Optional[date] = None
    description: Optional[str] = Field(None, max_length=1000)
    entry_type: Optional[TimeEntryType] = None
    
    @field_validator('description')
    @classmethod
    def sanitize_description(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        sanitized = re.sub(r'[<>]', '', v)
        return sanitized.strip()


class TimeEntryResponse(BaseModel):
    id: str
    task: TaskSummary
    project: ProjectSummary
    user: UserSummary
    hours: float
    date: date
    description: Optional[str]
    entry_type: TimeEntryType
    created_at: datetime
    updated_at: datetime


class TimeEntryInDB(BaseModel):
    id: str
    task_id: str
    project_id: str
    user_id: str
    hours: float
    date: date
    description: Optional[str] = None
    entry_type: TimeEntryType = TimeEntryType.REGULAR
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    is_deleted: bool = False


class TimeEntryListFilter(BaseModel):
    task_id: Optional[str] = None
    project_id: Optional[str] = None
    user_id: Optional[str] = None
    date_from: Optional[date] = None
    date_to: Optional[date] = None
    entry_type: Optional[TimeEntryType] = None


class TimeEntryListResponse(PaginatedResponse):
    items: List[TimeEntryResponse]


class TimeReportResponse(BaseModel):
    total_hours: float
    billable_hours: float
    non_billable_hours: float
    entries_by_date: Dict[str, float]
    entries_by_user: Optional[Dict[str, float]] = None
    entries_by_task: Optional[Dict[str, float]] = None
    entries_by_project: Optional[Dict[str, float]] = None
    date_range: Dict[str, date]


# ============================================================================
# NOTIFICATION MODELS
# ============================================================================

class NotificationCreate(BaseModel):
    user_id: str
    type: NotificationType
    title: str = Field(..., max_length=200)
    message: str = Field(..., max_length=1000)
    priority: NotificationPriority = NotificationPriority.NORMAL
    action_url: Optional[str] = Field(None, max_length=500)
    metadata: Optional[Dict[str, Any]] = None


class NotificationResponse(BaseModel):
    id: str
    type: NotificationType
    title: str
    message: str
    priority: NotificationPriority
    is_read: bool
    action_url: Optional[str]
    metadata: Optional[Dict[str, Any]]
    created_at: datetime
    read_at: Optional[datetime]


class NotificationInDB(BaseModel):
    id: str
    user_id: str
    type: NotificationType
    title: str
    message: str
    priority: NotificationPriority = NotificationPriority.NORMAL
    is_read: bool = False
    action_url: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    read_at: Optional[datetime] = None
    is_deleted: bool = False


class NotificationListResponse(PaginatedResponse):
    items: List[NotificationResponse]
    unread_count: int


class NotificationPreferences(BaseModel):
    email_enabled: bool = True
    push_enabled: bool = True
    task_assigned: bool = True
    task_updated: bool = True
    task_completed: bool = True
    task_comment: bool = True
    project_invitation: bool = True
    project_update: bool = True
    mention: bool = True
    deadline_reminder: bool = True
    deadline_reminder_hours: int = Field(default=24, ge=1, le=168)
    digest_enabled: bool = False
    digest_frequency: str = Field(default="daily", pattern=r'^(daily|weekly)$')


class NotificationPreferencesUpdate(BaseModel):
    email_enabled: Optional[bool] = None
    push_enabled: Optional[bool] = None
    task_assigned: Optional[bool] = None
    task_updated: Optional[bool] = None
    task_completed: Optional[bool] = None
    task_comment: Optional[bool] = None
    project_invitation: Optional[bool] = None
    project_update: Optional[bool] = None
    mention: Optional[bool] = None
    deadline_reminder: Optional[bool] = None
    deadline_reminder_hours: Optional[int] = Field(None, ge=1, le=168)
    digest_enabled: Optional[bool] = None
    digest_frequency: Optional[str] = Field(None, pattern=r'^(daily|weekly)$')


class NotificationPreferencesInDB(BaseModel):
    user_id: str
    email_enabled: bool = True
    push_enabled: bool = True
    task_assigned: bool = True
    task_updated: bool = True
    task_completed: bool = True
    task_comment: bool = True
    project_invitation: bool = True
    project_update: bool = True
    mention: bool = True
    deadline_reminder: bool = True
    deadline_reminder_hours: int = 24
    digest_enabled: bool = False
    digest_frequency: str = "daily"
    updated_at: datetime = Field(default_factory=datetime.utcnow)


# ============================================================================
# AUDIT LOG MODELS
# ============================================================================

class AuditLogEntry(BaseModel):
    id: str
    user_id: Optional[str]
    user_email: Optional[str]
    action: AuditAction
    resource_type: str
    resource_id: Optional[str]
    description: str
    ip_address: Optional[str]
    user_agent: Optional[str]
    old_values: Optional[Dict[str, Any]] = None
    new_values: Optional[Dict[str, Any]] = None
    created_at: datetime


class AuditLogInDB(BaseModel):
    id: str
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    action: AuditAction
    resource_type: str
    resource_id: Optional[str] = None
    description: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    old_values: Optional[Dict[str, Any]] = None
    new_values: Optional[Dict[str, Any]] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


# ============================================================================
# HEALTH CHECK MODELS
# ============================================================================

class HealthCheckResponse(BaseModel):
    status: str = "healthy"
    version: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    uptime_seconds: float
    database_status: str
    cache_status: str


class DetailedHealthCheckResponse(HealthCheckResponse):
    memory_usage_mb: float
    cpu_usage_percent: float
    active_connections: int
    request_count_last_minute: int


# ============================================================================
# RATE LIMITING MODELS
# ============================================================================

class RateLimitInfo(BaseModel):
    limit: int
    remaining: int
    reset_at: datetime
    retry_after_seconds: Optional[int] = None


class RateLimitExceededResponse(BaseModel):
    error: str = "rate_limit_exceeded"
    message: str = "Too many requests"
    rate_limit: RateLimitInfo


# ============================================================================
# FORWARD REFERENCES UPDATE
# ============================================================================

# Update forward references for models that reference each other
AuthTokenResponse.model_rebuild()
ProjectDetailResponse.model_rebuild()
TaskDetailResponse.model_rebuild()