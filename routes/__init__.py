"""Routes package"""

from .auth import router as auth_router
from .member import router as member_router
from .notification import router as notification_router
from .project import router as project_router
from .session import router as session_router
from .task import router as task_router
from .user import router as user_router

__all__ = ["auth_router", "member_router", "notification_router", "project_router", "session_router", "task_router", "user_router"]
