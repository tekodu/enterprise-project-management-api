import os
import jwt
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, Set
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, APIKeyHeader
from passlib.context import CryptContext
from enum import Enum
import secrets
import hashlib

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not JWT_SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY environment variable must be set")

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

security = HTTPBearer()
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class UserRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    MEMBER = "member"
    VIEWER = "viewer"


ROLE_HIERARCHY = {
    UserRole.ADMIN: 4,
    UserRole.MANAGER: 3,
    UserRole.MEMBER: 2,
    UserRole.VIEWER: 1
}


class TokenBlacklist:
    def __init__(self):
        self._blacklisted_tokens: Set[str] = set()
        self._blacklisted_jti: Set[str] = set()
    
    def add_token(self, token: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        self._blacklisted_tokens.add(token_hash)
    
    def add_jti(self, jti: str) -> None:
        self._blacklisted_jti.add(jti)
    
    def is_blacklisted(self, token: str) -> bool:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        return token_hash in self._blacklisted_tokens
    
    def is_jti_blacklisted(self, jti: str) -> bool:
        return jti in self._blacklisted_jti
    
    def cleanup_expired(self) -> None:
        pass


token_blacklist = TokenBlacklist()


class APIKeyManager:
    def __init__(self):
        self._api_keys: Dict[str, Dict[str, Any]] = {}
    
    def generate_api_key(self, service_name: str, permissions: list) -> str:
        api_key = f"pk_{secrets.token_urlsafe(32)}"
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        self._api_keys[key_hash] = {
            "service_name": service_name,
            "permissions": permissions,
            "created_at": datetime.now(timezone.utc),
            "is_active": True
        }
        return api_key
    
    def validate_api_key(self, api_key: str) -> Optional[Dict[str, Any]]:
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        key_data = self._api_keys.get(key_hash)
        if key_data and key_data.get("is_active"):
            return key_data
        return None
    
    def revoke_api_key(self, api_key: str) -> bool:
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        if key_hash in self._api_keys:
            self._api_keys[key_hash]["is_active"] = False
            return True
        return False


api_key_manager = APIKeyManager()


class SessionManager:
    def __init__(self):
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._user_sessions: Dict[str, Set[str]] = {}
    
    def create_session(self, user_id: str, jti: str, device_info: Optional[str] = None) -> None:
        session_data = {
            "user_id": user_id,
            "jti": jti,
            "device_info": device_info,
            "created_at": datetime.now(timezone.utc),
            "last_activity": datetime.now(timezone.utc)
        }
        self._sessions[jti] = session_data
        
        if user_id not in self._user_sessions:
            self._user_sessions[user_id] = set()
        self._user_sessions[user_id].add(jti)
    
    def update_activity(self, jti: str) -> None:
        if jti in self._sessions:
            self._sessions[jti]["last_activity"] = datetime.now(timezone.utc)
    
    def invalidate_session(self, jti: str) -> None:
        if jti in self._sessions:
            user_id = self._sessions[jti]["user_id"]
            del self._sessions[jti]
            if user_id in self._user_sessions:
                self._user_sessions[user_id].discard(jti)
            token_blacklist.add_jti(jti)
    
    def invalidate_all_user_sessions(self, user_id: str) -> int:
        count = 0
        if user_id in self._user_sessions:
            for jti in list(self._user_sessions[user_id]):
                self.invalidate_session(jti)
                count += 1
        return count
    
    def get_user_sessions(self, user_id: str) -> list:
        sessions = []
        if user_id in self._user_sessions:
            for jti in self._user_sessions[user_id]:
                if jti in self._sessions:
                    sessions.append(self._sessions[jti])
        return sessions
    
    def is_valid_session(self, jti: str) -> bool:
        return jti in self._sessions


session_manager = SessionManager()


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None
) -> str:
    to_encode = data.copy()
    
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    jti = secrets.token_urlsafe(16)
    
    to_encode.update({
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": jti,
        "type": "access"
    })
    
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    
    if "sub" in data:
        session_manager.create_session(
            user_id=data["sub"],
            jti=jti,
            device_info=data.get("device_info")
        )
    
    return encoded_jwt


def create_refresh_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None
) -> str:
    to_encode = data.copy()
    
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    
    jti = secrets.token_urlsafe(16)
    
    to_encode.update({
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": jti,
        "type": "refresh"
    })
    
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt


def decode_token(token: str) -> Dict[str, Any]:
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"}
        )


def verify_token(token: str, token_type: str = "access") -> Dict[str, Any]:
    if token_blacklist.is_blacklisted(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    payload = decode_token(token)
    
    if payload.get("type") != token_type:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token type. Expected {token_type}",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    jti = payload.get("jti")
    if jti and token_blacklist.is_jti_blacklisted(jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    if token_type == "access" and jti:
        if not session_manager.is_valid_session(jti):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session is no longer valid",
                headers={"WWW-Authenticate": "Bearer"}
            )
        session_manager.update_activity(jti)
    
    return payload


def create_email_verification_token(email: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(hours=24)
    to_encode = {
        "sub": email,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "type": "email_verification",
        "jti": secrets.token_urlsafe(16)
    }
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def verify_email_verification_token(token: str) -> str:
    payload = decode_token(token)
    
    if payload.get("type") != "email_verification":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification token"
        )
    
    email = payload.get("sub")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification token"
        )
    
    return email


def create_password_reset_token(email: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(hours=1)
    to_encode = {
        "sub": email,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "type": "password_reset",
        "jti": secrets.token_urlsafe(16)
    }
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def verify_password_reset_token(token: str) -> str:
    if token_blacklist.is_blacklisted(token):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token has already been used"
        )
    
    payload = decode_token(token)
    
    if payload.get("type") != "password_reset":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid password reset token"
        )
    
    email = payload.get("sub")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid password reset token"
        )
    
    return email


def invalidate_password_reset_token(token: str) -> None:
    token_blacklist.add_token(token)


_users_db: Dict[str, Dict[str, Any]] = {}


def set_users_db(users_db: Dict[str, Dict[str, Any]]) -> None:
    global _users_db
    _users_db = users_db


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    return _users_db.get(user_id)


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    for user in _users_db.values():
        if user.get("email") == email:
            return user
    return None


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
) -> Dict[str, Any]:
    token = credentials.credentials
    
    payload = verify_token(token, token_type="access")
    
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    user["current_jti"] = payload.get("jti")
    
    return user


async def get_current_active_user(
    current_user: Dict[str, Any] = Depends(get_current_user)
) -> Dict[str, Any]:
    if not current_user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated"
        )
    
    if current_user.get("is_deleted", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account has been deleted"
        )
    
    if not current_user.get("email_verified", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email not verified. Please verify your email first."
        )
    
    return current_user


async def get_current_verified_user(
    current_user: Dict[str, Any] = Depends(get_current_user)
) -> Dict[str, Any]:
    if not current_user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated"
        )
    
    return current_user


async def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(HTTPBearer(auto_error=False))
) -> Optional[Dict[str, Any]]:
    if not credentials:
        return None
    
    try:
        token = credentials.credentials
        payload = verify_token(token, token_type="access")
        user_id = payload.get("sub")
        if user_id:
            return get_user_by_id(user_id)
    except HTTPException:
        pass
    
    return None


class RoleChecker:
    def __init__(self, allowed_roles: list[UserRole]):
        self.allowed_roles = allowed_roles
    
    def __call__(self, current_user: Dict[str, Any] = Depends(get_current_active_user)) -> Dict[str, Any]:
        user_role = current_user.get("role")
        
        if not user_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User role not defined"
            )
        
        try:
            user_role_enum = UserRole(user_role)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid user role"
            )
        
        if user_role_enum not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required roles: {[r.value for r in self.allowed_roles]}"
            )
        
        return current_user


class MinimumRoleChecker:
    def __init__(self, minimum_role: UserRole):
        self.minimum_role = minimum_role
    
    def __call__(self, current_user: Dict[str, Any] = Depends(get_current_active_user)) -> Dict[str, Any]:
        user_role = current_user.get("role")
        
        if not user_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User role not defined"
            )
        
        try:
            user_role_enum = UserRole(user_role)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid user role"
            )
        
        if ROLE_HIERARCHY.get(user_role_enum, 0) < ROLE_HIERARCHY.get(self.minimum_role, 0):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Minimum required role: {self.minimum_role.value}"
            )
        
        return current_user


require_admin = RoleChecker([UserRole.ADMIN])
require_manager_or_above = MinimumRoleChecker(UserRole.MANAGER)
require_member_or_above = MinimumRoleChecker(UserRole.MEMBER)
require_viewer_or_above = MinimumRoleChecker(UserRole.VIEWER)


async def verify_api_key(
    api_key: Optional[str] = Depends(api_key_header)
) -> Dict[str, Any]:
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key required"
        )
    
    key_data = api_key_manager.validate_api_key(api_key)
    if not key_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API key"
        )
    
    return key_data


async def get_user_or_api_key(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(HTTPBearer(auto_error=False)),
    api_key: Optional[str] = Depends(api_key_header)
) -> Dict[str, Any]:
    if credentials:
        try:
            token = credentials.credentials
            payload = verify_token(token, token_type="access")
            user_id = payload.get("sub")
            if user_id:
                user = get_user_by_id(user_id)
                if user:
                    user["auth_type"] = "jwt"
                    return user
        except HTTPException:
            pass
    
    if api_key:
        key_data = api_key_manager.validate_api_key(api_key)
        if key_data:
            return {
                "auth_type": "api_key",
                "service_name": key_data["service_name"],
                "permissions": key_data["permissions"]
            }
    
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid authentication required (JWT token or API key)"
    )


def logout_user(token: str) -> None:
    try:
        payload = decode_token(token)
        jti = payload.get("jti")
        if jti:
            session_manager.invalidate_session(jti)
        token_blacklist.add_token(token)
    except HTTPException:
        token_blacklist.add_token(token)


def logout_all_sessions(user_id: str) -> int:
    return session_manager.invalidate_all_user_sessions(user_id)


def refresh_access_token(refresh_token: str) -> Dict[str, str]:
    payload = verify_token(refresh_token, token_type="refresh")
    
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated"
        )
    
    token_blacklist.add_token(refresh_token)
    
    new_access_token = create_access_token(
        data={
            "sub": user_id,
            "email": user.get("email"),
            "role": user.get("role")
        }
    )
    
    new_refresh_token = create_refresh_token(
        data={
            "sub": user_id
        }
    )
    
    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer"
    }


def has_permission(user: Dict[str, Any], required_role: UserRole) -> bool:
    user_role = user.get("role")
    if not user_role:
        return False
    
    try:
        user_role_enum = UserRole(user_role)
        return ROLE_HIERARCHY.get(user_role_enum, 0) >= ROLE_HIERARCHY.get(required_role, 0)
    except ValueError:
        return False


def can_manage_user(current_user: Dict[str, Any], target_user_id: str) -> bool:
    if current_user.get("id") == target_user_id:
        return True
    
    if has_permission(current_user, UserRole.ADMIN):
        return True
    
    return False


def can_manage_project(current_user: Dict[str, Any], project: Dict[str, Any]) -> bool:
    if has_permission(current_user, UserRole.ADMIN):
        return True
    
    if project.get("owner_id") == current_user.get("id"):
        return True
    
    if has_permission(current_user, UserRole.MANAGER):
        members = project.get("members", [])
        for member in members:
            if member.get("user_id") == current_user.get("id"):
                return member.get("role") in ["owner", "manager"]
    
    return False


class AuditLogger:
    def __init__(self):
        self._logs: list = []
    
    def log(
        self,
        action: str,
        user_id: Optional[str],
        resource_type: str,
        resource_id: Optional[str],
        details: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None
    ) -> None:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "user_id": user_id,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details or {},
            "ip_address": ip_address
        }
        self._logs.append(log_entry)
    
    def get_logs(
        self,
        user_id: Optional[str] = None,
        action: Optional[str] = None,
        resource_type: Optional[str] = None,
        limit: int = 100
    ) -> list:
        filtered = self._logs
        
        if user_id:
            filtered = [l for l in filtered if l["user_id"] == user_id]
        if action:
            filtered = [l for l in filtered if l["action"] == action]
        if resource_type:
            filtered = [l for l in filtered if l["resource_type"] == resource_type]
        
        return filtered[-limit:]


audit_logger = AuditLogger()


def log_auth_event(
    action: str,
    user_id: Optional[str],
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None
) -> None:
    audit_logger.log(
        action=action,
        user_id=user_id,
        resource_type="auth",
        resource_id=None,
        details=details,
        ip_address=ip_address
    )