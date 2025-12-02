import os
from fastapi import APIRouter, Depends, HTTPException, Request, status, Header
from auth import get_current_user, get_current_active_user
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from pydantic import BaseModel, EmailStr, Field, field_validator
from datetime import datetime, timedelta
from enum import Enum
import uuid
import hashlib
import secrets
import re
import bcrypt
import jwt

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/auth", tags=["Auth"])

# JWT Configuration - MUST be set via environment variable
JWT_SECRET = os.environ.get("JWT_SECRET_KEY")
if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET_KEY environment variable must be set")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

class UserRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    MEMBER = "member"
    VIEWER = "viewer"

class TokenType(str, Enum):
    ACCESS = "access"
    REFRESH = "refresh"

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    first_name: str = Field(..., min_length=1, max_length=100)
    last_name: str = Field(..., min_length=1, max_length=100)
    role: Optional[UserRole] = UserRole.MEMBER

    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v

    @field_validator('first_name', 'last_name')
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        sanitized = re.sub(r'[<>"\'/;()&]', '', v)
        return sanitized.strip()

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    remember_me: Optional[bool] = False

class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=1)

class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = None

class PasswordResetRequest(BaseModel):
    email: EmailStr

class PasswordResetConfirm(BaseModel):
    token: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator('new_password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v

class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator('new_password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: dict

class UserResponse(BaseModel):
    id: str
    email: str
    first_name: str
    last_name: str
    role: UserRole
    is_active: bool
    is_verified: bool
    created_at: datetime
    last_login: Optional[datetime] = None

class MessageResponse(BaseModel):
    message: str
    success: bool = True

class AuthDatabase:
    def __init__(self):
        self.users: dict = {}
        self.email_index: dict = {}
        self.sessions: dict = {}
        self.blacklisted_tokens: set = set()
        self.password_reset_tokens: dict = {}
        self.email_verification_tokens: dict = {}
        self.api_keys: dict = {}
        self.login_attempts: dict = {}
        self.audit_logs: list = []

    def hash_password(self, password: str) -> str:
        salt = bcrypt.gensalt(rounds=12)
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

    def verify_password(self, password: str, hashed: str) -> bool:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

    def create_user(self, user_data: dict) -> dict:
        user_id = str(uuid.uuid4())
        now = datetime.utcnow()
        
        user = {
            "id": user_id,
            "email": user_data["email"].lower(),
            "password_hash": self.hash_password(user_data["password"]),
            "first_name": user_data["first_name"],
            "last_name": user_data["last_name"],
            "role": user_data.get("role", UserRole.MEMBER),
            "is_active": True,
            "is_verified": False,
            "created_at": now,
            "updated_at": now,
            "last_login": None,
            "failed_login_attempts": 0,
            "locked_until": None
        }
        
        self.users[user_id] = user
        self.email_index[user["email"]] = user_id
        
        verification_token = secrets.token_urlsafe(32)
        self.email_verification_tokens[verification_token] = {
            "user_id": user_id,
            "created_at": now,
            "expires_at": now + timedelta(hours=24)
        }
        
        return user, verification_token

    def get_user_by_email(self, email: str) -> Optional[dict]:
        email_lower = email.lower()
        user_id = self.email_index.get(email_lower)
        if user_id:
            return self.users.get(user_id)
        return None

    def get_user_by_id(self, user_id: str) -> Optional[dict]:
        return self.users.get(user_id)

    def update_user(self, user_id: str, updates: dict) -> Optional[dict]:
        if user_id in self.users:
            self.users[user_id].update(updates)
            self.users[user_id]["updated_at"] = datetime.utcnow()
            return self.users[user_id]
        return None

    def create_session(self, user_id: str, refresh_token: str, user_agent: str = None, ip_address: str = None) -> dict:
        session_id = str(uuid.uuid4())
        now = datetime.utcnow()
        
        session = {
            "id": session_id,
            "user_id": user_id,
            "refresh_token_hash": hashlib.sha256(refresh_token.encode()).hexdigest(),
            "user_agent": user_agent,
            "ip_address": ip_address,
            "created_at": now,
            "expires_at": now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
            "is_active": True
        }
        
        self.sessions[session_id] = session
        return session

    def get_session_by_refresh_token(self, refresh_token: str) -> Optional[dict]:
        token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
        for session in self.sessions.values():
            if session["refresh_token_hash"] == token_hash and session["is_active"]:
                return session
        return None

    def invalidate_session(self, session_id: str) -> bool:
        if session_id in self.sessions:
            self.sessions[session_id]["is_active"] = False
            return True
        return False

    def invalidate_all_user_sessions(self, user_id: str) -> int:
        count = 0
        for session in self.sessions.values():
            if session["user_id"] == user_id and session["is_active"]:
                session["is_active"] = False
                count += 1
        return count

    def blacklist_token(self, token: str, expires_at: datetime) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        self.blacklisted_tokens.add(token_hash)

    def is_token_blacklisted(self, token: str) -> bool:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        return token_hash in self.blacklisted_tokens

    def create_password_reset_token(self, user_id: str) -> str:
        token = secrets.token_urlsafe(32)
        now = datetime.utcnow()
        
        self.password_reset_tokens[token] = {
            "user_id": user_id,
            "created_at": now,
            "expires_at": now + timedelta(hours=1),
            "used": False
        }
        
        return token

    def validate_password_reset_token(self, token: str) -> Optional[str]:
        token_data = self.password_reset_tokens.get(token)
        if not token_data:
            return None
        if token_data["used"]:
            return None
        if datetime.utcnow() > token_data["expires_at"]:
            return None
        return token_data["user_id"]

    def use_password_reset_token(self, token: str) -> bool:
        if token in self.password_reset_tokens:
            self.password_reset_tokens[token]["used"] = True
            return True
        return False

    def verify_email_token(self, token: str) -> Optional[str]:
        token_data = self.email_verification_tokens.get(token)
        if not token_data:
            return None
        if datetime.utcnow() > token_data["expires_at"]:
            return None
        return token_data["user_id"]

    def record_login_attempt(self, email: str, success: bool, ip_address: str) -> None:
        key = f"{email}:{ip_address}"
        now = datetime.utcnow()
        
        if key not in self.login_attempts:
            self.login_attempts[key] = []
        
        self.login_attempts[key].append({
            "timestamp": now,
            "success": success
        })
        
        cutoff = now - timedelta(minutes=15)
        self.login_attempts[key] = [
            attempt for attempt in self.login_attempts[key]
            if attempt["timestamp"] > cutoff
        ]

    def get_failed_login_attempts(self, email: str, ip_address: str) -> int:
        key = f"{email}:{ip_address}"
        attempts = self.login_attempts.get(key, [])
        return sum(1 for a in attempts if not a["success"])

    def add_audit_log(self, user_id: str, action: str, details: dict, ip_address: str) -> None:
        self.audit_logs.append({
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "action": action,
            "details": details,
            "ip_address": ip_address,
            "timestamp": datetime.utcnow()
        })

auth_db = AuthDatabase()

def create_access_token(user_id: str, role: str, expires_delta: Optional[timedelta] = None) -> str:
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    payload = {
        "sub": user_id,
        "role": role,
        "type": TokenType.ACCESS,
        "exp": expire,
        "iat": datetime.utcnow(),
        "jti": str(uuid.uuid4())
    }
    
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def create_refresh_token(user_id: str) -> str:
    expire = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    
    payload = {
        "sub": user_id,
        "type": TokenType.REFRESH,
        "exp": expire,
        "iat": datetime.utcnow(),
        "jti": str(uuid.uuid4())
    }
    
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

async def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None)
) -> dict:
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authorization header",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header format",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    token = parts[1]
    
    if auth_db.is_token_blacklisted(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    payload = decode_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    if payload.get("type") != TokenType.ACCESS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    user = auth_db.get_user_by_id(payload["sub"])
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is deactivated",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    if user.get("locked_until") and datetime.utcnow() < user["locked_until"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is temporarily locked",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    return user

async def get_optional_user(
    request: Request,
    authorization: Optional[str] = Header(None)
) -> Optional[dict]:
    if not authorization:
        return None
    try:
        return await get_current_user(request, authorization)
    except HTTPException:
        return None

def require_role(allowed_roles: List[UserRole]):
    async def role_checker(current_user: dict = Depends(get_current_user)) -> dict:
        user_role = current_user.get("role")
        if user_role not in [role.value for role in allowed_roles]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required roles: {[r.value for r in allowed_roles]}"
            )
        return current_user
    return role_checker

def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    description="Create a new user account with email verification"
)
@limiter.limit("5/minute")
async def register(
    request: Request,
    register_data: RegisterRequest
) -> UserResponse:
    client_ip = get_client_ip(request)
    
    existing_user = auth_db.get_user_by_email(register_data.email)
    if existing_user:
        auth_db.add_audit_log(
            user_id="anonymous",
            action="register_failed",
            details={"email": register_data.email, "reason": "email_exists"},
            ip_address=client_ip
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists"
        )
    
    user_data = {
        "email": register_data.email,
        "password": register_data.password,
        "first_name": register_data.first_name,
        "last_name": register_data.last_name,
        "role": register_data.role
    }
    
    user, verification_token = auth_db.create_user(user_data)
    
    auth_db.add_audit_log(
        user_id=user["id"],
        action="user_registered",
        details={"email": user["email"], "verification_token_created": True},
        ip_address=client_ip
    )
    
    return UserResponse(
        id=user["id"],
        email=user["email"],
        first_name=user["first_name"],
        last_name=user["last_name"],
        role=user["role"],
        is_active=user["is_active"],
        is_verified=user["is_verified"],
        created_at=user["created_at"],
        last_login=user["last_login"]
    )

@router.post(
    "/login",
    response_model=TokenResponse,
    summary="User login",
    description="Authenticate user and return JWT tokens"
)
@limiter.limit("10/minute")
async def login(
    request: Request,
    login_data: LoginRequest
) -> TokenResponse:
    client_ip = get_client_ip(request)
    user_agent = request.headers.get("User-Agent", "unknown")
    
    failed_attempts = auth_db.get_failed_login_attempts(login_data.email, client_ip)
    if failed_attempts >= 5:
        auth_db.add_audit_log(
            user_id="anonymous",
            action="login_blocked",
            details={"email": login_data.email, "reason": "too_many_attempts"},
            ip_address=client_ip
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again later."
        )
    
    user = auth_db.get_user_by_email(login_data.email)
    
    if not user:
        auth_db.record_login_attempt(login_data.email, False, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    if not user["is_active"]:
        auth_db.record_login_attempt(login_data.email, False, client_ip)
        auth_db.add_audit_log(
            user_id=user["id"],
            action="login_failed",
            details={"reason": "account_deactivated"},
            ip_address=client_ip
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account has been deactivated"
        )
    
    if user.get("locked_until") and datetime.utcnow() < user["locked_until"]:
        auth_db.record_login_attempt(login_data.email, False, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is temporarily locked. Please try again later."
        )
    
    if not auth_db.verify_password(login_data.password, user["password_hash"]):
        auth_db.record_login_attempt(login_data.email, False, client_ip)
        
        user["failed_login_attempts"] = user.get("failed_login_attempts", 0) + 1
        
        if user["failed_login_attempts"] >= 5:
            user["locked_until"] = datetime.utcnow() + timedelta(minutes=30)
            auth_db.add_audit_log(
                user_id=user["id"],
                action="account_locked",
                details={"reason": "too_many_failed_attempts"},
                ip_address=client_ip
            )
        
        auth_db.update_user(user["id"], {
            "failed_login_attempts": user["failed_login_attempts"],
            "locked_until": user.get("locked_until")
        })
        
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    auth_db.record_login_attempt(login_data.email, True, client_ip)
    
    auth_db.update_user(user["id"], {
        "failed_login_attempts": 0,
        "locked_until": None,
        "last_login": datetime.utcnow()
    })
    
    expires_delta = timedelta(days=7) if login_data.remember_me else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(user["id"], user["role"], expires_delta)
    refresh_token = create_refresh_token(user["id"])
    
    auth_db.create_session(
        user_id=user["id"],
        refresh_token=refresh_token,
        user_agent=user_agent,
        ip_address=client_ip
    )
    
    auth_db.add_audit_log(
        user_id=user["id"],
        action="user_login",
        details={"user_agent": user_agent},
        ip_address=client_ip
    )
    
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=int(expires_delta.total_seconds()),
        user={
            "id": user["id"],
            "email": user["email"],
            "first_name": user["first_name"],
            "last_name": user["last_name"],
            "role": user["role"]
        }
    )

@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Refresh access token",
    description="Get a new access token using a valid refresh token"
)
@limiter.limit("30/minute")
async def refresh_token(
    request: Request,
    refresh_data: RefreshTokenRequest
) -> TokenResponse:
    client_ip = get_client_ip(request)
    
    if auth_db.is_token_blacklisted(refresh_data.refresh_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked"
        )
    
    payload = decode_token(refresh_data.refresh_token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token"
        )
    
    if payload.get("type") != TokenType.REFRESH:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type"
        )
    
    session = auth_db.get_session_by_refresh_token(refresh_data.refresh_token)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session not found or expired"
        )
    
    if datetime.utcnow() > session["expires_at"]:
        auth_db.invalidate_session(session["id"])
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired"
        )
    
    user = auth_db.get_user_by_id(payload["sub"])
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    if not user["is_active"]:
        auth_db.invalidate_session(session["id"])
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is deactivated"
        )
    
    auth_db.invalidate_session(session["id"])
    auth_db.blacklist_token(refresh_data.refresh_token, session["expires_at"])
    
    new_access_token = create_access_token(user["id"], user["role"])
    new_refresh_token = create_refresh_token(user["id"])
    
    auth_db.create_session(
        user_id=user["id"],
        refresh_token=new_refresh_token,
        user_agent=request.headers.get("User-Agent"),
        ip_address=client_ip
    )
    
    auth_db.add_audit_log(
        user_id=user["id"],
        action="token_refreshed",
        details={},
        ip_address=client_ip
    )
    
    return TokenResponse(
        access_token=new_access_token,
        refresh_token=new_refresh_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user={
            "id": user["id"],
            "email": user["email"],
            "first_name": user["first_name"],
            "last_name": user["last_name"],
            "role": user["role"]
        }
    )

@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="User logout",
    description="Logout user and invalidate tokens"
)
@limiter.limit("30/minute")
async def logout(
    request: Request,
    logout_data: Optional[LogoutRequest] = None,
    current_user: dict = Depends(get_current_user),
    authorization: Optional[str] = Header(None)
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    if authorization:
        parts = authorization.split()
        if len(parts) == 2:
            access_token = parts[1]
            payload = decode_token(access_token)
            if payload and payload.get("exp"):
                expires_at = datetime.utcfromtimestamp(payload["exp"])
                auth_db.blacklist_token(access_token, expires_at)
    
    if logout_data and logout_data.refresh_token:
        session = auth_db.get_session_by_refresh_token(logout_data.refresh_token)
        if session:
            auth_db.invalidate_session(session["id"])
            auth_db.blacklist_token(logout_data.refresh_token, session["expires_at"])
    
    auth_db.add_audit_log(
        user_id=current_user["id"],
        action="user_logout",
        details={},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message="Successfully logged out",
        success=True
    )

@router.post(
    "/logout-all",
    response_model=MessageResponse,
    summary="Logout from all devices",
    description="Invalidate all active sessions for the current user"
)
@limiter.limit("5/minute")
async def logout_all(
    request: Request,
    current_user: dict = Depends(get_current_user),
    authorization: Optional[str] = Header(None)
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    invalidated_count = auth_db.invalidate_all_user_sessions(current_user["id"])
    
    if authorization:
        parts = authorization.split()
        if len(parts) == 2:
            access_token = parts[1]
            payload = decode_token(access_token)
            if payload and payload.get("exp"):
                expires_at = datetime.utcfromtimestamp(payload["exp"])
                auth_db.blacklist_token(access_token, expires_at)
    
    auth_db.add_audit_log(
        user_id=current_user["id"],
        action="logout_all_sessions",
        details={"sessions_invalidated": invalidated_count},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message=f"Successfully logged out from {invalidated_count} session(s)",
        success=True
    )

@router.post(
    "/password-reset",
    response_model=MessageResponse,
    summary="Request password reset",
    description="Send password reset email to user"
)
@limiter.limit("3/minute")
async def request_password_reset(
    request: Request,
    reset_data: PasswordResetRequest
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    user = auth_db.get_user_by_email(reset_data.email)
    
    if user:
        reset_token = auth_db.create_password_reset_token(user["id"])
        
        auth_db.add_audit_log(
            user_id=user["id"],
            action="password_reset_requested",
            details={"token_created": True},
            ip_address=client_ip
        )
    
    return MessageResponse(
        message="If an account with that email exists, a password reset link has been sent",
        success=True
    )

@router.post(
    "/password-reset/confirm",
    response_model=MessageResponse,
    summary="Confirm password reset",
    description="Reset password using the reset token"
)
@limiter.limit("5/minute")
async def confirm_password_reset(
    request: Request,
    confirm_data: PasswordResetConfirm
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    user_id = auth_db.validate_password_reset_token(confirm_data.token)
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token"
        )
    
    user = auth_db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User not found"
        )
    
    new_password_hash = auth_db.hash_password(confirm_data.new_password)
    auth_db.update_user(user_id, {"password_hash": new_password_hash})
    
    auth_db.use_password_reset_token(confirm_data.token)
    
    auth_db.invalidate_all_user_sessions(user_id)
    
    auth_db.add_audit_log(
        user_id=user_id,
        action="password_reset_completed",
        details={"all_sessions_invalidated": True},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message="Password has been reset successfully. Please login with your new password.",
        success=True
    )

@router.post(
    "/change-password",
    response_model=MessageResponse,
    summary="Change password",
    description="Change password for authenticated user"
)
@limiter.limit("5/minute")
async def change_password(
    request: Request,
    password_data: ChangePasswordRequest,
    current_user: dict = Depends(get_current_user)
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    if not auth_db.verify_password(password_data.current_password, current_user["password_hash"]):
        auth_db.add_audit_log(
            user_id=current_user["id"],
            action="password_change_failed",
            details={"reason": "incorrect_current_password"},
            ip_address=client_ip
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect"
        )
    
    if password_data.current_password == password_data.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from current password"
        )
    
    new_password_hash = auth_db.hash_password(password_data.new_password)
    auth_db.update_user(current_user["id"], {"password_hash": new_password_hash})
    
    auth_db.add_audit_log(
        user_id=current_user["id"],
        action="password_changed",
        details={},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message="Password has been changed successfully",
        success=True
    )

@router.post(
    "/verify-email/{token}",
    response_model=MessageResponse,
    summary="Verify email",
    description="Verify user email using verification token"
)
@limiter.limit("10/minute")
async def verify_email(
    request: Request,
    token: str
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    user_id = auth_db.verify_email_token(token)
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token"
        )
    
    user = auth_db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User not found"
        )
    
    if user["is_verified"]:
        return MessageResponse(
            message="Email is already verified",
            success=True
        )
    
    auth_db.update_user(user_id, {"is_verified": True})
    
    if token in auth_db.email_verification_tokens:
        del auth_db.email_verification_tokens[token]
    
    auth_db.add_audit_log(
        user_id=user_id,
        action="email_verified",
        details={},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message="Email has been verified successfully",
        success=True
    )

@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current user",
    description="Get details of the currently authenticated user"
)
@limiter.limit("100/minute")
async def get_current_user_info(
    request: Request,
    current_user: dict = Depends(get_current_user)
) -> UserResponse:
    return UserResponse(
        id=current_user["id"],
        email=current_user["email"],
        first_name=current_user["first_name"],
        last_name=current_user["last_name"],
        role=current_user["role"],
        is_active=current_user["is_active"],
        is_verified=current_user["is_verified"],
        created_at=current_user["created_at"],
        last_login=current_user["last_login"]
    )

@router.get(
    "/sessions",
    summary="List active sessions",
    description="Get all active sessions for the current user"
)
@limiter.limit("30/minute")
async def list_sessions(
    request: Request,
    current_user: dict = Depends(get_current_user)
) -> List[dict]:
    user_sessions = []
    for session in auth_db.sessions.values():
        if session["user_id"] == current_user["id"] and session["is_active"]:
            if datetime.utcnow() < session["expires_at"]:
                user_sessions.append({
                    "id": session["id"],
                    "user_agent": session["user_agent"],
                    "ip_address": session["ip_address"],
                    "created_at": session["created_at"].isoformat(),
                    "expires_at": session["expires_at"].isoformat()
                })
    
    return user_sessions

@router.delete(
    "/sessions/{session_id}",
    response_model=MessageResponse,
    summary="Revoke session",
    description="Revoke a specific session"
)
@limiter.limit("30/minute")
async def revoke_session(
    request: Request,
    session_id: str,
    current_user: dict = Depends(get_current_user)
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    session = auth_db.sessions.get(session_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    if session["user_id"] != current_user["id"]:
        if current_user["role"] != UserRole.ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You can only revoke your own sessions"
            )
    
    auth_db.invalidate_session(session_id)
    
    auth_db.add_audit_log(
        user_id=current_user["id"],
        action="session_revoked",
        details={"session_id": session_id},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message="Session has been revoked",
        success=True
    )

@router.post(
    "/api-keys",
    summary="Generate API key",
    description="Generate a new API key for service-to-service authentication"
)
@limiter.limit("5/minute")
async def generate_api_key(
    request: Request,
    current_user: dict = Depends(require_role([UserRole.ADMIN, UserRole.MANAGER]))
) -> dict:
    client_ip = get_client_ip(request)
    
    api_key = f"pm_{secrets.token_urlsafe(32)}"
    key_id = str(uuid.uuid4())
    
    auth_db.api_keys[key_id] = {
        "id": key_id,
        "key_hash": hashlib.sha256(api_key.encode()).hexdigest(),
        "user_id": current_user["id"],
        "created_at": datetime.utcnow(),
        "last_used": None,
        "is_active": True
    }
    
    auth_db.add_audit_log(
        user_id=current_user["id"],
        action="api_key_generated",
        details={"key_id": key_id},
        ip_address=client_ip
    )
    
    return {
        "key_id": key_id,
        "api_key": api_key,
        "message": "Store this API key securely. It will not be shown again."
    }

@router.delete(
    "/api-keys/{key_id}",
    response_model=MessageResponse,
    summary="Revoke API key",
    description="Revoke an API key"
)
@limiter.limit("10/minute")
async def revoke_api_key(
    request: Request,
    key_id: str,
    current_user: dict = Depends(require_role([UserRole.ADMIN, UserRole.MANAGER]))
) -> MessageResponse:
    client_ip = get_client_ip(request)
    
    api_key_data = auth_db.api_keys.get(key_id)
    if not api_key_data:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found"
        )
    
    if api_key_data["user_id"] != current_user["id"]:
        if current_user["role"] != UserRole.ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You can only revoke your own API keys"
            )
    
    auth_db.api_keys[key_id]["is_active"] = False
    
    auth_db.add_audit_log(
        user_id=current_user["id"],
        action="api_key_revoked",
        details={"key_id": key_id},
        ip_address=client_ip
    )
    
    return MessageResponse(
        message="API key has been revoked",
        success=True
    )

@router.get(
    "/api-keys",
    summary="List API keys",
    description="List all API keys for the current user"
)
@limiter.limit("30/minute")
async def list_api_keys(
    request: Request,
    current_user: dict = Depends(require_role([UserRole.ADMIN, UserRole.MANAGER]))
) -> List[dict]:
    user_keys = []
    for key_data in auth_db.api_keys.values():
        if key_data["user_id"] == current_user["id"]:
            user_keys.append({
                "id": key_data["id"],
                "created_at": key_data["created_at"].isoformat(),
                "last_used": key_data["last_used"].isoformat() if key_data["last_used"] else None,
                "is_active": key_data["is_active"]
            })
    
    return user_keys