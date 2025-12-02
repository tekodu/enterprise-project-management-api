from fastapi import APIRouter, Depends, HTTPException, Request, status
from typing import List, Optional
from slowapi import Limiter
from slowapi.util import get_remote_address
from pydantic import BaseModel, Field
from datetime import datetime, timedelta
from enum import Enum
import uuid
import hashlib
import secrets

from models import SessionCreate, SessionUpdate, SessionResponse
from database import get_database
from auth import get_current_user

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/sessions", tags=["Sessions"])


class SessionStatus(str, Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    LOGGED_OUT = "logged_out"


class SessionCreateRequest(BaseModel):
    device_name: Optional[str] = Field(None, max_length=255)
    device_type: Optional[str] = Field(None, max_length=100)
    ip_address: Optional[str] = Field(None, max_length=45)
    user_agent: Optional[str] = Field(None, max_length=500)
    location: Optional[str] = Field(None, max_length=255)
    expires_in_hours: Optional[int] = Field(default=24, ge=1, le=720)


class SessionUpdateRequest(BaseModel):
    device_name: Optional[str] = Field(None, max_length=255)
    is_trusted: Optional[bool] = None
    extend_hours: Optional[int] = Field(None, ge=1, le=168)


class SessionResponseModel(BaseModel):
    id: str
    user_id: str
    device_name: Optional[str]
    device_type: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    location: Optional[str]
    status: SessionStatus
    is_current: bool
    is_trusted: bool
    created_at: datetime
    last_activity_at: datetime
    expires_at: datetime


class SessionListResponse(BaseModel):
    sessions: List[SessionResponseModel]
    total: int
    active_count: int


class SessionStatsResponse(BaseModel):
    total_sessions: int
    active_sessions: int
    expired_sessions: int
    revoked_sessions: int
    devices: dict
    locations: List[str]
    last_activity: Optional[datetime]


sessions_db: dict = {}
session_tokens_db: dict = {}
blacklisted_tokens: set = set()


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def sanitize_input(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    dangerous_patterns = ["<script", "javascript:", "onclick", "onerror", "onload"]
    sanitized = value
    for pattern in dangerous_patterns:
        sanitized = sanitized.replace(pattern, "")
    return sanitized[:500]


def log_audit(action: str, user_id: str, resource_id: str, details: dict):
    print(f"AUDIT: {datetime.utcnow().isoformat()} | {action} | user={user_id} | resource={resource_id} | {details}")


@router.post("", response_model=SessionResponseModel, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
async def create_session(
    request: Request,
    session_data: SessionCreateRequest,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    
    session_id = str(uuid.uuid4())
    session_token = generate_session_token()
    token_hash = hash_token(session_token)
    
    now = datetime.utcnow()
    expires_at = now + timedelta(hours=session_data.expires_in_hours)
    
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")
    
    session = {
        "id": session_id,
        "user_id": user_id,
        "token_hash": token_hash,
        "device_name": sanitize_input(session_data.device_name) or "Unknown Device",
        "device_type": sanitize_input(session_data.device_type) or "unknown",
        "ip_address": session_data.ip_address or client_ip,
        "user_agent": sanitize_input(session_data.user_agent) or sanitize_input(user_agent),
        "location": sanitize_input(session_data.location),
        "status": SessionStatus.ACTIVE,
        "is_current": True,
        "is_trusted": False,
        "created_at": now,
        "last_activity_at": now,
        "expires_at": expires_at
    }
    
    sessions_db[session_id] = session
    session_tokens_db[token_hash] = session_id
    
    log_audit("SESSION_CREATED", user_id, session_id, {
        "device": session["device_name"],
        "ip": session["ip_address"]
    })
    
    response = SessionResponseModel(**{k: v for k, v in session.items() if k != "token_hash"})
    return response


@router.get("", response_model=SessionListResponse)
@limiter.limit("100/minute")
async def list_sessions(
    request: Request,
    status_filter: Optional[SessionStatus] = None,
    device_type: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    
    user_sessions = [
        s for s in sessions_db.values()
        if s["user_id"] == user_id
    ]
    
    now = datetime.utcnow()
    for session in user_sessions:
        if session["status"] == SessionStatus.ACTIVE and session["expires_at"] < now:
            session["status"] = SessionStatus.EXPIRED
    
    if status_filter:
        user_sessions = [s for s in user_sessions if s["status"] == status_filter]
    
    if device_type:
        user_sessions = [s for s in user_sessions if s["device_type"] == device_type]
    
    user_sessions.sort(key=lambda x: x["last_activity_at"], reverse=True)
    
    total = len(user_sessions)
    active_count = len([s for s in user_sessions if s["status"] == SessionStatus.ACTIVE])
    
    paginated = user_sessions[skip:skip + limit]
    
    session_responses = [
        SessionResponseModel(**{k: v for k, v in s.items() if k != "token_hash"})
        for s in paginated
    ]
    
    return SessionListResponse(
        sessions=session_responses,
        total=total,
        active_count=active_count
    )


@router.get("/current", response_model=SessionResponseModel)
@limiter.limit("100/minute")
async def get_current_session(
    request: Request,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    current_session_id = current_user.get("session_id")
    
    if current_session_id and current_session_id in sessions_db:
        session = sessions_db[current_session_id]
        if session["user_id"] == user_id:
            session["last_activity_at"] = datetime.utcnow()
            return SessionResponseModel(**{k: v for k, v in session.items() if k != "token_hash"})
    
    user_sessions = [
        s for s in sessions_db.values()
        if s["user_id"] == user_id and s["status"] == SessionStatus.ACTIVE
    ]
    
    if not user_sessions:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active session found"
        )
    
    current = max(user_sessions, key=lambda x: x["last_activity_at"])
    current["is_current"] = True
    current["last_activity_at"] = datetime.utcnow()
    
    return SessionResponseModel(**{k: v for k, v in current.items() if k != "token_hash"})


@router.get("/stats", response_model=SessionStatsResponse)
@limiter.limit("50/minute")
async def get_session_stats(
    request: Request,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    
    user_sessions = [
        s for s in sessions_db.values()
        if s["user_id"] == user_id
    ]
    
    now = datetime.utcnow()
    for session in user_sessions:
        if session["status"] == SessionStatus.ACTIVE and session["expires_at"] < now:
            session["status"] = SessionStatus.EXPIRED
    
    total = len(user_sessions)
    active = len([s for s in user_sessions if s["status"] == SessionStatus.ACTIVE])
    expired = len([s for s in user_sessions if s["status"] == SessionStatus.EXPIRED])
    revoked = len([s for s in user_sessions if s["status"] == SessionStatus.REVOKED])
    
    devices = {}
    for s in user_sessions:
        device_type = s.get("device_type", "unknown")
        devices[device_type] = devices.get(device_type, 0) + 1
    
    locations = list(set(
        s.get("location") for s in user_sessions
        if s.get("location")
    ))
    
    last_activity = None
    if user_sessions:
        last_activity = max(s["last_activity_at"] for s in user_sessions)
    
    return SessionStatsResponse(
        total_sessions=total,
        active_sessions=active,
        expired_sessions=expired,
        revoked_sessions=revoked,
        devices=devices,
        locations=locations,
        last_activity=last_activity
    )


@router.get("/{session_id}", response_model=SessionResponseModel)
@limiter.limit("100/minute")
async def get_session(
    request: Request,
    session_id: str,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    user_role = current_user.get("role", "member")
    
    if session_id not in sessions_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    session = sessions_db[session_id]
    
    if session["user_id"] != user_id and user_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to view this session"
        )
    
    now = datetime.utcnow()
    if session["status"] == SessionStatus.ACTIVE and session["expires_at"] < now:
        session["status"] = SessionStatus.EXPIRED
    
    return SessionResponseModel(**{k: v for k, v in session.items() if k != "token_hash"})


@router.put("/{session_id}", response_model=SessionResponseModel)
@limiter.limit("50/minute")
async def update_session(
    request: Request,
    session_id: str,
    update_data: SessionUpdateRequest,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    
    if session_id not in sessions_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    session = sessions_db[session_id]
    
    if session["user_id"] != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to update this session"
        )
    
    if session["status"] != SessionStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot update inactive session"
        )
    
    if update_data.device_name is not None:
        session["device_name"] = sanitize_input(update_data.device_name)
    
    if update_data.is_trusted is not None:
        session["is_trusted"] = update_data.is_trusted
    
    if update_data.extend_hours is not None:
        session["expires_at"] = session["expires_at"] + timedelta(hours=update_data.extend_hours)
    
    session["last_activity_at"] = datetime.utcnow()
    
    log_audit("SESSION_UPDATED", user_id, session_id, {
        "updates": update_data.model_dump(exclude_none=True)
    })
    
    return SessionResponseModel(**{k: v for k, v in session.items() if k != "token_hash"})


@router.delete("/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("30/minute")
async def revoke_session(
    request: Request,
    session_id: str,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    user_role = current_user.get("role", "member")
    
    if session_id not in sessions_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    session = sessions_db[session_id]
    
    if session["user_id"] != user_id and user_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to revoke this session"
        )
    
    session["status"] = SessionStatus.REVOKED
    
    if session.get("token_hash"):
        blacklisted_tokens.add(session["token_hash"])
    
    log_audit("SESSION_REVOKED", user_id, session_id, {
        "revoked_by": user_id,
        "was_admin_action": session["user_id"] != user_id
    })
    
    return None


@router.post("/revoke-all", status_code=status.HTTP_200_OK)
@limiter.limit("10/minute")
async def revoke_all_sessions(
    request: Request,
    except_current: bool = True,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    current_session_id = current_user.get("session_id")
    
    revoked_count = 0
    
    for session_id, session in sessions_db.items():
        if session["user_id"] != user_id:
            continue
        
        if session["status"] != SessionStatus.ACTIVE:
            continue
        
        if except_current and session_id == current_session_id:
            continue
        
        session["status"] = SessionStatus.REVOKED
        if session.get("token_hash"):
            blacklisted_tokens.add(session["token_hash"])
        revoked_count += 1
    
    log_audit("ALL_SESSIONS_REVOKED", user_id, "all", {
        "revoked_count": revoked_count,
        "except_current": except_current
    })
    
    return {
        "message": f"Successfully revoked {revoked_count} sessions",
        "revoked_count": revoked_count
    }


@router.put("/{session_id}/refresh", response_model=SessionResponseModel)
@limiter.limit("30/minute")
async def refresh_session(
    request: Request,
    session_id: str,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    
    if session_id not in sessions_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    session = sessions_db[session_id]
    
    if session["user_id"] != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to refresh this session"
        )
    
    if session["status"] != SessionStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot refresh inactive session"
        )
    
    now = datetime.utcnow()
    
    if session["expires_at"] < now:
        session["status"] = SessionStatus.EXPIRED
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Session has expired"
        )
    
    if session.get("token_hash"):
        blacklisted_tokens.add(session["token_hash"])
    
    new_token = generate_session_token()
    new_token_hash = hash_token(new_token)
    
    session["token_hash"] = new_token_hash
    session["last_activity_at"] = now
    session["expires_at"] = now + timedelta(hours=24)
    
    session_tokens_db[new_token_hash] = session_id
    
    log_audit("SESSION_REFRESHED", user_id, session_id, {
        "new_expiry": session["expires_at"].isoformat()
    })
    
    return SessionResponseModel(**{k: v for k, v in session.items() if k != "token_hash"})


@router.put("/{session_id}/trust", response_model=SessionResponseModel)
@limiter.limit("20/minute")
async def toggle_session_trust(
    request: Request,
    session_id: str,
    trusted: bool,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_id = current_user["id"]
    
    if session_id not in sessions_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    session = sessions_db[session_id]
    
    if session["user_id"] != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to modify this session"
        )
    
    session["is_trusted"] = trusted
    session["last_activity_at"] = datetime.utcnow()
    
    log_audit("SESSION_TRUST_CHANGED", user_id, session_id, {
        "trusted": trusted
    })
    
    return SessionResponseModel(**{k: v for k, v in session.items() if k != "token_hash"})


@router.get("/validate/{token_hash}", response_model=dict)
@limiter.limit("200/minute")
async def validate_session_token(
    request: Request,
    token_hash: str,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_role = current_user.get("role", "member")
    
    if user_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    
    if token_hash in blacklisted_tokens:
        return {
            "valid": False,
            "reason": "Token is blacklisted"
        }
    
    if token_hash not in session_tokens_db:
        return {
            "valid": False,
            "reason": "Token not found"
        }
    
    session_id = session_tokens_db[token_hash]
    
    if session_id not in sessions_db:
        return {
            "valid": False,
            "reason": "Session not found"
        }
    
    session = sessions_db[session_id]
    
    if session["status"] != SessionStatus.ACTIVE:
        return {
            "valid": False,
            "reason": f"Session is {session['status']}"
        }
    
    if session["expires_at"] < datetime.utcnow():
        session["status"] = SessionStatus.EXPIRED
        return {
            "valid": False,
            "reason": "Session has expired"
        }
    
    return {
        "valid": True,
        "session_id": session_id,
        "user_id": session["user_id"],
        "expires_at": session["expires_at"].isoformat()
    }


@router.post("/cleanup", status_code=status.HTTP_200_OK)
@limiter.limit("5/minute")
async def cleanup_expired_sessions(
    request: Request,
    current_user: dict = Depends(get_current_user),
    db=Depends(get_database)
):
    user_role = current_user.get("role", "member")
    
    if user_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    
    now = datetime.utcnow()
    cleanup_threshold = now - timedelta(days=30)
    
    expired_count = 0
    cleaned_count = 0
    
    sessions_to_remove = []
    
    for session_id, session in sessions_db.items():
        if session["status"] == SessionStatus.ACTIVE and session["expires_at"] < now:
            session["status"] = SessionStatus.EXPIRED
            expired_count += 1
        
        if session["status"] in [SessionStatus.EXPIRED, SessionStatus.REVOKED, SessionStatus.LOGGED_OUT]:
            if session["last_activity_at"] < cleanup_threshold:
                sessions_to_remove.append(session_id)
    
    for session_id in sessions_to_remove:
        session = sessions_db.pop(session_id, None)
        if session and session.get("token_hash"):
            session_tokens_db.pop(session["token_hash"], None)
        cleaned_count += 1
    
    log_audit("SESSIONS_CLEANUP", current_user["id"], "system", {
        "expired": expired_count,
        "cleaned": cleaned_count
    })
    
    return {
        "message": "Session cleanup completed",
        "expired_sessions": expired_count,
        "cleaned_sessions": cleaned_count
    }