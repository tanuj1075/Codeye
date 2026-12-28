from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session, joinedload

from app.core.deps import get_client_ip, get_current_user
from app.core.security import (
    create_access_token,
    hash_password,
    login_rate_limiter,
    validate_password_strength,
    verify_password,
)
from app.database.session import get_db
from app.models.models import User
from app.schemas.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    TokenResponse,
    UserSummary,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _user_summary(u: User) -> UserSummary:
    return UserSummary(
        id=u.id,
        email=u.email,
        full_name=u.full_name,
        initials=u.initials,
        title=u.title,
        role=u.role,
        is_active=u.is_active,
        must_change_password=u.must_change_password,
        onboarding_completed=u.onboarding_completed,
        last_login_at=u.last_login_at,
        created_at=u.created_at,
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    email = payload.email.strip().lower()
    rate_key = f"{ip}:{email}"

    if login_rate_limiter.is_limited(rate_key):
        record_audit(
            db, action="AUTH.RATE_LIMITED", actor_email=email, actor_name=email,
            target_entity="auth", target_id=email, source_ip=ip, result="DENIED",
            metadata={"reason": "Too many failed login attempts"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait a few minutes before retrying.",
        )

    user = (
        db.query(User)
        .options(joinedload(User.role_rel))
        .filter(User.email == email)
        .first()
    )
    if not user or not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rate_key)
        entry = record_audit(
            db, action="AUTH.LOGIN_FAILED", actor_email=email, actor_name=email,
            target_entity="auth", target_id=email, source_ip=ip, result="DENIED",
            metadata={"reason": "Invalid credentials"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid analyst credentials. Attempt logged ({entry.audit_code}).",
        )

    if not user.is_active:
        record_audit(
            db, action="AUTH.LOGIN_DISABLED", actor_id=user.id, actor_email=user.email,
            actor_name=user.full_name, target_entity="user", target_id=str(user.id),
            source_ip=ip, result="DENIED",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been disabled by an administrator.",
        )

    login_rate_limiter.reset(rate_key)
    user.last_login_at = datetime.now(timezone.utc)
    record_audit(
        db, action="AUTH.LOGIN", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="user", target_id=str(user.id),
        source_ip=ip, result="SUCCESS", metadata={"role": user.role},
    )
    db.commit()

    token = create_access_token({"sub": str(user.id), "email": user.email, "role": user.role})
    return TokenResponse(access_token=token, user=_user_summary(user))


@router.post("/logout")
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    record_audit(
        db, action="AUTH.LOGOUT", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="user", target_id=str(user.id),
        source_ip=get_client_ip(request), result="SUCCESS",
    )
    db.commit()
    return {"message": "Signed out successfully."}


@router.get("/me", response_model=UserSummary)
def me(user: User = Depends(get_current_user)):
    return _user_summary(user)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    strength_err = validate_password_strength(payload.new_password)
    if strength_err:
        raise HTTPException(status_code=400, detail=strength_err)
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    record_audit(
        db, action="AUTH.PASSWORD_CHANGED", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="user", target_id=str(user.id),
        source_ip=get_client_ip(request), result="SUCCESS",
    )
    db.commit()
    return {"message": "Password updated successfully."}


@router.post("/onboarding/complete")
def complete_onboarding(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.onboarding_completed = True
    db.commit()
    return {"onboarding_completed": True}
