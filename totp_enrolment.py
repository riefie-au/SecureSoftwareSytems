from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select
from audit import client_ip, log_event
from database import SessionLocal
from ip_velocity import check_ip_velocity
from models import User
from schemas import TOTPEnrolConfirm, TOTPEnrolStart
from security import confirm_totp_enrollment, encrypt_totp_secret, generate_totp_secret, generate_totp_uri, verify_password

router = APIRouter(prefix="/totp", tags=["totp"])

INVALID = "Invalid email, password, or TOTP code"

def record_failure(session, user: User, ip: str): # Count the failure towards the lockout, log it, and stop the request with the generic 401.
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= 5:
        user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
    session.commit()
    log_event("account_locked" if user.locked_until else "totp_enrolment_failed", user.id, "failure", ip)
    raise HTTPException(status_code=401, detail=INVALID)

def check_password(session, email: str, password: str, ip: str) -> User: # checks the password and other conditions before proceeding with TOTP enrolment
    if not check_ip_velocity(ip):
        raise HTTPException(status_code=429, detail="Too many login attempts. Please try again later.")

    user = session.scalar(select(User).where(User.email == email))
    if user is None:
        log_event("totp_enrolment_failed", None, "failure", ip, {"reason": "unknown_email"})
        raise HTTPException(status_code=401, detail=INVALID)

    if user.locked_until and user.locked_until.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc):
        raise HTTPException(status_code=423, detail="Account temporarily locked")

    if not verify_password(password, user.password_hash):
        record_failure(session, user, ip)

    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="TOTP is already enabled for this account")
    return user

@router.post("/enrol")
def start_enrolment(data: TOTPEnrolStart, request: Request): # starts the TOTP enrolment process
    ip = client_ip(request)
    with SessionLocal() as session:
        user = check_password(session, data.email, data.password, ip)

        secret = generate_totp_secret()
        user.totp_secret_encrypted = encrypt_totp_secret(secret)   # stored encrypted, AES-256-GCM
        session.commit()
        log_event("totp_enrolment_started", user.id, "success", ip)

    return {
        "secret": secret,
        "otpauth_uri": generate_totp_uri(secret, data.email),
        "next": "Add the secret to your authenticator app and confirm with a TOTP code using the /totp/confirm endpoint."
    }

@router.post("/confirm")
def confirm_enrolment(data: TOTPEnrolConfirm, request: Request): 
    ip = client_ip(request)
    with SessionLocal() as session:
        user = check_password(session, data.email, data.password, ip)

        if not user.totp_secret_encrypted or not confirm_totp_enrollment(user.totp_secret_encrypted, data.code):
            record_failure(session, user, ip)

        user.totp_enabled = True
        user.failed_login_attempts = 0
        user.locked_until = None
        session.commit()
        log_event("totp_enabled", user.id, "success", ip)

    return { "message": "TOTP enrolment confirmed and enabled successfully. Log in with your email, password and code from your app." }