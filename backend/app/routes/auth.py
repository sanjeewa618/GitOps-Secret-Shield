"""
Auth Routes – Phase 2, Phase 5 & Hardened CAPTCHA + Real Email OTP Security
- GET  /api/v1/auth/captcha             → Server-signed single-use SVG visual CAPTCHA
- POST /api/v1/auth/signup/request-otp  → Validate email/domain, password strength & CAPTCHA, send real OTP
- POST /api/v1/auth/signup/verify-otp   → Verify OTP, create verified user & issue JWT
- POST /api/v1/auth/login/request-otp   → Verify CAPTCHA & account password FIRST, then send 2FA OTP
- POST /api/v1/auth/login/verify-otp    → Verify login 2FA OTP & issue JWT
- POST /api/v1/auth/token               → Direct OAuth2 password login (CLI / API / backward compatibility)
- POST /api/v1/auth/register            → Direct API registration (validates @ if email given)
- GET  /api/v1/auth/me                  → Returns current authenticated user profile
"""

from datetime import timedelta
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.services.auth_service import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    Token,
    UserInDB,
    authenticate_user,
    create_access_token,
    ensure_default_users,
    get_current_user,
    get_user,
    hash_password,
    login_for_access_token,
    register_user,
)
from app.services.email_otp_service import (
    create_otp_challenge,
    create_svg_captcha,
    validate_real_email,
    validate_strong_password,
    verify_and_consume_captcha,
    verify_otp_challenge,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.\-]+$")
    email: Optional[str] = Field(default=None, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)


class SignupRequestOTP(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.\- ]+$")
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)
    confirm_password: str = Field(..., min_length=1, max_length=128)
    captcha_id: str = Field(..., min_length=8, max_length=128)
    captcha_answer: str = Field(..., min_length=4, max_length=16)


class SignupVerifyOTP(BaseModel):
    challenge_id: str = Field(..., min_length=8, max_length=128)
    otp_code: str = Field(..., min_length=6, max_length=12)


class LoginWithCaptchaRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)  # username or email
    password: str = Field(..., min_length=1, max_length=128)
    captcha_id: str = Field(..., min_length=8, max_length=128)
    captcha_answer: str = Field(..., min_length=4, max_length=16)


class LoginRequestOTP(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)  # username or email
    password: str = Field(..., min_length=1, max_length=128)
    captcha_id: str = Field(..., min_length=8, max_length=128)
    captcha_answer: str = Field(..., min_length=4, max_length=16)


class LoginVerifyOTP(BaseModel):
    challenge_id: str = Field(..., min_length=8, max_length=128)
    otp_code: str = Field(..., min_length=6, max_length=12)


def _issue_token_response(user: UserInDB) -> Token:
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role, "uid": user.id},
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    )
    return Token(
        access_token=access_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        role=user.role,
        username=user.username,
    )


@router.get("/captcha")
async def get_captcha(db: Session = Depends(get_db)):
    """Generate a single-use server-signed SVG CAPTCHA challenge."""
    return create_svg_captcha(db)


@router.post("/signup/request-otp")
async def signup_request_otp(payload: SignupRequestOTP, db: Session = Depends(get_db)):
    """
    Step 1 of Secure Sign Up:
    1. Verify single-use CAPTCHA
    2. Validate real email (@ symbol, format, disposable/fake domain block, DNS check)
    3. Validate password confirmation & complexity
    4. Check username & email availability
    5. Generate hashed 6-digit One-Time OTP and send via real SMTP
    """
    ensure_default_users(db)

    try:
        verify_and_consume_captcha(db, payload.captcha_id, payload.captcha_answer)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        valid_email = validate_real_email(payload.email, check_dns=True)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if payload.password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passwords do not match.",
        )

    try:
        validate_strong_password(payload.password, payload.username, valid_email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if db.scalars(select(User).where(User.username == payload.username)).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{payload.username}' is already taken.",
        )
    if db.scalars(select(User).where(User.email == valid_email)).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Email '{valid_email}' is already registered.",
        )

    try:
        challenge = create_otp_challenge(
            db=db,
            purpose="signup",
            username=payload.username,
            email=valid_email,
            pending_password_hash=hash_password(payload.password),
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to send verification OTP email: {exc}",
        )

    return {
        "status": "otp_sent",
        "challenge_id": challenge["challenge_id"],
        "expires_in": challenge["expires_in"],
        "email": valid_email,
        "message": f"One-Time Verification Code sent to {valid_email}.",
    }


@router.post("/signup/verify-otp", response_model=Token, status_code=status.HTTP_201_CREATED)
async def signup_verify_otp(payload: SignupVerifyOTP, db: Session = Depends(get_db)):
    """Step 2 of Secure Sign Up: verify One-Time OTP, create verified account, and issue JWT."""
    try:
        rec = verify_otp_challenge(db, payload.challenge_id, "signup", payload.otp_code)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        user = register_user(
            db,
            username=rec.username,
            email=rec.email,
            password=rec.pending_password_hash or "",
            password_already_hashed=True,
            email_verified=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    return _issue_token_response(user)


@router.post("/login", response_model=Token)
async def login_with_captcha(payload: LoginWithCaptchaRequest, db: Session = Depends(get_db)):
    """
    CAPTCHA-Protected Sign In (no 2FA OTP required):
    1. Verify single-use CAPTCHA
    2. Verify username/email + password against PostgreSQL
    3. Issue JWT token immediately
    """
    try:
        verify_and_consume_captcha(db, payload.captcha_id, payload.captcha_answer)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    user = authenticate_user(payload.identifier, payload.password, db=db)
    if not user or user.disabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username/email or password.",
        )

    return _issue_token_response(user)


@router.post("/login/request-otp")
async def login_request_otp(payload: LoginRequestOTP, db: Session = Depends(get_db)):
    """
    Step 1 of Password-Verified 2FA Sign In:
    1. Verify single-use CAPTCHA
    2. Verify password against stored account hash FIRST (never sends OTP on wrong password!)
    3. Verify account has a real deliverable email (rejects .local placeholder emails)
    4. Send One-Time OTP to the account's registered email
    """
    try:
        verify_and_consume_captcha(db, payload.captcha_id, payload.captcha_answer)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    user = authenticate_user(payload.identifier, payload.password, db=db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username/email or password. OTP was not sent.",
        )

    if not user.email or "@" not in user.email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This account has no valid email address configured for OTP delivery.",
        )

    try:
        valid_email = validate_real_email(user.email, check_dns=True)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Registered account email cannot receive OTP ({exc}). Sign up with a real email.",
        )

    try:
        challenge = create_otp_challenge(
            db=db,
            purpose="login",
            username=user.username,
            email=valid_email,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to send login OTP email: {exc}",
        )

    local, domain = valid_email.split("@", 1)
    masked_email = f"{local[:2]}***@{domain}"
    return {
        "status": "otp_sent",
        "challenge_id": challenge["challenge_id"],
        "expires_in": challenge["expires_in"],
        "masked_email": masked_email,
        "message": f"Password verified. One-Time OTP sent to {masked_email}.",
    }


@router.post("/login/verify-otp", response_model=Token)
async def login_verify_otp(payload: LoginVerifyOTP, db: Session = Depends(get_db)):
    """Step 2 of 2FA Sign In: verify One-Time OTP and issue JWT."""
    try:
        rec = verify_otp_challenge(db, payload.challenge_id, "login", payload.otp_code)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    user = get_user(rec.username, db=db)
    if not user or user.disabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive or not found.")
    return _issue_token_response(user)


@router.post("/token", response_model=Token)
async def token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    """Obtain a JWT access token (direct API/CLI auth)."""
    return await login_for_access_token(form_data, db=db)


@router.post("/register", response_model=Token, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    """Direct developer registration API (validates @ when email supplied)."""
    if payload.email is not None and payload.email.strip() and "@" not in payload.email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid email address: '@' symbol is required.")
    try:
        user = register_user(db, payload.username, payload.email, payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    return _issue_token_response(user)


@router.get("/me", response_model=dict)
async def who_am_i(current_user: UserInDB = Depends(get_current_user)):
    """Return the authenticated user's profile (no password hash returned)."""
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "email_verified": current_user.email_verified,
        "role": current_user.role,
        "authenticated": True,
    }
