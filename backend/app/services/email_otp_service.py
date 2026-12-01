"""
Hardened Authentication Security Helpers:
- Strict Email Validation (syntax, @ check, disposable/fake domain blocking, DNS check)
- Strong Password Enforcement
- Self-Hosted Single-Use SVG Visual CAPTCHA (no external keys required)
- Hashed One-Time Password (OTP) Lifecycle + Real SMTP Email Delivery
"""

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import smtplib
import socket
import string
import uuid
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.settings import settings
from app.models.user import AuthCaptcha, AuthOTP

logger = logging.getLogger(__name__)

_EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[A-Za-z]{2,24}$")

_DISPOSABLE_OR_FAKE_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "invalid.com",
    "fake.com",
    "mailinator.com",
    "tempmail.com",
    "temp-mail.org",
    "10minutemail.com",
    "yopmail.com",
    "guerrillamail.com",
    "sharklasers.com",
    "trashmail.com",
    "fakeinbox.com",
    "getnada.com",
    "maildrop.cc",
    "dispostable.com",
    "throwawaymail.com",
    "localhost",
}

_CAPTCHA_ALPHABET = "".join(ch for ch in (string.ascii_uppercase + "23456789") if ch not in "IO")


def _hash_secret_value(raw: str, salt: str) -> str:
    key = (os.getenv("JWT_SECRET_KEY") or settings.JWT_SECRET_KEY).encode("utf-8")
    msg = f"{salt}:{raw}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def validate_real_email(email: str, check_dns: bool = True) -> str:
    """Validate strict email syntax, block fake/disposable domains, and verify domain DNS."""
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned:
        raise ValueError("Invalid email address: '@' symbol is required.")
    if not _EMAIL_REGEX.match(cleaned) or ".." in cleaned:
        raise ValueError("Invalid email format. Enter a real email address (e.g. name@gmail.com).")

    domain = cleaned.split("@", 1)[1]
    if domain in _DISPOSABLE_OR_FAKE_DOMAINS or domain.endswith(".local") or domain.endswith(".test") or domain.endswith(".invalid"):
        raise ValueError(f"Disposable or fake email domains ('{domain}') are not allowed. Use a real email address.")

    if check_dns:
        try:
            socket.getaddrinfo(domain, None)
        except socket.gaierror:
            raise ValueError(f"Email domain '{domain}' does not exist or cannot receive mail.")

    return cleaned


def validate_strong_password(password: str, username: str, email: str) -> None:
    """Enforce 8-16 character length with uppercase, lowercase, number, and special symbol."""
    if not password or len(password) < 8 or len(password) > 16:
        raise ValueError("Password must be between 8 and 16 characters long.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must contain at least 1 uppercase letter (A-Z).")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must contain at least 1 lowercase letter (a-z).")
    if not re.search(r"\d", password):
        raise ValueError("Password must contain at least 1 number (0-9).")
    if not re.search(r"[^A-Za-z0-9\s]", password):
        raise ValueError("Password must contain at least 1 special character (e.g. !@#$%^&*).")

    lower_pw = password.strip().lower()
    if username and lower_pw == username.strip().lower():
        raise ValueError("Password cannot be identical to your username.")
    if email and lower_pw == email.strip().lower():
        raise ValueError("Password cannot be identical to your email address.")


def create_svg_captcha(db: Session) -> Dict[str, Any]:
    """Generate a single-use distorted SVG CAPTCHA challenge persisted in DB."""
    code = "".join(secrets.choice(_CAPTCHA_ALPHABET) for _ in range(6))
    captcha_id = f"cap_{uuid.uuid4().hex}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

    db.add(
        AuthCaptcha(
            captcha_id=captcha_id,
            answer_hash=_hash_secret_value(code.upper(), captcha_id),
            used=False,
            expires_at=expires_at,
        )
    )
    db.commit()

    # Render dark obsidian + violet SVG visual CAPTCHA
    chars_svg = []
    for idx, ch in enumerate(code):
        x = 22 + idx * 29
        y = 33 + (secrets.randbelow(9) - 4)
        rot = secrets.randbelow(28) - 14
        fill = ["#f8fafc", "#ddd6fe", "#c4b5fd", "#a78bfa"][idx % 4]
        chars_svg.append(
            f'<text x="{x}" y="{y}" fill="{fill}" font-family="monospace" '
            f'font-size="24" font-weight="800" transform="rotate({rot} {x} {y})">{ch}</text>'
        )

    noise_lines = []
    for _ in range(5):
        x1, y1 = secrets.randbelow(200), secrets.randbelow(48)
        x2, y2 = secrets.randbelow(200), secrets.randbelow(48)
        noise_lines.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="rgba(167,139,250,0.38)" stroke-width="1.4"/>'
        )

    noise_dots = []
    for _ in range(18):
        cx, cy = secrets.randbelow(200), secrets.randbelow(48)
        noise_dots.append(f'<circle cx="{cx}" cy="{cy}" r="1.3" fill="rgba(196,181,253,0.45)"/>')

    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="210" height="50" viewBox="0 0 210 50">'
        '<rect width="210" height="50" rx="10" fill="#0d0b1a"/>'
        + "".join(noise_lines)
        + "".join(noise_dots)
        + "".join(chars_svg)
        + "</svg>"
    )
    svg_b64 = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return {
        "captcha_id": captcha_id,
        "svg_data_uri": f"data:image/svg+xml;base64,{svg_b64}",
        "expires_in": 300,
    }


def verify_and_consume_captcha(db: Session, captcha_id: str, answer: str) -> None:
    """Strictly verify and consume a single-use CAPTCHA token."""
    rec = db.scalars(select(AuthCaptcha).where(AuthCaptcha.captcha_id == captcha_id)).first()
    if not rec:
        raise ValueError("Invalid CAPTCHA challenge. Please refresh and try again.")
    if rec.used:
        raise ValueError("CAPTCHA already used. Please refresh for a new challenge.")

    # Always consume to prevent brute-force guessing on the same image
    rec.used = True
    db.commit()

    now = datetime.now(timezone.utc)
    exp = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        raise ValueError("CAPTCHA expired. Please refresh and try again.")

    candidate_hash = _hash_secret_value((answer or "").strip().upper(), captcha_id)
    if not hmac.compare_digest(candidate_hash, rec.answer_hash):
        raise ValueError("Incorrect CAPTCHA code. Please try again.")


def send_otp_email(to_email: str, username: str, otp_code: str, purpose: str) -> None:
    """Send a One-Time Password email over real TLS SMTP (fails clearly if unconfigured)."""
    smtp_host = os.getenv("SMTP_HOST") or os.getenv("ALERT_SMTP_HOST") or settings.ALERT_SMTP_HOST
    smtp_port = int(os.getenv("SMTP_PORT") or os.getenv("ALERT_SMTP_PORT") or settings.ALERT_SMTP_PORT)
    smtp_user = os.getenv("SMTP_USER") or os.getenv("ALERT_SMTP_USER") or settings.ALERT_SMTP_USER
    smtp_pass = os.getenv("SMTP_PASS") or os.getenv("ALERT_SMTP_PASS") or settings.ALERT_SMTP_PASS
    smtp_from = os.getenv("SMTP_FROM") or os.getenv("ALERT_EMAIL_FROM") or smtp_user or settings.ALERT_EMAIL_FROM
    smtp_tls = (os.getenv("SMTP_TLS") or os.getenv("ALERT_SMTP_TLS") or "true").lower() == "true"

    if not smtp_host or not smtp_user or not smtp_pass:
        raise RuntimeError(
            "Real SMTP email service is not configured on the server. "
            "Configure ALERT_SMTP_HOST (e.g. smtp.gmail.com), ALERT_SMTP_PORT (587), "
            "ALERT_SMTP_USER, and ALERT_SMTP_PASS (Gmail App Password) in backend/.env."
        )

    action_label = "Account Registration" if purpose == "signup" else "2FA Sign-In Verification"
    subject = f"GitOps Secret Shield – One-Time Verification Code ({action_label})"

    text_body = (
        f"GitOps Secret Shield – {action_label}\n"
        f"{'=' * 52}\n"
        f"Hello {username},\n\n"
        f"Your One-Time Password (OTP) is: {otp_code}\n\n"
        f"This code expires in 10 minutes and can only be used once.\n"
        f"If you did not request this verification, secure your account immediately.\n"
    )

    html_body = f"""
    <div style="font-family:Inter,Arial,sans-serif;background:#080711;color:#f8fafc;padding:28px;border-radius:14px;">
      <h2 style="color:#a78bfa;margin:0 0 8px;">GitOps Secret Shield</h2>
      <p style="color:#94a3b8;font-size:13px;margin:0 0 18px;">{action_label}</p>
      <p style="font-size:14px;">Hello <strong>{username}</strong>, enter this one-time verification code:</p>
      <div style="margin:18px 0;padding:14px 20px;background:#131126;border:1px solid #7c3aed;border-radius:10px;display:inline-block;font-family:monospace;font-size:26px;font-weight:700;letter-spacing:6px;color:#ffffff;">
        {otp_code}
      </div>
      <p style="color:#94a3b8;font-size:12px;">Valid for 10 minutes · Single use only.</p>
    </div>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
        if smtp_tls:
            server.starttls()
        server.login(smtp_user, smtp_pass)
        server.sendmail(smtp_from, [to_email], msg.as_string())

    logger.info(f"[Auth-OTP] Sent {purpose} OTP email to {to_email}")


def create_otp_challenge(
    db: Session,
    purpose: str,
    username: str,
    email: str,
    pending_password_hash: str | None = None,
) -> Dict[str, Any]:
    """Generate a 6-digit OTP, store only its HMAC-SHA256 hash in DB, and send via SMTP."""
    otp_code = f"{secrets.randbelow(1000000):06d}"
    challenge_id = f"otp_{uuid.uuid4().hex}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)

    record = AuthOTP(
        challenge_id=challenge_id,
        purpose=purpose,
        username=username,
        email=email,
        pending_password_hash=pending_password_hash,
        otp_hash=_hash_secret_value(otp_code, challenge_id),
        attempts_left=5,
        used=False,
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()

    try:
        send_otp_email(email, username, otp_code, purpose)
    except Exception:
        # Invalidate unused OTP if SMTP fails so stale tokens cannot linger
        record.used = True
        db.commit()
        raise

    return {
        "challenge_id": challenge_id,
        "expires_in": 600,
    }


def verify_otp_challenge(
    db: Session,
    challenge_id: str,
    purpose: str,
    otp_code: str,
) -> AuthOTP:
    """Validate OTP code with attempt limits, expiry, and single-use locking."""
    rec = db.scalars(
        select(AuthOTP).where(AuthOTP.challenge_id == challenge_id, AuthOTP.purpose == purpose)
    ).first()
    if not rec:
        raise ValueError("Invalid OTP verification session.")
    if rec.used:
        raise ValueError("OTP has already been used. Request a new code.")

    now = datetime.now(timezone.utc)
    exp = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        rec.used = True
        db.commit()
        raise ValueError("OTP has expired. Request a new code.")

    if rec.attempts_left <= 0:
        rec.used = True
        db.commit()
        raise ValueError("Maximum OTP verification attempts exceeded. Request a new code.")

    candidate_hash = _hash_secret_value((otp_code or "").strip(), challenge_id)
    if not hmac.compare_digest(candidate_hash, rec.otp_hash):
        rec.attempts_left -= 1
        if rec.attempts_left <= 0:
            rec.used = True
        db.commit()
        raise ValueError(f"Incorrect OTP code. {max(0, rec.attempts_left)} attempt(s) remaining.")

    rec.used = True
    db.commit()
    return rec
