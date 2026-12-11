import base64
import logging
import hashlib
import hmac
from html import escape as html_escape
import os
import re
import secrets
import sqlite3
import smtplib
import ssl
import time
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import dev_otp_enabled, smtp_settings
from .db import connection

_bearer = HTTPBearer(auto_error=False)
_PASSWORD_ITERATIONS = 600_000
_TOKEN_LIFETIME = timedelta(hours=12)
_VERIFICATION_LIFETIME = timedelta(minutes=15)
_VERIFICATION_HASH_ITERATIONS = 200_000
_MAX_VERIFICATION_ATTEMPTS = 5
_logger = logging.getLogger(__name__)
_LOCAL_ATOM = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+$")
_DOMAIN_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_DISALLOWED_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "mailinator.com",
    "tempmail.com",
    "10minutemail.com",
    "fake.com",
    "localhost",
    "invalid",
}


class EmailAlreadyRegistered(Exception):
    pass


class InvalidCredentials(Exception):
    pass


class EmailNotVerified(Exception):
    pass


class InvalidVerificationCode(Exception):
    pass


class VerificationDeliveryError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_text() -> str:
    return _now().isoformat()


def anonymous_access_enabled() -> bool:
    return os.getenv("FORENSIQ_ALLOW_ANONYMOUS", "").strip() == "1"


def _test_emails_enabled() -> bool:
    return os.getenv("FORENSIQ_ALLOW_TEST_EMAILS", "").strip() == "1"


def _fallback_email_normalization(email: str) -> str:
    if len(email) > 254 or email.count("@") != 1:
        raise ValueError("Enter a valid email address.")
    local, domain = email.rsplit("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or any(not _LOCAL_ATOM.fullmatch(part) for part in local.split("."))
    ):
        raise ValueError("Enter a valid email address.")
    try:
        ascii_domain = domain.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Enter a valid email address.") from exc
    labels = ascii_domain.split(".")
    if (
        len(ascii_domain) > 253
        or len(labels) < 2
        or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels)
        or len(labels[-1]) < 2
        or not (
            labels[-1].isalpha()
            or labels[-1].casefold().startswith("xn--")
        )
    ):
        raise ValueError("Enter a valid email address.")
    return f"{local}@{ascii_domain}".casefold()


def _normalize_email_syntax(email: str) -> str:
    if not isinstance(email, str):
        raise ValueError("Enter a valid email address.")
    candidate = email.strip()
    try:
        from email_validator import EmailNotValidError, validate_email
    except ImportError:
        normalized = _fallback_email_normalization(candidate)
    else:
        try:
            result = validate_email(
                candidate,
                check_deliverability=False,
                allow_smtputf8=False,
                test_environment=_test_emails_enabled(),
            )
        except EmailNotValidError as exc:
            raise ValueError(f"Enter a valid email address: {exc}") from exc
        normalized = result.normalized.casefold()

    domain = normalized.rsplit("@", 1)[-1].rstrip(".")
    labels = domain.split(".")
    if len(labels) < 2 or len(labels[-1]) < 2:
        raise ValueError("Email domain must have a top-level domain of at least 2 characters.")
    return normalized


def _check_domain_dns(domain: str) -> None:
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return

    resolver = dns.resolver.Resolver()
    resolver.timeout = 1.0
    resolver.lifetime = 2.5
    deadline = time.monotonic() + 2.5
    offline = False
    try:
        mx_records = resolver.resolve(
            domain, "MX", lifetime=max(0.1, deadline - time.monotonic())
        )
    except dns.resolver.NXDOMAIN as exc:
        raise ValueError("The email domain does not exist.") from exc
    except dns.resolver.NoAnswer:
        mx_records = ()
    except (dns.resolver.NoNameservers, dns.exception.Timeout):
        mx_records = ()
        offline = True
    else:
        exchanges = [str(record.exchange).rstrip(".") for record in mx_records]
        if any(exchanges):
            return
        if exchanges:
            raise ValueError("The email domain explicitly does not accept email.")

    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            offline = True
            break
        try:
            records = resolver.resolve(domain, record_type, lifetime=remaining)
        except dns.resolver.NXDOMAIN as exc:
            raise ValueError("The email domain does not exist.") from exc
        except dns.resolver.NoAnswer:
            continue
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            offline = True
            continue
        if records:
            return

    if not offline:
        raise ValueError("The email domain has no mail or address records.")


def validate_email_address(email: str) -> str:
    normalized = _normalize_email_syntax(email)
    domain = normalized.rsplit("@", 1)[-1].rstrip(".")
    if not _test_emails_enabled():
        if (
            domain in _DISALLOWED_DOMAINS
            or any(domain.endswith(f".{blocked}") for blocked in _DISALLOWED_DOMAINS)
            or domain.endswith(".test")
            or domain.endswith(".example")
        ):
            raise ValueError("This email domain is reserved or not allowed.")
        _check_domain_dns(domain)
    return normalized


def validate_password_strength(password: str) -> str:
    if not isinstance(password, str):
        raise ValueError("Password must be text.")
    failures = []
    if len(password) < 12:
        failures.append("at least 12 characters")
    if not re.search(r"[A-Z]", password):
        failures.append("at least one uppercase letter (A-Z)")
    if not re.search(r"[a-z]", password):
        failures.append("at least one lowercase letter (a-z)")
    if not re.search(r"[0-9]", password):
        failures.append("at least one digit (0-9)")
    if not any(not character.isalnum() and not character.isspace() for character in password):
        failures.append("at least one special symbol")
    if len(password) > 128:
        failures.append("no more than 128 characters")
    if failures:
        raise ValueError("Password must contain " + ", ".join(failures) + ".")
    return password


def _hash_password(password: str) -> str:
    validate_password_strength(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS
    )
    return "$".join((
        "pbkdf2_sha256",
        str(_PASSWORD_ITERATIONS),
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii")
    ))


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iterations_text, salt_text, expected_text = stored_hash.split("$", 3)
        iterations = int(iterations_text)
        if scheme != "pbkdf2_sha256" or not 100_000 <= iterations <= 1_000_000:
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(expected_text.encode("ascii"))
    except (AttributeError, ValueError, UnicodeError):
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual, expected)


def _profile(row) -> dict:
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "role": row["role"],
        "is_verified": bool(row["is_verified"]),
        "created_at": row["created_at"]
    }


def _issue_token(conn, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    created_at = _now()
    conn.execute(
        "DELETE FROM auth_tokens WHERE revoked_at IS NOT NULL OR expires_at<=?",
        (created_at.isoformat(),)
    )
    conn.execute(
        "INSERT INTO auth_tokens(token_hash, user_id, created_at, expires_at) "
        "VALUES (?, ?, ?, ?)",
        (
            hashlib.sha256(token.encode("ascii")).hexdigest(),
            user_id,
            created_at.isoformat(),
            (created_at + _TOKEN_LIFETIME).isoformat()
        )
    )
    return token


def _generate_verification_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _hash_verification_code(code: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", code.encode("ascii"), salt, _VERIFICATION_HASH_ITERATIONS
    )
    return "$".join((
        str(_VERIFICATION_HASH_ITERATIONS),
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    ))


def _verify_verification_code(code: str, stored_hash: str) -> bool:
    try:
        iterations_text, salt_text, expected_text = stored_hash.split("$", 2)
        iterations = int(iterations_text)
        if iterations != _VERIFICATION_HASH_ITERATIONS:
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(expected_text.encode("ascii"))
        actual = hashlib.pbkdf2_hmac(
            "sha256", code.encode("ascii"), salt, iterations
        )
    except (AttributeError, ValueError, UnicodeError):
        return False
    return hmac.compare_digest(actual, expected)


def send_verification_email(to_email: str, full_name: str, code: str) -> None:
    try:
        host, port, user, password, from_email = smtp_settings()
        if not 1 <= port <= 65535:
            raise ValueError("FORENSIQ_SMTP_PORT must be between 1 and 65535.")
        if not user or not password:
            raise VerificationDeliveryError(
                "SMTP credentials are missing. Configure FORENSIQ_SMTP_USER and "
                "FORENSIQ_SMTP_PASS in backend/.env."
            )

        message = EmailMessage()
        message["Subject"] = "ForensiQ AI Investigator Verification Code"
        message["From"] = from_email
        message["To"] = to_email
        message.set_content(
            f"Hello {full_name},\n\n"
            f"Your ForensiQ AI investigator verification code is {code}.\n"
            "This code expires in 15 minutes. If you did not request it, you can ignore this email."
        )
        message.add_alternative(
            "<html><body>"
            "<h1>ForensiQ AI Investigator Verification Code</h1>"
            f"<p>Hello {html_escape(full_name)},</p>"
            "<p>Your verification code is "
            f"<strong>{html_escape(code)}</strong>.</p>"
            "<p>This code expires in 15 minutes. If you did not request it, "
            "you can ignore this email.</p>"
            "</body></html>",
            subtype="html",
        )
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(user, password)
            server.send_message(message)
    except VerificationDeliveryError:
        raise
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        raise VerificationDeliveryError(
            "Could not send the verification email. Check SMTP settings or request another code."
        ) from exc


def deliver_verification_code(email: str, full_name: str, code: str) -> str | None:
    try:
        _, _, user, password, _ = smtp_settings()
    except ValueError as exc:
        raise VerificationDeliveryError(str(exc)) from exc

    if user and password:
        send_verification_email(email, full_name, code)
        return None
    if not dev_otp_enabled():
        raise VerificationDeliveryError(
            "SMTP credentials are not configured. Set FORENSIQ_SMTP_USER and "
            "FORENSIQ_SMTP_PASS in backend/.env, or enable FORENSIQ_DEV_SHOW_OTP=1 "
            "only for an isolated development environment."
        )
    _logger.warning("Development email verification code for %s: %s", email, code)
    return code


def register_user(full_name: str, email: str, password: str) -> tuple[dict, str]:
    name = full_name.strip()
    if not name or len(name) > 120:
        raise ValueError("Investigator name must be between 1 and 120 characters.")
    normalized_email = validate_email_address(email)
    password_hash = _hash_password(password)
    now = _now()
    code = _generate_verification_code()
    code_hash = _hash_verification_code(code)
    expires_at = (now + _VERIFICATION_LIFETIME).isoformat()

    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            cursor = conn.execute(
                "INSERT INTO users("
                "full_name, email, password_hash, role, is_verified, verification_code, "
                "verification_expires_at, verification_attempts, created_at"
                ") VALUES (?, ?, ?, 'investigator', 0, ?, ?, 0, ?)",
                (name, normalized_email, password_hash, code_hash, expires_at, now.isoformat())
            )
        except sqlite3.IntegrityError as exc:
            raise EmailAlreadyRegistered from exc
        user_id = cursor.lastrowid
        row = conn.execute(
            "SELECT id, full_name, email, role, is_verified, created_at FROM users WHERE id=?",
            (user_id,)
        ).fetchone()
    return _profile(row), code


def resend_verification_code(email: str) -> tuple[str, str, int, str] | None:
    normalized_email = _normalize_email_syntax(email)
    now = _now()
    code = _generate_verification_code()
    code_hash = _hash_verification_code(code)
    expires_at = (now + _VERIFICATION_LIFETIME).isoformat()
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT id, full_name, is_verified FROM users WHERE email=?",
            (normalized_email,)
        ).fetchone()
        if not row or row["is_verified"]:
            return None
        conn.execute(
            "UPDATE users SET verification_code=?, verification_expires_at=?, "
            "verification_attempts=0 WHERE id=?",
            (code_hash, expires_at, row["id"])
        )
    return normalized_email, code, row["id"], row["full_name"]


def _assign_cases_to_verified_user(conn, user_id: int, now: str) -> None:
    conn.execute(
        "UPDATE cases SET user_id=? WHERE user_id IS NULL",
        (user_id,)
    )
    conn.execute(
        "UPDATE investigation_history SET user_id=? "
        "WHERE user_id IS NULL AND case_id IN "
        "(SELECT id FROM cases WHERE user_id=?)",
        (user_id, user_id)
    )
    owned_case = conn.execute(
        "SELECT 1 FROM cases WHERE user_id=? LIMIT 1",
        (user_id,)
    ).fetchone()
    if not owned_case:
        conn.execute(
            "INSERT INTO cases(case_number, name, description, status, created_at, updated_at, user_id) "
            "VALUES (?, 'Default Investigation', '', 'open', ?, ?, ?)",
            (f"CASE-USER-{user_id:06d}", now, now, user_id)
        )


def verify_user_email(email: str, code: str) -> tuple[str, dict]:
    normalized_email = _normalize_email_syntax(email)
    if not re.fullmatch(r"[0-9]{6}", code):
        raise InvalidVerificationCode("Enter the 6-digit email verification code.")

    failure = None
    result = None
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT id, is_verified, verification_code, verification_expires_at, "
            "verification_attempts FROM users WHERE email=?",
            (normalized_email,)
        ).fetchone()
        if not row:
            failure = "Invalid or expired email verification code."
        elif row["is_verified"]:
            failure = "This email is already verified. Please sign in."
        elif row["verification_attempts"] >= _MAX_VERIFICATION_ATTEMPTS:
            failure = "Too many incorrect codes. Request a new verification code."
        elif not row["verification_code"] or not row["verification_expires_at"]:
            failure = "Invalid or expired email verification code."
        else:
            try:
                expires_at = datetime.fromisoformat(row["verification_expires_at"])
            except ValueError:
                expires_at = datetime.min.replace(tzinfo=timezone.utc)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= _now():
                conn.execute(
                    "UPDATE users SET verification_code=NULL, verification_expires_at=NULL, "
                    "verification_attempts=0 WHERE id=?",
                    (row["id"],)
                )
                failure = "Invalid or expired email verification code."
            elif not _verify_verification_code(code, row["verification_code"]):
                attempts = row["verification_attempts"] + 1
                conn.execute(
                    "UPDATE users SET verification_attempts=?, "
                    "verification_code=CASE WHEN ? >= ? THEN NULL ELSE verification_code END, "
                    "verification_expires_at=CASE WHEN ? >= ? THEN NULL ELSE verification_expires_at END "
                    "WHERE id=?",
                    (
                        attempts, attempts, _MAX_VERIFICATION_ATTEMPTS,
                        attempts, _MAX_VERIFICATION_ATTEMPTS, row["id"]
                    )
                )
                failure = (
                    "Too many incorrect codes. Request a new verification code."
                    if attempts >= _MAX_VERIFICATION_ATTEMPTS
                    else "Invalid or expired email verification code."
                )
            else:
                has_verified_users = conn.execute(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE is_verified=1)"
                ).fetchone()[0]
                conn.execute(
                    "UPDATE users SET is_verified=1, verification_code=NULL, "
                    "verification_expires_at=NULL, verification_attempts=0 WHERE id=?",
                    (row["id"],)
                )
                now_text = _now_text()
                if not has_verified_users:
                    _assign_cases_to_verified_user(conn, row["id"], now_text)
                else:
                    owned_case = conn.execute(
                        "SELECT 1 FROM cases WHERE user_id=? LIMIT 1",
                        (row["id"],)
                    ).fetchone()
                    if not owned_case:
                        conn.execute(
                            "INSERT INTO cases(case_number, name, description, status, "
                            "created_at, updated_at, user_id) "
                            "VALUES (?, 'Default Investigation', '', 'open', ?, ?, ?)",
                            (f"CASE-USER-{row['id']:06d}", now_text, now_text, row["id"])
                        )
                token = _issue_token(conn, row["id"])
                user_row = conn.execute(
                    "SELECT id, full_name, email, role, is_verified, created_at "
                    "FROM users WHERE id=?",
                    (row["id"],)
                ).fetchone()
                result = (token, _profile(user_row))

    if failure:
        raise InvalidVerificationCode(failure)
    if result is None:
        raise InvalidVerificationCode("Invalid or expired email verification code.")
    return result


def login_user(email: str, password: str) -> tuple[str, dict]:
    normalized_email = email.strip().casefold()
    with connection() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, password_hash, role, is_verified, created_at "
            "FROM users WHERE email=?",
            (normalized_email,)
        ).fetchone()
        if not row or not _verify_password(password, row["password_hash"]):
            raise InvalidCredentials
        if not row["is_verified"]:
            raise EmailNotVerified(
                "Verify your email address with the 6-digit code before signing in."
            )
        token = _issue_token(conn, row["id"])
        return token, _profile(row)


def user_for_token(token: str) -> dict | None:
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with connection() as conn:
        row = conn.execute(
            "SELECT u.id, u.full_name, u.email, u.role, u.is_verified, u.created_at "
            "FROM auth_tokens t JOIN users u ON u.id=t.user_id "
            "WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>?"
            " AND u.is_verified=1",
            (token_hash, _now_text())
        ).fetchone()
    return _profile(row) if row else None


def revoke_token(token: str) -> bool:
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with connection() as conn:
        cursor = conn.execute(
            "UPDATE auth_tokens SET revoked_at=? "
            "WHERE token_hash=? AND revoked_at IS NULL",
            (_now_text(), token_hash)
        )
    return cursor.rowcount > 0


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)
) -> dict | None:
    if credentials is None:
        if anonymous_access_enabled():
            return None
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    if credentials.scheme.casefold() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Invalid bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    user = user_for_token(credentials.credentials)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    return user


def get_bearer_credentials(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)
) -> HTTPAuthorizationCredentials | None:
    return credentials
