import hashlib
import hmac
import os
import re
from contextlib import contextmanager
from datetime import datetime, date, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
from urllib.parse import urlparse
from uuid import uuid4

import jwt
import mysql.connector
from dotenv import load_dotenv
from flask import Flask, g, jsonify, make_response, redirect, request
from flask.json.provider import DefaultJSONProvider
from mysql.connector import Error
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()


class HMSJSONProvider(DefaultJSONProvider):
    @staticmethod
    def default(o):
        if isinstance(o, Decimal):
            return float(o)
        if isinstance(o, timedelta):
            total_seconds = int(o.total_seconds())
            hours, rem = divmod(total_seconds, 3600)
            minutes, seconds = divmod(rem, 60)
            return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
        if isinstance(o, (datetime, date)):
            return o.isoformat()
        return DefaultJSONProvider.default(o)


app = Flask(__name__, static_folder="static", static_url_path="")
app.json = HMSJSONProvider(app)
app.config["SECRET_KEY"] = os.getenv("JWT_SECRET", "")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("Set JWT_SECRET in the environment before starting the API.")

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "hms_user"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "hms"),
    "autocommit": False,
}

ROLES = {"ADMIN", "DOCTOR", "PATIENT", "RECEPTIONIST"}
COOKIE_NAME = "hms_session"


@app.get("/")
def home():
    return redirect("/login.html")


@contextmanager
def db_cursor(dictionary=True):
    conn = mysql.connector.connect(**DB_CONFIG)
    cur = conn.cursor(dictionary=dictionary)
    try:
        yield conn, cur
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()


def fail(message, status=400):
    return jsonify({"error": message}), status


def verify_user_password(stored_hash, plain_password):
    if not stored_hash or not plain_password:
        return False, False
    # Support Werkzeug hashes (scrypt / pbkdf2) directly.
    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_hash, plain_password), False
    # Support Node scrypt$salt$hash format for cross-runtime compatibility.
    if stored_hash.startswith("scrypt$"):
        parts = stored_hash.split("$")
        if len(parts) == 3:
            try:
                derived = hashlib.scrypt(
                    plain_password.encode("utf-8"),
                    salt=parts[1].encode("utf-8"),
                    n=16384,
                    r=8,
                    p=1,
                    dklen=64,
                ).hex()
                if hmac.compare_digest(derived, parts[2]):
                    return True, True
            except Exception:
                return False, False
    return False, False


def token_for(user):
    now = datetime.now(timezone.utc)
    jti = uuid4().hex
    payload = {
        "sub": str(user["user_id"]),
        "role": user["role_name"],
        "jti": jti,
        "iat": now,
        "exp": now + timedelta(hours=8),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def set_auth_cookie(response, token):
    is_https = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=8 * 3600,
        httponly=True,
        path="/",
        secure=is_https,
        samesite="None" if is_https else "Lax",
    )


def clear_auth_cookie(response):
    is_https = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    response.delete_cookie(
        COOKIE_NAME,
        path="/",
        secure=is_https,
        samesite="None" if is_https else "Lax",
    )


def log_audit(cur, user_id, action, entity_name, entity_id=None, details=None):
    cur.execute(
        """
        INSERT INTO audit_logs (user_id, action, entity_name, entity_id, action_details)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (user_id, action, entity_name, entity_id, details),
    )


def extract_raw_token():
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:].strip(), "bearer"
    cookie_token = request.cookies.get(COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip(), "cookie"
    return None, None


def verify_cookie_csrf():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    host = (request.headers.get("X-Forwarded-Host") or request.host or "").split(",")[0].strip()
    origin = request.headers.get("Origin") or request.headers.get("Referer") or ""
    if not origin or not host:
        return False
    return urlparse(origin).netloc == host


def auth_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            raw_token, source = extract_raw_token()
            if not raw_token:
                return fail("Authentication required.", 401)
            if source == "cookie" and not verify_cookie_csrf():
                return fail("CSRF validation failed.", 403)
            try:
                claims = jwt.decode(raw_token, app.config["SECRET_KEY"], algorithms=["HS256"])
                user_id = int(claims["sub"])
                jti = claims.get("jti")
            except (jwt.InvalidTokenError, KeyError, ValueError):
                return fail("Invalid or expired token.", 401)

            with db_cursor() as (_, cur):
                if jti:
                    cur.execute("SELECT 1 FROM revoked_tokens WHERE jti = %s", (jti,))
                    if cur.fetchone():
                        return fail("Session has been logged out.", 401)
                cur.execute(
                    """
                    SELECT u.user_id, u.is_active, r.role_name
                    FROM users u JOIN roles r ON r.role_id = u.role_id
                    WHERE u.user_id = %s
                    """,
                    (user_id,),
                )
                user = cur.fetchone()
            if not user or not user["is_active"]:
                return fail("Account is inactive or not found.", 401)
            g.user_id = user["user_id"]
            g.role = user["role_name"]
            g.jti = jti
            g.exp = claims.get("exp")
            if allowed_roles and g.role not in allowed_roles:
                return fail("You do not have permission to perform this action.", 403)
            return fn(*args, **kwargs)

        return wrapped

    return decorator


def get_json(*required):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, fail("Request body must be a JSON object.")
    missing = [key for key in required if data.get(key) in (None, "")]
    if missing:
        return None, fail("Missing required field(s): " + ", ".join(missing))
    return data, None


@app.get("/api/health")
def health():
    try:
        with db_cursor() as (_, cur):
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
        return jsonify({"status": "ok", "database": "connected"})
    except Error:
        return fail("Database connection failed.", 503)


@app.get("/api/auth/setup-status")
def setup_status():
    with db_cursor() as (_, cur):
        cur.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM users u JOIN roles r ON r.role_id = u.role_id
            WHERE r.role_name = 'ADMIN'
            """
        )
        row = cur.fetchone()
    return jsonify({"needs_admin_setup": (row["cnt"] == 0)})


@app.post("/api/auth/bootstrap-admin")
def bootstrap_admin():
    data, error = get_json("full_name", "email", "password")
    if error:
        return error
    if len(str(data["password"])) < 10:
        return fail("Password must contain at least 10 characters.")
    try:
        with db_cursor() as (conn, cur):
            conn.start_transaction()
            cur.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM users u JOIN roles r ON r.role_id = u.role_id
                WHERE r.role_name = 'ADMIN'
                FOR UPDATE
                """
            )
            if cur.fetchone()["cnt"] > 0:
                return fail("Initial administrator is already configured.", 403)
            cur.execute("SELECT role_id FROM roles WHERE role_name='ADMIN'")
            role = cur.fetchone()
            cur.execute(
                "INSERT INTO users (role_id, full_name, email, password_hash) VALUES (%s, %s, %s, %s)",
                (
                    role["role_id"],
                    str(data["full_name"]).strip(),
                    str(data["email"]).strip().lower(),
                    generate_password_hash(str(data["password"])),
                ),
            )
            user_id = cur.lastrowid
            log_audit(cur, user_id, "BOOTSTRAP_ADMIN", "users", user_id, "Initial admin created")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("That email is already registered.", 409)
    return jsonify({"user_id": user_id, "message": "Initial admin account created. Please sign in."}), 201


@app.post("/api/auth/login")
def login():
    data, error = get_json("email", "password")
    if error:
        return error
    email = str(data["email"]).strip().lower()
    password = str(data["password"])
    with db_cursor() as (conn, cur):
        cur.execute(
            """
            SELECT u.user_id, u.full_name, u.email, u.password_hash, u.is_active,
                   r.role_name
            FROM users u JOIN roles r ON r.role_id = u.role_id
            WHERE LOWER(TRIM(u.email)) = %s
            """,
            (email,),
        )
        user = cur.fetchone()
        if not user or not user["is_active"]:
            return fail("Invalid email or password.", 401)
        valid, needs_rehash = verify_user_password(user["password_hash"], password)
        if not valid:
            return fail("Invalid email or password.", 401)
        if needs_rehash:
            cur.execute(
                "UPDATE users SET password_hash = %s WHERE user_id = %s",
                (generate_password_hash(password), user["user_id"]),
            )
        log_audit(cur, user["user_id"], "LOGIN", "users", user["user_id"], f"Role {user['role_name']} signed in")
        conn.commit()

    token = token_for(user)
    resp = make_response(
        jsonify(
            {
                "token": token,
                "user": {
                    "id": user["user_id"],
                    "user_id": user["user_id"],
                    "full_name": user["full_name"],
                    "email": user["email"],
                    "role": user["role_name"],
                },
            }
        )
    )
    set_auth_cookie(resp, token)
    return resp


@app.post("/api/auth/logout")
def logout():
    raw_token, source = extract_raw_token()
    if source == "cookie" and not verify_cookie_csrf():
        return fail("CSRF validation failed.", 403)
    if raw_token:
        try:
            claims = jwt.decode(raw_token, app.config["SECRET_KEY"], algorithms=["HS256"])
            jti = claims.get("jti")
            exp_ts = claims.get("exp")
            user_id = int(claims["sub"])
            if jti and exp_ts:
                expires_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc).replace(tzinfo=None)
                with db_cursor() as (conn, cur):
                    cur.execute(
                        "INSERT IGNORE INTO revoked_tokens (jti, expires_at) VALUES (%s, %s)",
                        (jti, expires_dt),
                    )
                    log_audit(cur, user_id, "LOGOUT", "users", user_id, "Session logged out")
                    conn.commit()
        except Exception:
            pass
    resp = make_response(jsonify({"message": "Logged out successfully."}))
    clear_auth_cookie(resp)
    return resp


@app.post("/api/auth/register-patient")
def register_patient():
    data, error = get_json("full_name", "email", "password")
    if error:
        return error
    email = str(data["email"]).strip().lower()
    if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
        return fail("Enter a valid email address.")
    password = str(data["password"])
    if len(password) < 10:
        return fail("Password must contain at least 10 characters.")
    if data.get("confirm_password") is not None and password != str(data["confirm_password"]):
        return fail("Passwords do not match.")
    blood_group = (data.get("blood_group") or "").strip() or None
    if blood_group and blood_group not in {"A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"}:
        return fail("Invalid blood group.")
    dob = (data.get("date_of_birth") or "").strip() or None
    if dob:
        try:
            if date.fromisoformat(dob) > date.today():
                return fail("Date of birth cannot be in the future.")
        except ValueError:
            return fail("Use YYYY-MM-DD for date of birth.")
    patient_number = "P" + uuid4().hex[:10].upper()
    try:
        with db_cursor() as (conn, cur):
            cur.execute("SELECT role_id FROM roles WHERE role_name='PATIENT'")
            role = cur.fetchone()
            cur.execute(
                "INSERT INTO users (role_id, full_name, email, phone, password_hash) VALUES (%s, %s, %s, %s, %s)",
                (
                    role["role_id"],
                    str(data["full_name"]).strip(),
                    email,
                    data.get("phone") or None,
                    generate_password_hash(password),
                ),
            )
            user_id = cur.lastrowid
            cur.execute(
                """
                INSERT INTO patients
                (user_id, patient_number, date_of_birth, gender, blood_group, address,
                 emergency_contact_name, emergency_contact_phone)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    user_id,
                    patient_number,
                    dob,
                    data.get("gender") or None,
                    blood_group,
                    data.get("address") or None,
                    data.get("emergency_contact_name") or None,
                    data.get("emergency_contact_phone") or None,
                ),
            )
            patient_id = cur.lastrowid
            log_audit(cur, user_id, "REGISTER_PATIENT", "patients", patient_id, f"Registered {patient_number}")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("That email or phone number is already registered.", 409)
    return (
        jsonify(
            {
                "patient_id": patient_id,
                "patient_number": patient_number,
                "message": "Registration successful. Please sign in.",
            }
        ),
        201,
    )


@app.get("/api/auth/me")
@auth_required()
def me():
    with db_cursor() as (_, cur):
        cur.execute(
            """
            SELECT u.user_id, u.full_name, u.email, u.phone, r.role_name, r.role_name AS role
            FROM users u JOIN roles r ON r.role_id = u.role_id
            WHERE u.user_id = %s
            """,
            (g.user_id,),
        )
        user = cur.fetchone()
        if not user:
            return fail("User not found.", 404)
        if user["role_name"] == "PATIENT":
            cur.execute(
                """
                SELECT patient_id, patient_number, date_of_birth, gender, blood_group,
                       address, emergency_contact_name, emergency_contact_phone
                FROM patients WHERE user_id = %s
                """,
                (g.user_id,),
            )
            user["patient"] = cur.fetchone()
        elif user["role_name"] == "DOCTOR":
            cur.execute(
                """
                SELECT doctor_id, specialization, qualification, consultation_fee, is_available
                FROM doctors WHERE user_id = %s
                """,
                (g.user_id,),
            )
            user["doctor"] = cur.fetchone()
    return jsonify(user)


@app.get("/api/users")
@auth_required("ADMIN")
def list_users():
    with db_cursor() as (_, cur):
        cur.execute(
            """
            SELECT u.user_id, u.full_name, u.email, u.phone, u.is_active, u.created_at,
                   r.role_name, d.doctor_id, d.specialization
            FROM users u
            JOIN roles r ON r.role_id = u.role_id
            LEFT JOIN doctors d ON d.user_id = u.user_id
            ORDER BY u.created_at DESC, u.user_id DESC
            """
        )
        rows = cur.fetchall()
    return jsonify(rows)


@app.post("/api/users")
@auth_required("ADMIN")
def create_user():
    data, error = get_json("role", "full_name", "email", "password")
    if error:
        return error
    role = str(data["role"]).upper()
    if role not in ROLES:
        return fail("Role must be ADMIN, DOCTOR, PATIENT or RECEPTIONIST.")
    if len(str(data["password"])) < 10:
        return fail("Password must contain at least 10 characters.")
    try:
        with db_cursor() as (conn, cur):
            cur.execute("SELECT role_id FROM roles WHERE role_name=%s", (role,))
            role_row = cur.fetchone()
            if not role_row:
                return fail("Configured role not found.", 500)
            cur.execute(
                """
                INSERT INTO users (role_id, full_name, email, phone, password_hash)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    role_row["role_id"],
                    str(data["full_name"]).strip(),
                    str(data["email"]).strip().lower(),
                    data.get("phone") or None,
                    generate_password_hash(str(data["password"])),
                ),
            )
            user_id = cur.lastrowid
            doctor_id = None
            if role == "DOCTOR":
                spec = str(data.get("specialization") or "General Medicine").strip() or "General Medicine"
                cur.execute(
                    """
                    INSERT INTO doctors (user_id, specialization, qualification, consultation_fee)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        user_id,
                        spec,
                        data.get("qualification") or None,
                        data.get("consultation_fee") or 0,
                    ),
                )
                doctor_id = cur.lastrowid
                seed_default_doctor_schedules(cur, doctor_id)
            log_audit(cur, g.user_id, "CREATE_USER", "users", user_id, f"Created {role} account")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("That email or phone number is already registered.", 409)
    return jsonify({"user_id": user_id, "role": role, "doctor_id": doctor_id}), 201


@app.patch("/api/users/<int:user_id>/status")
@auth_required("ADMIN")
def update_user_status(user_id):
    data, error = get_json()
    if error:
        return error
    if "is_active" not in data or not isinstance(data["is_active"], bool):
        return fail("is_active boolean is required.")
    if user_id == g.user_id and not data["is_active"]:
        return fail("You cannot deactivate your own administrator account.")
    with db_cursor() as (conn, cur):
        cur.execute("UPDATE users SET is_active=%s WHERE user_id=%s", (data["is_active"], user_id))
        if cur.rowcount == 0:
            return fail("User not found.", 404)
        log_audit(cur, g.user_id, "UPDATE_USER_STATUS", "users", user_id, f"is_active={data['is_active']}")
        conn.commit()
    return jsonify({"user_id": user_id, "is_active": data["is_active"]})


@app.post("/api/patients")
@auth_required("ADMIN", "RECEPTIONIST")
def create_patient():
    data, error = get_json("full_name", "email", "password")
    if error:
        return error
    if len(str(data["password"])) < 10:
        return fail("Password must contain at least 10 characters.")
    patient_number = (data.get("patient_number") or ("P" + uuid4().hex[:10].upper())).strip()
    try:
        with db_cursor() as (conn, cur):
            cur.execute("SELECT role_id FROM roles WHERE role_name='PATIENT'")
            role_id = cur.fetchone()["role_id"]
            cur.execute(
                """
                INSERT INTO users (role_id, full_name, email, phone, password_hash)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    role_id,
                    str(data["full_name"]).strip(),
                    str(data["email"]).strip().lower(),
                    data.get("phone") or None,
                    generate_password_hash(str(data["password"])),
                ),
            )
            user_id = cur.lastrowid
            cur.execute(
                """
                INSERT INTO patients
                (user_id, patient_number, date_of_birth, gender, blood_group, address,
                 emergency_contact_name, emergency_contact_phone)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    user_id,
                    patient_number,
                    data.get("date_of_birth") or None,
                    data.get("gender") or None,
                    data.get("blood_group") or None,
                    data.get("address") or None,
                    data.get("emergency_contact_name") or None,
                    data.get("emergency_contact_phone") or None,
                ),
            )
            patient_id = cur.lastrowid
            log_audit(cur, g.user_id, "CREATE_PATIENT", "patients", patient_id, f"Created {patient_number}")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("Email, phone number, or patient number is already registered.", 409)
    return jsonify({"patient_id": patient_id, "user_id": user_id, "patient_number": patient_number}), 201


@app.get("/api/patients")
@auth_required("ADMIN", "DOCTOR", "RECEPTIONIST")
def list_patients():
    q = (request.args.get("q") or "").strip().lower()
    with db_cursor() as (_, cur):
        base = """
            SELECT p.patient_id, p.patient_number, u.full_name, u.email, u.phone,
                   p.date_of_birth, p.gender, p.blood_group, p.address,
                   p.emergency_contact_name, p.emergency_contact_phone
            FROM patients p JOIN users u ON u.user_id = p.user_id
        """
        if q:
            like = f"%{q}%"
            cur.execute(
                base
                + """
                WHERE LOWER(u.full_name) LIKE %s
                   OR LOWER(u.email) LIKE %s
                   OR LOWER(p.patient_number) LIKE %s
                   OR LOWER(COALESCE(u.phone, '')) LIKE %s
                ORDER BY u.full_name
                """,
                (like, like, like, like),
            )
        else:
            cur.execute(base + " ORDER BY u.full_name")
        rows = cur.fetchall()
    return jsonify(rows)


@app.get("/api/doctors")
@auth_required()
def list_doctors():
    with db_cursor() as (_, cur):
        cur.execute(
            """
            SELECT d.doctor_id, u.full_name, d.specialization,
                   d.qualification, d.consultation_fee, d.is_available
            FROM doctors d JOIN users u ON u.user_id = d.user_id
            WHERE u.is_active = 1 ORDER BY u.full_name
            """
        )
        rows = cur.fetchall()
    return jsonify(rows)


def seed_default_doctor_schedules(cur, doctor_id):
    cur.execute("SELECT COUNT(*) AS cnt FROM doctor_schedules WHERE doctor_id=%s", (doctor_id,))
    if cur.fetchone()["cnt"] == 0:
        for day in range(1, 7):
            cur.execute(
                """
                INSERT IGNORE INTO doctor_schedules (doctor_id, day_of_week, start_time, end_time, slot_minutes)
                VALUES (%s, %s, '09:00:00', '17:00:00', 30)
                """,
                (doctor_id, day),
            )


@app.get("/api/doctors/<int:doctor_id>/slots")
@auth_required()
def list_doctor_slots(doctor_id):
    raw_date = (request.args.get("date") or "").strip()
    if not raw_date:
        return fail("Query parameter date (YYYY-MM-DD) is required.")
    try:
        appt_date = date.fromisoformat(raw_date)
    except ValueError:
        return fail("Use YYYY-MM-DD for date.")

    with db_cursor() as (_, cur):
        cur.execute(
            """
            SELECT d.doctor_id, d.is_available
            FROM doctors d JOIN users u ON u.user_id = d.user_id
            WHERE d.doctor_id = %s AND u.is_active = 1
            """,
            (doctor_id,),
        )
        doc = cur.fetchone()
        if not doc or not doc["is_available"]:
            return jsonify({"doctor_id": doctor_id, "date": raw_date, "slots": []})

        cur.execute(
            """
            SELECT start_time, end_time, slot_minutes
            FROM doctor_schedules
            WHERE doctor_id = %s AND day_of_week = %s AND is_active = 1
            ORDER BY start_time
            """,
            (doctor_id, appt_date.isoweekday()),
        )
        windows = cur.fetchall()
        cur.execute(
            """
            SELECT start_time, end_time
            FROM appointments
            WHERE doctor_id = %s AND appointment_date = %s AND status IN ('SCHEDULED', 'CONFIRMED')
            """,
            (doctor_id, appt_date),
        )
        booked = cur.fetchall()

    def to_mins(td):
        return int(td.total_seconds()) // 60

    def fmt_mins(m):
        return f"{m // 60:02d}:{m % 60:02d}"

    now_dt = datetime.now()
    is_today = appt_date == now_dt.date()
    is_past_day = appt_date < now_dt.date()
    now_mins = now_dt.hour * 60 + now_dt.minute
    booked_ranges = [(to_mins(b["start_time"]), to_mins(b["end_time"])) for b in booked]

    slots = []
    for w in windows:
        cur_m = to_mins(w["start_time"])
        end_m = to_mins(w["end_time"])
        step = int(w["slot_minutes"] or 30)
        while cur_m + step <= end_m:
            s_m, e_m = cur_m, cur_m + step
            overlaps = any(s_m < b_end and e_m > b_start for b_start, b_end in booked_ranges)
            past = is_past_day or (is_today and s_m <= now_mins)
            slots.append(
                {
                    "start_time": fmt_mins(s_m),
                    "end_time": fmt_mins(e_m),
                    "available": (not overlaps and not past),
                }
            )
            cur_m += step
    return jsonify({"doctor_id": doctor_id, "date": raw_date, "slots": slots})


@app.post("/api/doctors")
@auth_required("ADMIN")
def create_doctor_profile():
    data, error = get_json("user_id", "specialization")
    if error:
        return error
    try:
        with db_cursor() as (conn, cur):
            cur.execute(
                """
                SELECT u.user_id FROM users u JOIN roles r ON r.role_id = u.role_id
                WHERE u.user_id = %s AND r.role_name = 'DOCTOR'
                """,
                (data["user_id"],),
            )
            if not cur.fetchone():
                return fail("user_id must belong to a DOCTOR user.")
            cur.execute(
                """
                INSERT INTO doctors (user_id, specialization, qualification, consultation_fee)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    data["user_id"],
                    str(data["specialization"]).strip(),
                    data.get("qualification") or None,
                    data.get("consultation_fee") or 0,
                ),
            )
            doctor_id = cur.lastrowid
            seed_default_doctor_schedules(cur, doctor_id)
            log_audit(cur, g.user_id, "CREATE_DOCTOR", "doctors", doctor_id, "Doctor profile created")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("Doctor profile already exists for this user.", 409)
    return jsonify({"doctor_id": doctor_id}), 201


@app.patch("/api/doctors/<int:doctor_id>/availability")
@auth_required("ADMIN")
def update_doctor_availability(doctor_id):
    data, error = get_json()
    if error:
        return error
    if "is_available" not in data or not isinstance(data["is_available"], bool):
        return fail("is_available boolean is required.")
    with db_cursor() as (conn, cur):
        cur.execute("UPDATE doctors SET is_available=%s WHERE doctor_id=%s", (data["is_available"], doctor_id))
        if cur.rowcount == 0:
            return fail("Doctor not found.", 404)
        log_audit(cur, g.user_id, "UPDATE_DOCTOR_AVAILABILITY", "doctors", doctor_id, f"is_available={data['is_available']}")
        conn.commit()
    return jsonify({"doctor_id": doctor_id, "is_available": data["is_available"]})


@app.get("/api/doctor-schedules")
@auth_required()
def list_doctor_schedules():
    doctor_id = request.args.get("doctor_id")
    with db_cursor() as (_, cur):
        query = """
            SELECT ds.schedule_id, ds.doctor_id, u.full_name AS doctor_name, d.specialization,
                   ds.day_of_week, ds.start_time, ds.end_time, ds.slot_minutes, ds.is_active
            FROM doctor_schedules ds
            JOIN doctors d ON d.doctor_id = ds.doctor_id
            JOIN users u ON u.user_id = d.user_id
            WHERE ds.is_active = 1
        """
        if doctor_id:
            cur.execute(query + " AND ds.doctor_id = %s ORDER BY ds.day_of_week, ds.start_time", (doctor_id,))
        else:
            cur.execute(query + " ORDER BY u.full_name, ds.day_of_week, ds.start_time")
        rows = cur.fetchall()
    return jsonify(rows)


@app.post("/api/doctor-schedules")
@auth_required("ADMIN", "DOCTOR")
def create_doctor_schedule():
    data, error = get_json("doctor_id", "day_of_week", "start_time", "end_time")
    if error:
        return error
    try:
        doctor_id = int(data["doctor_id"])
        day_of_week = int(data["day_of_week"])
        slot_minutes = int(data.get("slot_minutes", 30))
        start = datetime.strptime(str(data["start_time"]), "%H:%M").time()
        end = datetime.strptime(str(data["end_time"]), "%H:%M").time()
        if not (1 <= day_of_week <= 7):
            return fail("day_of_week must be between 1 and 7.")
        if end <= start:
            return fail("end_time must be later than start_time.")
        if not (5 <= slot_minutes <= 240):
            return fail("slot_minutes must be between 5 and 240.")
    except (TypeError, ValueError):
        return fail("Provide valid integers and HH:MM times.")

    try:
        with db_cursor() as (conn, cur):
            if g.role == "DOCTOR":
                cur.execute("SELECT doctor_id FROM doctors WHERE user_id = %s", (g.user_id,))
                own = cur.fetchone()
                if not own or own["doctor_id"] != doctor_id:
                    return fail("Doctors can only manage their own schedules.", 403)
            cur.execute(
                """
                INSERT INTO doctor_schedules (doctor_id, day_of_week, start_time, end_time, slot_minutes)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (doctor_id, day_of_week, start, end, slot_minutes),
            )
            schedule_id = cur.lastrowid
            log_audit(cur, g.user_id, "CREATE_SCHEDULE", "doctor_schedules", schedule_id, f"Doctor {doctor_id}")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("Schedule slot already exists or doctor not found.", 409)
    return jsonify({"schedule_id": schedule_id}), 201


@app.post("/api/appointments")
@auth_required("ADMIN", "RECEPTIONIST", "PATIENT")
def book_appointment():
    required = ["doctor_id", "appointment_date", "start_time", "end_time"]
    if g.role != "PATIENT":
        required.append("patient_id")
    data, error = get_json(*required)
    if error:
        return error
    try:
        doctor_id = int(data["doctor_id"])
        appt_date = date.fromisoformat(str(data["appointment_date"]))
        start = datetime.strptime(str(data["start_time"]), "%H:%M").time()
        end = datetime.strptime(str(data["end_time"]), "%H:%M").time()
        if end <= start:
            return fail("end_time must be later than start_time.")
        if appt_date < date.today():
            return fail("Appointments cannot be booked in the past.")
    except (TypeError, ValueError):
        return fail("Use valid integer IDs, YYYY-MM-DD for date, and HH:MM for times.")

    try:
        with db_cursor() as (conn, cur):
            conn.start_transaction()
            if g.role == "PATIENT":
                cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
                own = cur.fetchone()
                if not own:
                    return fail("Patient profile not found.", 403)
                if data.get("patient_id") not in (None, "") and int(data["patient_id"]) != own["patient_id"]:
                    return fail("Patients may book appointments only for themselves.", 403)
                patient_id = own["patient_id"]
            else:
                patient_id = int(data["patient_id"])

            cur.execute("SELECT doctor_id FROM doctors WHERE doctor_id=%s AND is_available=1 FOR UPDATE", (doctor_id,))
            if not cur.fetchone():
                return fail("Doctor not found or unavailable.", 404)
            cur.execute(
                """
                SELECT schedule_id FROM doctor_schedules
                WHERE doctor_id=%s AND day_of_week=%s AND is_active=1
                  AND start_time <= %s AND end_time >= %s
                LIMIT 1
                """,
                (doctor_id, appt_date.isoweekday(), start, end),
            )
            if not cur.fetchone():
                return fail("Requested time is outside the doctor's schedule.")
            cur.execute(
                """
                SELECT appointment_id FROM appointments
                WHERE doctor_id=%s AND appointment_date=%s
                  AND status IN ('SCHEDULED','CONFIRMED')
                  AND start_time < %s AND end_time > %s
                FOR UPDATE
                """,
                (doctor_id, appt_date, end, start),
            )
            if cur.fetchone():
                return fail("Doctor already has an appointment during this time.")
            cur.execute(
                """
                SELECT appointment_id FROM appointments
                WHERE patient_id=%s AND appointment_date=%s
                  AND status IN ('SCHEDULED','CONFIRMED')
                  AND start_time < %s AND end_time > %s
                FOR UPDATE
                """,
                (patient_id, appt_date, end, start),
            )
            if cur.fetchone():
                return fail("Patient already has an appointment during this time.")
            cur.execute(
                """
                INSERT INTO appointments
                (patient_id, doctor_id, booked_by_user_id, appointment_date, start_time, end_time, reason)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (patient_id, doctor_id, g.user_id, appt_date, start, end, data.get("reason") or None),
            )
            appointment_id = cur.lastrowid
            log_audit(cur, g.user_id, "BOOK_APPOINTMENT", "appointments", appointment_id, f"Doctor {doctor_id}")
            conn.commit()
    except (TypeError, ValueError):
        return fail("Invalid patient_id.")
    except mysql.connector.IntegrityError:
        return fail("Appointment slot conflict or invalid patient/doctor reference.", 409)
    return jsonify({"appointment_id": appointment_id, "status": "SCHEDULED"}), 201


@app.get("/api/appointments")
@auth_required()
def list_appointments():
    with db_cursor() as (_, cur):
        base = """
            SELECT a.appointment_id, a.appointment_date, a.start_time, a.end_time, a.status, a.reason,
                   p.patient_id, p.patient_number, pu.full_name AS patient_name,
                   d.doctor_id, du.full_name AS doctor_name, d.specialization
            FROM appointments a
            JOIN patients p ON p.patient_id = a.patient_id
            JOIN users pu ON pu.user_id = p.user_id
            JOIN doctors d ON d.doctor_id = a.doctor_id
            JOIN users du ON du.user_id = d.user_id
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row:
                return jsonify([])
            cur.execute(base + " WHERE a.patient_id=%s ORDER BY a.appointment_date DESC, a.start_time DESC", (row["patient_id"],))
        elif g.role == "DOCTOR":
            cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row:
                return jsonify([])
            cur.execute(base + " WHERE a.doctor_id=%s ORDER BY a.appointment_date DESC, a.start_time DESC", (row["doctor_id"],))
        else:
            cur.execute(base + " ORDER BY a.appointment_date DESC, a.start_time DESC")
        rows = cur.fetchall()
    return jsonify(rows)


@app.patch("/api/appointments/<int:appointment_id>/status")
@auth_required("ADMIN", "DOCTOR", "RECEPTIONIST", "PATIENT")
def update_appointment_status(appointment_id):
    data, error = get_json("status")
    if error:
        return error
    status = str(data["status"]).upper()
    if status not in {"CONFIRMED", "COMPLETED", "CANCELLED", "NO_SHOW"}:
        return fail("Invalid appointment status.")
    with db_cursor() as (conn, cur):
        if g.role == "PATIENT":
            if status != "CANCELLED":
                return fail("Patients can only cancel their own appointments.", 403)
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            own = cur.fetchone()
            if not own:
                return fail("Patient profile not found.", 403)
            cur.execute(
                """
                UPDATE appointments SET status=%s
                WHERE appointment_id=%s AND patient_id=%s AND status IN ('SCHEDULED','CONFIRMED')
                """,
                (status, appointment_id, own["patient_id"]),
            )
        else:
            cur.execute("UPDATE appointments SET status=%s WHERE appointment_id=%s", (status, appointment_id))
        if cur.rowcount == 0:
            return fail("Appointment not found or cannot be updated.", 404)
        log_audit(cur, g.user_id, "UPDATE_APPOINTMENT", "appointments", appointment_id, f"status={status}")
        conn.commit()
    return jsonify({"appointment_id": appointment_id, "status": status})


@app.post("/api/medical-records")
@auth_required("DOCTOR")
def create_medical_record():
    data, error = get_json("patient_id", "diagnosis")
    if error:
        return error
    try:
        with db_cursor() as (conn, cur):
            cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
            doctor = cur.fetchone()
            if not doctor:
                return fail("Doctor profile not found.", 403)
            cur.execute(
                """
                INSERT INTO medical_records
                (patient_id, doctor_id, appointment_id, symptoms, diagnosis, treatment_notes, allergies, follow_up_date)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    data["patient_id"],
                    doctor["doctor_id"],
                    data.get("appointment_id") or None,
                    data.get("symptoms") or None,
                    data["diagnosis"],
                    data.get("treatment_notes") or None,
                    data.get("allergies") or None,
                    data.get("follow_up_date") or None,
                ),
            )
            record_id = cur.lastrowid
            log_audit(cur, g.user_id, "CREATE_MEDICAL_RECORD", "medical_records", record_id, f"Patient {data['patient_id']}")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("Invalid patient_id or appointment_id reference.", 400)
    return jsonify({"record_id": record_id}), 201


@app.get("/api/medical-records")
@auth_required("ADMIN", "DOCTOR", "PATIENT")
def list_medical_records():
    with db_cursor() as (_, cur):
        query = """
            SELECT mr.record_id, mr.patient_id, pu.full_name AS patient_name, p.patient_number,
                   mr.doctor_id, du.full_name AS doctor_name, mr.appointment_id,
                   mr.recorded_at, mr.symptoms, mr.diagnosis, mr.treatment_notes,
                   mr.allergies, mr.follow_up_date
            FROM medical_records mr
            JOIN patients p ON p.patient_id = mr.patient_id
            JOIN users pu ON pu.user_id = p.user_id
            JOIN doctors d ON d.doctor_id = mr.doctor_id
            JOIN users du ON du.user_id = d.user_id
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            p = cur.fetchone()
            if not p:
                return jsonify([])
            cur.execute(query + " WHERE mr.patient_id=%s ORDER BY mr.recorded_at DESC", (p["patient_id"],))
        elif g.role == "DOCTOR":
            cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
            d = cur.fetchone()
            if not d:
                return jsonify([])
            cur.execute(query + " WHERE mr.doctor_id=%s ORDER BY mr.recorded_at DESC", (d["doctor_id"],))
        else:
            cur.execute(query + " ORDER BY mr.recorded_at DESC")
        rows = cur.fetchall()
    return jsonify(rows)


@app.post("/api/prescriptions")
@auth_required("DOCTOR")
def create_prescription():
    data, error = get_json("record_id", "items")
    if error:
        return error
    if not isinstance(data["items"], list) or not data["items"]:
        return fail("items must be a non-empty array.")
    with db_cursor() as (conn, cur):
        cur.execute(
            """
            SELECT mr.record_id FROM medical_records mr
            JOIN doctors d ON d.doctor_id = mr.doctor_id
            WHERE mr.record_id = %s AND d.user_id = %s
            """,
            (data["record_id"], g.user_id),
        )
        if not cur.fetchone():
            return fail("Medical record not found for this doctor.", 404)
        cur.execute(
            "INSERT INTO prescriptions (record_id, instructions) VALUES (%s, %s)",
            (data["record_id"], data.get("instructions") or None),
        )
        prescription_id = cur.lastrowid
        for item in data["items"]:
            if not isinstance(item, dict) or not item.get("medicine_name"):
                return fail("Every prescription item needs medicine_name.")
            cur.execute(
                """
                INSERT INTO prescription_items
                (prescription_id, medicine_name, dosage, frequency, duration, quantity, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    prescription_id,
                    item["medicine_name"],
                    item.get("dosage") or None,
                    item.get("frequency") or None,
                    item.get("duration") or None,
                    item.get("quantity") or None,
                    item.get("notes") or None,
                ),
            )
        log_audit(cur, g.user_id, "CREATE_PRESCRIPTION", "prescriptions", prescription_id, f"Record {data['record_id']}")
        conn.commit()
    return jsonify({"prescription_id": prescription_id}), 201


@app.get("/api/prescriptions")
@auth_required("ADMIN", "DOCTOR", "PATIENT")
def list_prescriptions():
    with db_cursor() as (_, cur):
        query = """
            SELECT pr.prescription_id, pr.record_id, pr.prescribed_at, pr.instructions,
                   mr.patient_id, pu.full_name AS patient_name, p.patient_number,
                   mr.doctor_id, du.full_name AS doctor_name, mr.diagnosis
            FROM prescriptions pr
            JOIN medical_records mr ON mr.record_id = pr.record_id
            JOIN patients p ON p.patient_id = mr.patient_id
            JOIN users pu ON pu.user_id = p.user_id
            JOIN doctors d ON d.doctor_id = mr.doctor_id
            JOIN users du ON du.user_id = d.user_id
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row:
                return jsonify([])
            cur.execute(query + " WHERE mr.patient_id=%s ORDER BY pr.prescribed_at DESC", (row["patient_id"],))
        elif g.role == "DOCTOR":
            cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row:
                return jsonify([])
            cur.execute(query + " WHERE mr.doctor_id=%s ORDER BY pr.prescribed_at DESC", (row["doctor_id"],))
        else:
            cur.execute(query + " ORDER BY pr.prescribed_at DESC")
        prescriptions = cur.fetchall()
        for pr in prescriptions:
            cur.execute(
                """
                SELECT prescription_item_id, medicine_name, dosage, frequency, duration, quantity, notes
                FROM prescription_items WHERE prescription_id = %s
                """,
                (pr["prescription_id"],),
            )
            pr["items"] = cur.fetchall()
    return jsonify(prescriptions)


@app.get("/api/invoices")
@auth_required("ADMIN", "RECEPTIONIST", "PATIENT")
def list_invoices():
    with db_cursor() as (_, cur):
        query = """
            SELECT i.invoice_id, i.patient_id, pu.full_name AS patient_name, p.patient_number,
                   i.appointment_id, i.invoice_number, i.invoice_date, i.due_date,
                   i.subtotal, i.discount, i.tax, i.total_amount, i.status, i.created_at,
                   COALESCE((SELECT SUM(pm.amount) FROM payments pm WHERE pm.invoice_id = i.invoice_id AND pm.status = 'SUCCESS'), 0) AS paid_amount
            FROM invoices i
            JOIN patients p ON p.patient_id = i.patient_id
            JOIN users pu ON pu.user_id = p.user_id
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row:
                return jsonify([])
            cur.execute(query + " WHERE i.patient_id=%s ORDER BY i.invoice_date DESC, i.invoice_id DESC", (row["patient_id"],))
        else:
            cur.execute(query + " ORDER BY i.invoice_date DESC, i.invoice_id DESC")
        rows = cur.fetchall()
        for row in rows:
            row["balance_due"] = float(Decimal(str(row["total_amount"])) - Decimal(str(row["paid_amount"])))
    return jsonify(rows)


@app.post("/api/invoices")
@auth_required("ADMIN", "RECEPTIONIST")
def create_invoice():
    data, error = get_json("patient_id", "invoice_date")
    if error:
        return error
    invoice_number = (data.get("invoice_number") or ("INV-" + uuid4().hex[:8].upper())).strip()
    try:
        discount = Decimal(str(data.get("discount", 0) or 0))
        tax = Decimal(str(data.get("tax", 0) or 0))
        if data.get("subtotal") not in (None, ""):
            subtotal = Decimal(str(data["subtotal"]))
            total = subtotal - discount + tax
        elif data.get("total_amount") not in (None, ""):
            total = Decimal(str(data["total_amount"]))
            subtotal = total + discount - tax
        else:
            return fail("Provide subtotal or total_amount.")
        if min(total, subtotal, discount, tax) < 0 or discount > subtotal:
            return fail("Invoice amounts are invalid.")
    except (InvalidOperation, TypeError, ValueError):
        return fail("Invoice amounts must be numeric.")
    try:
        with db_cursor() as (conn, cur):
            cur.execute(
                """
                INSERT INTO invoices
                (patient_id, appointment_id, invoice_number, invoice_date, due_date,
                 subtotal, discount, tax, total_amount)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    data["patient_id"],
                    data.get("appointment_id") or None,
                    invoice_number,
                    data["invoice_date"],
                    data.get("due_date") or None,
                    subtotal,
                    discount,
                    tax,
                    total,
                ),
            )
            invoice_id = cur.lastrowid
            log_audit(cur, g.user_id, "CREATE_INVOICE", "invoices", invoice_id, invoice_number)
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("Duplicate invoice number or invalid patient/appointment reference.", 409)
    return jsonify({"invoice_id": invoice_id, "invoice_number": invoice_number, "total_amount": float(total), "status": "UNPAID"}), 201


@app.get("/api/payments")
@auth_required("ADMIN", "RECEPTIONIST", "PATIENT")
def list_payments():
    with db_cursor() as (_, cur):
        query = """
            SELECT pm.payment_id, pm.invoice_id, i.invoice_number, pm.amount, pm.payment_date,
                   pm.payment_method, pm.transaction_reference, pm.status,
                   pu.full_name AS patient_name
            FROM payments pm
            JOIN invoices i ON i.invoice_id = pm.invoice_id
            JOIN patients p ON p.patient_id = i.patient_id
            JOIN users pu ON pu.user_id = p.user_id
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row:
                return jsonify([])
            cur.execute(query + " WHERE i.patient_id=%s ORDER BY pm.payment_date DESC", (row["patient_id"],))
        else:
            cur.execute(query + " ORDER BY pm.payment_date DESC")
        rows = cur.fetchall()
    return jsonify(rows)


@app.post("/api/invoices/<int:invoice_id>/payments")
@auth_required("ADMIN", "RECEPTIONIST")
def record_payment(invoice_id):
    data, error = get_json("amount", "payment_method")
    if error:
        return error
    try:
        amount = Decimal(str(data["amount"]))
        if amount <= 0:
            return fail("Payment amount must be greater than zero.")
    except (InvalidOperation, TypeError, ValueError):
        return fail("Payment amount must be numeric.")
    method = str(data["payment_method"]).upper()
    if method not in {"CASH", "CARD", "UPI", "BANK_TRANSFER", "OTHER"}:
        return fail("Invalid payment method.")
    try:
        with db_cursor() as (conn, cur):
            cur.execute("SELECT total_amount, status FROM invoices WHERE invoice_id=%s FOR UPDATE", (invoice_id,))
            invoice = cur.fetchone()
            if not invoice:
                return fail("Invoice not found.", 404)
            if invoice["status"] == "VOID":
                return fail("Cannot record payment for a void invoice.")
            cur.execute(
                """
                SELECT COALESCE(SUM(amount), 0) AS paid FROM payments
                WHERE invoice_id=%s AND status='SUCCESS'
                """,
                (invoice_id,),
            )
            paid = Decimal(str(cur.fetchone()["paid"]))
            total_amount = Decimal(str(invoice["total_amount"]))
            if paid + amount > total_amount:
                return fail("Payment exceeds the outstanding invoice balance.")
            cur.execute(
                """
                INSERT INTO payments (invoice_id, amount, payment_method, transaction_reference,
                                      status, received_by_user_id)
                VALUES (%s, %s, %s, %s, 'SUCCESS', %s)
                """,
                (invoice_id, amount, method, data.get("transaction_reference") or None, g.user_id),
            )
            payment_id = cur.lastrowid
            new_paid = paid + amount
            new_status = "PAID" if new_paid == total_amount else "PARTIALLY_PAID"
            cur.execute("UPDATE invoices SET status=%s WHERE invoice_id=%s", (new_status, invoice_id))
            log_audit(cur, g.user_id, "RECORD_PAYMENT", "payments", payment_id, f"Invoice {invoice_id}, amount {amount}")
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("Duplicate transaction reference.", 409)
    return jsonify({"payment_id": payment_id, "invoice_status": new_status}), 201


@app.get("/api/reports/summary")
@auth_required("ADMIN")
def report_summary():
    with db_cursor() as (_, cur):
        cur.execute(
            """
            SELECT r.role_name, COUNT(*) AS count
            FROM users u JOIN roles r ON r.role_id = u.role_id
            GROUP BY r.role_name
            """
        )
        users_by_role = {row["role_name"]: row["count"] for row in cur.fetchall()}

        cur.execute("SELECT status, COUNT(*) AS count FROM appointments GROUP BY status")
        appointments_by_status = {row["status"]: row["count"] for row in cur.fetchall()}

        cur.execute(
            """
            SELECT COUNT(*) AS invoice_count,
                   COALESCE(SUM(total_amount), 0) AS total_billed
            FROM invoices WHERE status <> 'VOID'
            """
        )
        billing = cur.fetchone()
        cur.execute("SELECT COALESCE(SUM(amount), 0) AS total_collected FROM payments WHERE status='SUCCESS'")
        collected = cur.fetchone()

        cur.execute(
            """
            SELECT a.audit_id, a.action, a.entity_name, a.entity_id, a.action_details, a.created_at,
                   u.full_name AS actor_name
            FROM audit_logs a
            LEFT JOIN users u ON u.user_id = a.user_id
            ORDER BY a.created_at DESC, a.audit_id DESC
            LIMIT 20
            """
        )
        recent_audits = cur.fetchall()

    return jsonify(
        {
            "users_by_role": users_by_role,
            "appointments_by_status": appointments_by_status,
            "billing": {
                "invoice_count": billing["invoice_count"],
                "total_billed": float(billing["total_billed"]),
                "total_collected": float(collected["total_collected"]),
                "outstanding": float(Decimal(str(billing["total_billed"])) - Decimal(str(collected["total_collected"]))),
            },
            "recent_audit_logs": recent_audits,
        }
    )


@app.errorhandler(404)
def not_found(_):
    return fail("API endpoint not found.", 404)


@app.errorhandler(500)
def server_error(_):
    return fail("Unexpected server error.", 500)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)
