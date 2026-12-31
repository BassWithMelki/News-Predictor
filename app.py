import os
import re
import hmac
import json
import time
import math
import base64
import hashlib
import secrets
import sqlite3
import logging
import csv
import io
import threading
import xml.etree.ElementTree as ET
from html import unescape
from concurrent.futures import ThreadPoolExecutor
from typing import Optional
from collections import defaultdict, deque
from datetime import datetime, timezone
import requests
from fastapi import FastAPI, HTTPException, Depends, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import uvicorn

try:
    import psycopg2
    from psycopg2 import pool as pg_pool
    from psycopg2.extras import RealDictCursor
except ImportError:
    psycopg2 = None
    pg_pool = None

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("amgroup")

def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).strip())
    except ValueError:
        return default

# API docs are hidden by default so the endpoint list is not public. Set ENABLE_DOCS=1 to show them.
_docs_on = os.getenv("ENABLE_DOCS", "0").strip() == "1"
app = FastAPI(
    title="A&M Group — Trading & Finance Department",
    docs_url="/docs" if _docs_on else None,
    redoc_url="/redoc" if _docs_on else None,
    openapi_url="/openapi.json" if _docs_on else None,
)
app.mount("/static", StaticFiles(directory="static", check_dir=False), name="static")

ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@amgroup.com").strip().lower()
FRED_API_KEY = os.getenv("FRED_API_KEY", "").strip()
TWELVE_DATA_API_KEY = os.getenv("TWELVE_DATA_API_KEY", "").strip()
RAW_DB_URL = os.getenv("DATABASE_URL", "").strip()
REQUIRE_POSTGRES = os.getenv("REQUIRE_POSTGRES", "1" if os.getenv("RENDER") else "0").strip() == "1"
DB_POOL_MAX = max(_env_int("DB_POOL_MAX", 5), 1)
SESSION_DAYS = 7
COOKIE_NAME = "am_session"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1" if os.getenv("RENDER") else "0").strip() == "1"

SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
SECRET_KEY_EPHEMERAL = not SECRET_KEY
if SECRET_KEY_EPHEMERAL:
    SECRET_KEY = secrets.token_hex(32)
    log.warning("SECRET_KEY is not set: using a temporary key, so everyone is logged out on every restart.")
if not os.getenv("ADMIN_EMAIL"):
    log.warning("ADMIN_EMAIL is not set: the default admin address is publicly guessable. Set it on Render.")

def get_clean_db_url():
    if not RAW_DB_URL:
        return ""
    url = RAW_DB_URL.replace(" ", "%20")
    if "sslmode=" not in url:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}sslmode=prefer"
    return url

DATABASE_URL = get_clean_db_url()
USE_POSTGRES = False
DB_STATUS_MSG = "Not checked yet"
PG_SCHEMA_READY = False
_PG_POOL = None
_POOL_LOCK = threading.Lock()
_PG_NEXT_TRY = 0.0  # after a failed connect, wait a few seconds before trying again

class PoolBusy(Exception):
    pass

def _first_line(err) -> str:
    text = str(err).strip()
    return text.splitlines()[0].strip() if text else type(err).__name__

def _create_tables(cur, postgres: bool):
    if postgres:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                whatsapp TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                calc_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login TEXT NOT NULL
            )
        """)
    else:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                whatsapp TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                calc_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login TEXT NOT NULL
            )
        """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS site_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL
        )
    """)

class PooledConn:
    """Wraps a pooled Postgres connection so the existing conn.close() calls return it to the pool."""
    def __init__(self, pool, raw):
        self._pool = pool
        self._raw = raw
        self._done = False

    def cursor(self, *args, **kwargs):
        return self._raw.cursor(*args, **kwargs)

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        if self._done:
            return
        self._done = True
        try:
            self._raw.rollback()
        except Exception:
            pass
        try:
            self._pool.putconn(self._raw, close=bool(getattr(self._raw, "closed", 0)))
        except Exception:
            pass

    def __del__(self):  # safety net: never leak a pooled connection
        try:
            self.close()
        except Exception:
            pass

def is_pg(conn) -> bool:
    return isinstance(conn, PooledConn)

def ph_for(conn) -> str:
    return "%s" if is_pg(conn) else "?"

def _get_pool():
    global _PG_POOL
    with _POOL_LOCK:
        if _PG_POOL is None:
            _PG_POOL = pg_pool.ThreadedConnectionPool(
                1, DB_POOL_MAX, DATABASE_URL, cursor_factory=RealDictCursor, connect_timeout=10
            )
        return _PG_POOL

def _getconn_wait(pool, timeout: float = 8.0):
    deadline = time.time() + timeout
    while True:
        try:
            return pool.getconn()
        except pg_pool.PoolError:
            if time.time() >= deadline:
                raise PoolBusy("all database connections are busy")
            time.sleep(0.05)

def _checkout_pg() -> PooledConn:
    pool = _get_pool()
    raw = _getconn_wait(pool)
    try:  # drop connections the server has silently closed
        probe = raw.cursor()
        probe.execute("SELECT 1")
        probe.close()
        raw.rollback()
    except Exception:
        try:
            pool.putconn(raw, close=True)
        except Exception:
            pass
        raw = _getconn_wait(pool)
    return PooledConn(pool, raw)

def _ensure_pg_schema(conn):
    """Create tables in Postgres once per process (covers Postgres being down at startup)."""
    global PG_SCHEMA_READY
    try:
        cur = conn.cursor()
        _create_tables(cur, True)
        conn.commit()
        try:
            cur.execute(
                "SELECT c.relname, c.relrowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname IN ('users', 'site_settings')"
            )
            off = [r["relname"] for r in cur.fetchall() if not r["relrowsecurity"]]
            if off:
                log.warning("Row Level Security is OFF on: %s. See the README step 'Lock down Supabase'.", ", ".join(off))
        except Exception:
            conn.rollback()
        cur.close()
        PG_SCHEMA_READY = True
    except Exception as err:
        conn.rollback()
        log.warning("Postgres schema notice: %s", err)

def get_db_conn():
    global USE_POSTGRES, DB_STATUS_MSG, _PG_NEXT_TRY
    if not DATABASE_URL:
        DB_STATUS_MSG = "Fallback: DATABASE_URL environment variable is missing or empty"
    elif psycopg2 is None:
        DB_STATUS_MSG = "Fallback: psycopg2 is not installed (add psycopg2-binary to requirements.txt)"
    elif time.time() < _PG_NEXT_TRY:
        pass  # recently failed: keep the last error message and skip the slow retry
    else:
        try:
            conn = _checkout_pg()
            USE_POSTGRES = True
            DB_STATUS_MSG = "Supabase PostgreSQL (Permanent)"
            _PG_NEXT_TRY = 0.0
            if not PG_SCHEMA_READY:
                _ensure_pg_schema(conn)
            return conn
        except PoolBusy:
            raise HTTPException(status_code=503, detail="The server is busy. Please try again in a moment.")
        except Exception as e:
            DB_STATUS_MSG = f"Fallback: {_first_line(e)}"
            _PG_NEXT_TRY = time.time() + 15
            log.warning("Postgres fallback triggered: %s", e)
    USE_POSTGRES = False
    if REQUIRE_POSTGRES:
        log.error("PostgreSQL is required but unavailable: %s", DB_STATUS_MSG)
        raise HTTPException(
            status_code=503,
            detail="Persistent database unavailable. Check the Render DATABASE_URL and PostgreSQL driver.",
        )
    conn = sqlite3.connect("am_group_local.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_conn()
    cur = conn.cursor()
    _create_tables(cur, is_pg(conn))
    conn.commit()
    cur.close()
    conn.close()

try:
    init_db()
except Exception as startup_err:
    log.warning("Startup DB notice: %s", startup_err)

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
SCRYPT_MAXMEM = 64 * 1024 * 1024

def _scrypt(pwd: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(pwd.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32)

def hash_pwd(pwd: str) -> str:
    """Salted scrypt hash, stored as scrypt$n$r$p$salt$hash."""
    salt = secrets.token_bytes(16)
    dk = _scrypt(pwd, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return "scrypt$%d$%d$%d$%s$%s" % (
        SCRYPT_N, SCRYPT_R, SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(dk).decode(),
    )

def legacy_hash(pwd: str) -> str:
    """The old unsalted SHA-256 format. Only used to recognise existing accounts."""
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest()

def verify_pwd(pwd: str, stored: str):
    """Returns (is_correct, needs_upgrade). Old SHA-256 accounts are upgraded on their next login."""
    if stored.startswith("scrypt$"):
        try:
            _, n, r, p, salt_b64, hash_b64 = stored.split("$")
            expected = base64.b64decode(hash_b64)
            got = _scrypt(pwd, base64.b64decode(salt_b64), int(n), int(r), int(p))
            return hmac.compare_digest(got, expected), False
        except Exception:
            return False, False
    ok = hmac.compare_digest(legacy_hash(pwd), stored)
    return ok, ok

_DUMMY_HASH = None

def dummy_verify(pwd: str):
    """Spend the same time as a real check so unknown emails cannot be detected by timing."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_pwd("not-a-real-password")
    verify_pwd(pwd, _DUMMY_HASH)

def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

# ---- signed session cookie (no extra dependencies) ----
def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def make_token(email: str) -> str:
    payload = _b64u(json.dumps({"e": email, "x": int(time.time()) + SESSION_DAYS * 86400},
                               separators=(",", ":")).encode())
    sig = _b64u(hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"

def read_token(token: str):
    try:
        payload, sig = token.split(".", 1)
        expected = _b64u(hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(_b64u_decode(payload))
        if data["x"] < time.time():
            return None
        return str(data["e"])
    except Exception:
        return None

def set_session_cookie(response: Response, email: str):
    response.set_cookie(
        key=COOKIE_NAME, value=make_token(email), max_age=SESSION_DAYS * 86400,
        httponly=True, samesite="lax", secure=COOKIE_SECURE, path="/",
    )

def current_user(request: Request) -> str:
    token = request.cookies.get(COOKIE_NAME, "")
    email = read_token(token) if token else None
    if not email:
        raise HTTPException(status_code=401, detail="Please log in to continue.")
    return email

def require_admin(email: str = Depends(current_user)) -> str:
    if email != ADMIN_EMAIL:
        raise HTTPException(status_code=403, detail="Unauthorized")
    return email

ADMIN_DRAFTS_KEY = "admin_form_drafts"
MAX_ADMIN_DRAFTS_CHARS = 100_000

@app.get("/api/admin/drafts")
def get_admin_drafts(response: Response, admin: str = Depends(require_admin)):
    response.headers["Cache-Control"] = "no-store"
    conn = get_db_conn()
    cur = conn.cursor()
    ph = ph_for(conn)
    try:
        cur.execute(f"SELECT setting_value FROM site_settings WHERE setting_key = {ph}", (ADMIN_DRAFTS_KEY,))
        row = cur.fetchone()
        if not row:
            return {"drafts": {}}
        drafts = json.loads(row["setting_value"])
        if not isinstance(drafts, dict):
            raise ValueError("Stored admin drafts are not a JSON object")
        return {"drafts": drafts}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not load admin drafts: {_first_line(e)}")
    finally:
        cur.close()
        conn.close()

@app.post("/api/admin/drafts")
async def save_admin_drafts(request: Request, admin: str = Depends(require_admin)):
    try:
        drafts = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Admin drafts must be a JSON object.")
    if not isinstance(drafts, dict):
        raise HTTPException(status_code=400, detail="Admin drafts must be a JSON object.")
    text = json.dumps(drafts, separators=(",", ":"))
    if len(text) > MAX_ADMIN_DRAFTS_CHARS:
        raise HTTPException(status_code=413, detail="Admin drafts are too large to save.")
    conn = get_db_conn()
    cur = conn.cursor()
    try:
        if is_pg(conn):
            cur.execute(
                "INSERT INTO site_settings (setting_key, setting_value) VALUES (%s, %s) "
                "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value",
                (ADMIN_DRAFTS_KEY, text)
            )
        else:
            cur.execute(
                "INSERT OR REPLACE INTO site_settings (setting_key, setting_value) VALUES (?, ?)",
                (ADMIN_DRAFTS_KEY, text)
            )
        conn.commit()
    except Exception as e:
        conn.rollback()
        log.exception("Saving admin drafts failed")
        raise HTTPException(status_code=500, detail=f"Could not save admin drafts: {_first_line(e)}")
    finally:
        cur.close()
        conn.close()
    return {"status": "ok", "storage": DB_STATUS_MSG}

# ---- simple in-memory rate limiter (resets on restart; fine for a single server) ----
class RateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str, limit: int, window: int):
        now = time.time()
        with self.lock:
            if len(self.hits) > 5000:
                for k in [k for k, q in self.hits.items() if not q or q[-1] <= now - 3600]:
                    del self.hits[k]
            q = self.hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                raise HTTPException(status_code=429, detail="Too many attempts. Please wait a few minutes and try again.")
            q.append(now)

    def clear(self, key: str):
        with self.lock:
            self.hits.pop(key, None)

limiter = RateLimiter()

def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[-1].strip()  # the entry added by Render's proxy
    return request.client.host if request.client else "unknown"

# ---- input checks ----
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9 ()\-]{6,19}$")

def validate_registration(req):
    full_name = req.full_name.strip()
    email = req.email.strip().lower()
    whatsapp = req.whatsapp.strip()
    if not 2 <= len(full_name) <= 100:
        raise HTTPException(status_code=400, detail="Please enter your full name (2 to 100 characters).")
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if not PHONE_RE.match(whatsapp):
        raise HTTPException(status_code=400, detail="Please enter a valid WhatsApp number, e.g. +254700000000.")
    if not 8 <= len(req.password) <= 128:
        raise HTTPException(status_code=400, detail="Password must be 8 to 128 characters long.")
    return full_name, email, whatsapp

def check_numbers(model):
    """Reject NaN, infinity and absurd values in predictor inputs."""
    data = model.model_dump() if hasattr(model, "model_dump") else model.dict()
    for key, value in data.items():
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)) and (not math.isfinite(value) or abs(value) > 1_000_000):
            raise HTTPException(status_code=422, detail=f"The value for '{key}' is out of range.")

# ---- security headers on every response ----
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
}

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    resp = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        resp.headers.setdefault(name, value)
    if COOKIE_SECURE:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp

class RegisterReq(BaseModel):
    full_name: str
    email: str
    whatsapp: str
    password: str
    referral_code: Optional[str] = None
    accepted_terms: bool = False

class LoginReq(BaseModel):
    email: str
    password: str

class NFPInput(BaseModel):
    user_email: str
    consensus_nfp: int
    icsa_change_k: float
    ccsa_change_k: float
    ism_services_emp: float
    ism_services_prev: float
    adp_actual: int
    adp_consensus: int
    homebase_hours_pct: float
    ism_mfg_emp: float
    ism_mfg_prev: float
    labor_diff_change: float
    nfib_hiring_actual: float = 18.0
    nfib_hiring_prev: float = 17.0
    prev_govt_edu_swing: float = 0.0
    is_summer_school_month: bool = False
    net_strike_weather_adj: float = 0.0

class CPIInput(BaseModel):
    user_email: str
    cpi_mom_consensus: float
    cleveland_nowcast_mom: float
    gas_oil_pct_change: float
    ism_srv_prices: float
    ism_srv_prices_prev: float
    ism_mfg_prices: float
    ism_mfg_prices_prev: float
    ppi_surprise_mom: float
    manheim_used_car_pct: float
    rent_index_pct: float
    nfib_price_plans: float

class DecodeNFPReq(BaseModel):
    consensus_nfp: float
    actual_nfp: float
    unemp_forecast: float
    unemp_actual: float
    ahe_forecast: float
    ahe_actual: float
    revisions_k: float

class DecodeCPIReq(BaseModel):
    headline_forecast: float
    headline_actual: float
    core_forecast: float
    core_actual: float

def increment_usage(email: str):
    if not email:
        return
    try:
        conn = get_db_conn()
        cur = conn.cursor()
        ph = ph_for(conn)
        cur.execute(f"UPDATE users SET calc_count = calc_count + 1 WHERE email = {ph}", (email.lower(),))
        conn.commit()
        cur.close()
        conn.close()
    except Exception:
        pass

@app.post("/api/register")
def register_user(req: RegisterReq, request: Request, response: Response):
    if req.accepted_terms is not True:
        raise HTTPException(
            status_code=400,
            detail="You must agree to the Terms & Conditions and Risk Disclaimer to create an account.",
        )
    limiter.check(f"register-ip:{client_ip(request)}", 10, 3600)
    full_name, email, whatsapp = validate_registration(req)
    _screen_signup(email)
    now = utc_stamp()
    conn = get_db_conn()
    ph = ph_for(conn)
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT 1 FROM users WHERE email = {ph}", (email,))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail="Email already registered. Please log in.")
        cur.execute(
            f"INSERT INTO users (full_name, email, whatsapp, password_hash, calc_count, created_at, last_login) VALUES ({ph}, {ph}, {ph}, {ph}, 0, {ph}, {ph})",
            (full_name, email, whatsapp, hash_pwd(req.password), now, now)
        )
        conn.commit()
    except HTTPException:
        raise
    except Exception as e:
        conn.rollback()
        if type(e).__name__ in ("UniqueViolation", "IntegrityError"):
            raise HTTPException(status_code=400, detail="Email already registered. Please log in.")
        log.exception("Registration failed")
        raise HTTPException(status_code=500, detail="Could not create your account. Please try again.")
    finally:
        cur.close()
        conn.close()
    signup_ip = "unknown"
    try:
        signup_ip = client_ip(request)
    except Exception:
        log.exception("Could not read the client address after account creation.")
    try:
        _record_signup(email, whatsapp, signup_ip)
    except Exception:
        log.exception("Optional sign-up metadata recording failed.")
    try:
        _record_referral_signup(email, whatsapp, signup_ip, req.referral_code)
    except Exception:
        log.exception("Optional referral attribution failed.")
    set_session_cookie(response, email)
    return {"status": "ok", "full_name": full_name, "email": email, "is_admin": email == ADMIN_EMAIL}

@app.post("/api/login")
def login_user(req: LoginReq, request: Request, response: Response):
    email = req.email.strip().lower()[:254]
    limiter.check(f"login-ip:{client_ip(request)}", 30, 600)
    limiter.check(f"login-email:{email}", 8, 600)
    conn = get_db_conn()
    ph = ph_for(conn)
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT * FROM users WHERE email = {ph}", (email,))
        user = cur.fetchone()
        if not user:
            dummy_verify(req.password)
            ok, upgrade = False, False
        else:
            ok, upgrade = verify_pwd(req.password, user["password_hash"])
        if not ok:
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        now = utc_stamp()
        if upgrade:  # old SHA-256 account: store a salted scrypt hash instead
            cur.execute(
                f"UPDATE users SET password_hash = {ph}, last_login = {ph} WHERE email = {ph}",
                (hash_pwd(req.password), now, email)
            )
        else:
            cur.execute(f"UPDATE users SET last_login = {ph} WHERE email = {ph}", (now, email))
        conn.commit()
        full_name = user["full_name"]
    finally:
        cur.close()
        conn.close()
    limiter.clear(f"login-email:{email}")
    set_session_cookie(response, email)
    return {"status": "ok", "full_name": full_name, "email": email, "is_admin": email == ADMIN_EMAIL}

@app.post("/api/logout")
def logout_user(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"status": "ok"}

@app.get("/api/me")
def whoami(email: str = Depends(current_user)):
    return {"email": email, "is_admin": email == ADMIN_EMAIL}

@app.get("/healthz")
def healthz():
    conn = get_db_conn()  # raises 503 when REQUIRE_POSTGRES=1 and the database is down
    mode = "postgres" if is_pg(conn) else "fallback-sqlite"
    conn.close()
    return {"status": "ok", "database": mode}

@app.get("/api/admin/users")
def get_admin_users(admin: str = Depends(require_admin)):
    conn = get_db_conn()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, full_name, email, whatsapp, calc_count, created_at, last_login FROM users ORDER BY id DESC")
        rows = [dict(r) for r in cur.fetchall()]
    finally:
        cur.close()
        conn.close()
    return {"db_mode": DB_STATUS_MSG, "users": rows}

class LogoReq(BaseModel):
    email: str = ""
    logo: str

MAX_LOGO_CHARS = 3_000_000  # roughly a 2 MB image once base64-encoded

@app.get("/api/logo")
def get_logo():
    try:
        conn = get_db_conn()
        cur = conn.cursor()
        ph = ph_for(conn)
        cur.execute(f"SELECT setting_value FROM site_settings WHERE setting_key = {ph}", ("brand_logo",))
        row = cur.fetchone()
        cur.close()
        conn.close()
        return {"logo": row["setting_value"] if row else ""}
    except Exception:
        return {"logo": ""}

@app.post("/api/logo")
def save_logo(req: LogoReq, admin: str = Depends(require_admin)):
    if not req.logo.startswith("data:image/"):
        raise HTTPException(status_code=400, detail="Logo must be an image file.")
    if len(req.logo) > MAX_LOGO_CHARS:
        raise HTTPException(status_code=413, detail="Logo is too large (max about 2 MB). Please upload a smaller image.")
    conn = get_db_conn()
    cur = conn.cursor()
    try:
        if is_pg(conn):
            cur.execute(
                "INSERT INTO site_settings (setting_key, setting_value) VALUES (%s, %s) "
                "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value",
                ("brand_logo", req.logo)
            )
        else:
            cur.execute(
                "INSERT OR REPLACE INTO site_settings (setting_key, setting_value) VALUES (?, ?)",
                ("brand_logo", req.logo)
            )
        conn.commit()
    except Exception as e:
        conn.rollback()
        cur.close()
        conn.close()
        raise HTTPException(status_code=500, detail=f"Could not save logo: {_first_line(e)}")
    cur.close()
    conn.close()
    return {"status": "ok", "storage": DB_STATUS_MSG}

def _fetch_fred_obs_uncached(series_id: str, limit: int = 6):
    try:
        if FRED_API_KEY:
            url = f"https://api.stlouisfed.org/fred/series/observations?series_id={series_id}&api_key={FRED_API_KEY}&file_type=json&sort_order=desc&limit={limit}"
            r = requests.get(url, timeout=4).json()
            return [float(o["value"]) for o in r.get("observations", []) if o["value"] != "."]
        else:
            csv_url = f"https://fred.stlouisfed.org/graph/fredgraph.csv?id={series_id}"
            resp = requests.get(csv_url, timeout=4)
            if resp.status_code == 200:
                lines = [ln.split(",") for ln in resp.text.strip().splitlines()[1:] if len(ln.split(",")) == 2 and ln.split(",")[1] != "."]
                vals = [float(x[1]) for x in lines[-limit:]]
                vals.reverse()
                return vals
    except Exception:
        pass
    return []

_FRED_CACHE = {}
_FRED_TTL_SECONDS = 900

def fetch_fred_obs(series_id: str, limit: int = 6):
    key = (series_id, limit)
    hit = _FRED_CACHE.get(key)
    if hit and time.time() - hit[0] < _FRED_TTL_SECONDS:
        return list(hit[1])
    vals = _fetch_fred_obs_uncached(series_id, limit)
    if vals:  # never cache a failed/empty lookup
        _FRED_CACHE[key] = (time.time(), list(vals))
    return vals

def fetch_wti_oil_pct():
    try:
        oil_vals = fetch_fred_obs("DCOILWTICO", 25)
        if len(oil_vals) >= 21 and oil_vals[20] != 0:
            return round(((oil_vals[0] - oil_vals[20]) / oil_vals[20]) * 100.0, 2)
    except Exception:
        pass
    gas_vals = fetch_fred_obs("GASREGW", 5)
    if len(gas_vals) >= 5 and gas_vals[4] != 0:
        return round(((gas_vals[0] - gas_vals[4]) / gas_vals[4]) * 100.0, 2)
    return 0.0

_AUTOFETCH_PROVIDER_CACHE = {}
_AUTOFETCH_PROVIDER_CACHE_LOCK = threading.Lock()
_AUTOFETCH_PROVIDER_TTL_SECONDS = 900

def _cached_autofetch_provider(name: str, fetch):
    with _AUTOFETCH_PROVIDER_CACHE_LOCK:
        hit = _AUTOFETCH_PROVIDER_CACHE.get(name)
        if hit and time.time() - hit[0] < _AUTOFETCH_PROVIDER_TTL_SECONDS:
            return hit[1]
    try:
        value = fetch()
    except (requests.RequestException, ValueError, TypeError, KeyError) as e:
        log.warning("%s autofetch provider unavailable: %s", name, _first_line(e))
        return None
    with _AUTOFETCH_PROVIDER_CACHE_LOCK:
        _AUTOFETCH_PROVIDER_CACHE[name] = (time.time(), value)
    return value

def _fetch_twelve_data_atr(symbol="EUR/USD"):
    response = requests.get(
        "https://api.twelvedata.com/atr",
        params={
            "symbol": symbol,
            "interval": "15min",
            "time_period": 14,
            "apikey": TWELVE_DATA_API_KEY,
        },
        timeout=4,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("status") == "error":
        raise ValueError("Twelve Data returned an invalid ATR response")
    values = payload.get("values", [])
    if not isinstance(values, list):
        raise ValueError("Twelve Data returned an invalid ATR series")
    if not values:
        raise ValueError("Twelve Data returned no ATR values")
    atr = float(values[0]["atr"])
    if not math.isfinite(atr):
        raise ValueError("Twelve Data returned a non-finite ATR")
    pip_size = 0.01 if "JPY" in symbol or "XAU" in symbol else 0.0001
    drift_pips = None
    try:
        candles = requests.get(
            "https://api.twelvedata.com/time_series",
            params={"symbol": symbol, "interval": "15min", "outputsize": 10, "apikey": TWELVE_DATA_API_KEY},
            timeout=4,
        )
        candles.raise_for_status()
        candle_payload = candles.json()
        candle_values = candle_payload.get("values", []) if isinstance(candle_payload, dict) else []
        if len(candle_values) >= 9:
            drift = float(candle_values[0]["close"]) - float(candle_values[8]["close"])
            if math.isfinite(drift):
                drift_pips = round(drift / pip_size, 2)
    except (requests.RequestException, ValueError, TypeError, KeyError, IndexError):
        log.warning("Twelve Data 2-hour drift unavailable for %s", symbol)
    return {
        "symbol": symbol,
        "interval": "15min",
        "period": 14,
        "atr_15m_pips": round(atr / pip_size, 2),
        "pre_drift_2h_pips": drift_pips,
    }

def _fetch_ff_calendar():
    try:
        response = requests.get(
            "https://www.myfxbook.com/calendar_statement.xml",
            headers={"User-Agent": "Mozilla/5.0"},
            timeout=8,
        )
        response.raise_for_status()
    except requests.RequestException as e:
        status_code = e.response.status_code if e.response is not None else "unavailable"
        log.warning("Myfxbook calendar request failed (HTTP status %s): %s", status_code, _first_line(e))
        raise

    try:
        root = ET.fromstring(response.content)
    except ET.ParseError as e:
        raise ValueError("Myfxbook returned invalid calendar XML") from e

    items = []
    for event in root.findall(".//event"):
        release = _ff_release_datetime(event.findtext("date"))
        if release is None:
            continue
        items.append({
            "title": (event.findtext("title") or "").strip(),
            "country": (event.findtext("country") or "").strip(),
            "date": release.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "forecast": _ff_number(event.findtext("consensus")),
            "previous": _ff_number(event.findtext("previous")),
            "actual": _ff_number(event.findtext("actual")),
        })
    return items


_FF_EVENT_RULES = (
    ("USD_NFP", "USD", ("Non-Farm Employment Change", "Nonfarm Payrolls")),
    ("USD_CPI", "USD", ("CPI m/m",)),
    ("USD_PPI", "USD", ("PPI m/m",)),
    ("USD_FOMC", "USD", ("Federal Funds Rate", "FOMC Statement")),
    ("USD_PCE", "USD", ("Core PCE Price Index m/m",)),
    ("USD_ISM_SRV", "USD", ("ISM Services PMI",)),
    ("GBP_CPI", "GBP", ("CPI y/y",)),
    ("GBP_JOBS", "GBP", ("Claimant Count Change", "Average Earnings Index")),
    ("EUR_CPI", "EUR", ("CPI Flash Estimate y/y", "Core CPI Flash Estimate y/y")),
    ("EUR_PMI", "EUR", ("German Flash Manufacturing PMI", "Eurozone Flash Composite PMI", "French Flash Services PMI")),
    ("EUR_ECB", "EUR", ("Main Refinancing Rate", "Monetary Policy Statement")),
    ("EUR_DE_CPI", "EUR", ("German Prelim CPI m/m",)),
    ("EUR_ZEW", "EUR", ("German ZEW Economic Sentiment",)),
    ("CAD_BOC", "CAD", ("Overnight Rate", "BOC Rate Statement")),
    ("CAD_CPI", "CAD", ("CPI m/m", "Median CPI y/y", "Trimmed CPI y/y")),
    ("CAD_JOBS", "CAD", ("Employment Change",)),
    ("CAD_RETAIL", "CAD", ("Retail Sales m/m", "Core Retail Sales m/m")),
    ("AUD_RBA", "AUD", ("Cash Rate", "RBA Rate Statement")),
    ("AUD_CPI", "AUD", ("CPI y/y", "CPI q/q", "Trimmed Mean CPI")),
    ("AUD_JOBS", "AUD", ("Employment Change",)),
    ("AUD_RETAIL", "AUD", ("Retail Sales m/m",)),
    ("AUD_CHINA_PMI", "CNY", ("Manufacturing PMI", "Caixin Manufacturing PMI")),
)
_FF_COUNTRY_NAMES = {
    "USD": "us", "GBP": "gb", "EUR": "eu", "CAD": "ca", "AUD": "au", "CNY": "cn",
}


def _ff_number(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        text = str(value).strip().replace(",", "")
        text = re.sub(r"[%KMB]\s*$", "", text, flags=re.IGNORECASE).strip()
        if not text:
            return None
        try:
            number = float(text)
        except ValueError:
            return None
    return number if math.isfinite(number) else None


def _ff_release_datetime(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _map_ff_event(item):
    country = str(item.get("country", "")).strip().upper()
    title = str(item.get("title", "")).strip().casefold()
    for event_id, currency, keywords in _FF_EVENT_RULES:
        if country == currency and any(keyword.casefold() in title for keyword in keywords):
            return event_id
    return None


def _fetch_ff_calendar_surprises():
    items = _cached_autofetch_provider("forex_factory_calendar", _fetch_ff_calendar)
    if not isinstance(items, list):
        return {"upcoming_events": {}, "calendar_surprises": []}

    now = datetime.now(timezone.utc)
    upcoming_events = {}
    completed_events = []
    for item in items:
        if not isinstance(item, dict):
            continue
        release = _ff_release_datetime(item.get("date"))
        if release is None:
            continue
        event_id = _map_ff_event(item)
        title = str(item.get("title", "")).strip()
        currency = str(item.get("country", "")).strip().upper()
        forecast = _ff_number(item.get("forecast"))
        actual = _ff_number(item.get("actual"))
        previous = _ff_number(item.get("previous"))
        if event_id and release > now:
            current = upcoming_events.get(event_id)
            if current is None or release < current["_release"]:
                upcoming_events[event_id] = {
                    "event_id": event_id,
                    "currency": event_id.split("_", 1)[0],
                    "title": title,
                    "release_utc": release.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "forecast": forecast,
                    "previous": previous,
                    "actual": actual,
                    "_release": release,
                }
        if release <= now and actual is not None and forecast is not None:
            completed_events.append({
                "event_id": event_id,
                "currency": currency,
                "date": release.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "country": _FF_COUNTRY_NAMES.get(currency, currency.lower()),
                "event": title,
                "actual": actual,
                "forecast": forecast,
                "estimate": forecast,
                "previous": previous,
                "surprise": round(actual - forecast, 4),
            })

    for event in upcoming_events.values():
        event.pop("_release", None)
    completed_events.sort(key=lambda event: event["date"], reverse=True)
    return {"upcoming_events": upcoming_events, "calendar_surprises": completed_events}

@app.get("/api/admin/upcoming-calendar")
def upcoming_calendar(admin: str = Depends(require_admin)):
    calendar = _fetch_ff_calendar_surprises()
    return {"events": list(calendar["upcoming_events"].values())}

def _fetch_yahoo_pct_change(symbol: str, trading_days: int) -> float:
    response = requests.get(
        f"https://query1.finance.yahoo.com/v8/finance/chart/{requests.utils.quote(symbol, safe='')}",
        params={"range": "3mo", "interval": "1d"},
        headers={"User-Agent": "Mozilla/5.0"},
        timeout=4,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError(f"Yahoo Finance returned an invalid response for {symbol}")
    results = ((payload.get("chart") or {}).get("result") or [])
    if not results or not isinstance(results[0], dict):
        raise ValueError(f"Yahoo Finance returned no series for {symbol}")
    indicators = results[0].get("indicators")
    if not isinstance(indicators, dict):
        raise ValueError(f"Yahoo Finance returned no price series for {symbol}")
    quote_rows = indicators.get("quote") or [{}]
    closes = quote_rows[0].get("close") or [] if quote_rows and isinstance(quote_rows[0], dict) else []
    closes = [float(value) for value in closes if value is not None and math.isfinite(float(value))]
    if len(closes) <= trading_days or closes[-trading_days - 1] == 0:
        raise ValueError(f"Yahoo Finance returned too few closes for {symbol}")
    return round((closes[-1] / closes[-trading_days - 1] - 1) * 100, 4)

def _fetch_cleveland_fed_core_pce():
    response = requests.get(
        "https://www.clevelandfed.org/indicators-and-data/inflation-nowcasting",
        headers={"User-Agent": "Mozilla/5.0"},
        timeout=4,
    )
    response.raise_for_status()
    rows = re.findall(r"<tr\b[^>]*>(.*?)</tr>", response.text, flags=re.IGNORECASE | re.DOTALL)
    parsed_rows = [
        [
            " ".join(unescape(re.sub(r"<[^>]+>", " ", cell)).split())
            for cell in re.findall(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", row, flags=re.IGNORECASE | re.DOTALL)
        ]
        for row in rows
    ]
    for row_index, headers in enumerate(parsed_rows):
        normalized_headers = [
            re.sub(r"[^a-z0-9]+", " ", header.lower()).strip()
            for header in headers
        ]
        cpi_candidates = [
            (i, header) for i, header in enumerate(normalized_headers)
            if re.search(r"\bcpi\b", header) and not re.search(r"\bcore\b|\byoy\b|12 month", header)
        ]
        core_pce_candidates = [
            (i, header) for i, header in enumerate(normalized_headers)
            if re.search(r"\bcore\b", header) and re.search(r"\bpce\b", header)
            and not re.search(r"\byoy\b|12 month", header)
        ]
        if not cpi_candidates or not core_pce_candidates:
            continue
        cpi_index = next((i for i, header in cpi_candidates if "mom" in header or "monthly" in header), cpi_candidates[0][0])
        core_pce_index = next(
            (i for i, header in core_pce_candidates if "mom" in header or "monthly" in header),
            core_pce_candidates[0][0],
        )
        for cells in parsed_rows[row_index + 1:]:
            if len(cells) <= max(cpi_index, core_pce_index) or not re.search(r"\b\d{4}\b", cells[0]):
                continue
            try:
                cpi_nowcast = float(cells[cpi_index].replace("%", "").replace(",", "").replace("\u2212", "-"))
                core_pce_nowcast = float(cells[core_pce_index].replace("%", "").replace(",", "").replace("\u2212", "-"))
            except ValueError:
                continue
            if math.isfinite(cpi_nowcast) and math.isfinite(core_pce_nowcast):
                return {"cpi_clev": cpi_nowcast, "cleveland_fed_pce": core_pce_nowcast}
    raise ValueError("Cleveland Fed page did not contain current CPI and Core PCE nowcasts")

def _calendar_surprise(calendar, countries, include_terms, exclude_terms=()):
    for item in calendar:
        country = str(item.get("country", "")).lower()
        event = str(item.get("event", "")).lower()
        if country not in countries or not any(term in event for term in include_terms):
            continue
        if any(term in event for term in exclude_terms):
            continue
        value = item.get("surprise")
        if isinstance(value, (int, float)) and math.isfinite(value):
            return round(float(value), 4)
    return None

def _calendar_match_item(calendar, countries, include_terms, exclude_terms=()):
    for item in calendar:
        country = str(item.get("country", "")).lower()
        event = str(item.get("event", "")).lower()
        if country not in countries or not any(term in event for term in include_terms):
            continue
        if any(term in event for term in exclude_terms):
            continue
        return item
    return None

def _calendar_autofetch_inputs(calendar, icsa_delta):
    mappings = {
        "adp_surp": ({"us", "united states"}, ("adp nonfarm", "adp employment")),
        "sp_flash_services_surp": ({"us", "united states"}, ("services pmi flash", "flash services pmi")),
        "ppi_services_surp": ({"us", "united states"}, ("ppi services", "services producer price")),
        "ez_headline_hicp_surp": ({"ez", "eu", "euro area", "eurozone"}, ("headline hicp", "hicp")),
        "ez_core_cpi_surp": ({"ez", "eu", "euro area", "eurozone"}, ("core cpi", "core hicp")),
        "ez_composite_pmi_surp": ({"ez", "eu", "euro area", "eurozone"}, ("composite pmi",)),
        "nrw_surp": ({"de", "germany"}, ("nrw cpi", "north rhine-westphalia cpi")),
        "bavaria_surp": ({"de", "germany"}, ("bavaria cpi",)),
        "bw_surp": ({"de", "germany"}, ("baden-württemberg cpi", "baden-wurttemberg cpi")),
        "hesse_saxony_surp": ({"de", "germany"}, ("hesse cpi", "saxony cpi")),
        "cad_trim_median_surp": ({"ca", "canada"}, ("trimmed cpi", "median cpi")),
        "cad_unemp_surp": ({"ca", "canada"}, ("unemployment rate",)),
        "ivey_prices_norm": ({"ca", "canada"}, ("ivey prices", "ivey pmi prices")),
        "ivey_emp_norm": ({"ca", "canada"}, ("ivey employment", "ivey pmi employment")),
        "cad_wage_growth_surp": ({"ca", "canada"}, ("average hourly earnings", "wage growth")),
        "aud_trimmed_cpi_surp": ({"au", "australia"}, ("trimmed mean cpi", "trimmed cpi")),
        "aud_unemp_surp": ({"au", "australia"}, ("unemployment rate",)),
        "judo_pmi_jobs_norm": ({"au", "australia"}, ("judo employment", "judo jobs")),
        "westpac_sent_norm": ({"au", "australia"}, ("westpac consumer sentiment",)),
        "nbs_pmi_surp_norm": ({"cn", "china"}, ("manufacturing pmi", "non-manufacturing pmi")),
        "pboc_fix_bias": ({"cn", "china"}, ("yuan central parity", "central parity rate", "pboc fixing")),
        "api_surp_norm": ({"us", "united states"}, ("api weekly crude", "api crude oil stock")),
        "cpi_supercore_delta": ({"us", "united states"}, ("core services cpi", "supercore")),
        "ism_mfg_neworders_surp": ({"us", "united states"}, ("ism manufacturing new orders",)),
    }
    inputs = {}
    for key, (countries, terms) in mappings.items():
        value = _calendar_surprise(calendar, countries, terms)
        if value is not None:
            inputs[key] = value
    if calendar:
        for item in calendar:
            if str(item.get("country", "")).lower() not in {"ez", "eu", "euro area", "eurozone"}:
                continue
            if "sentix" not in str(item.get("event", "")).lower():
                continue
            try:
                change = float(item["actual"]) - float(item["previous"])
            except (KeyError, TypeError, ValueError):
                continue
            if math.isfinite(change):
                inputs["sentix_mom_delta"] = round(change, 4)
                break
        core_cpi = _calendar_surprise(calendar, {"us", "united states"}, ("core cpi",))
        if core_cpi is not None:
            inputs["us_core_cpi_spillover"] = core_cpi
        pce_events = [
            item for item in calendar
            if str(item.get("country", "")).lower() in {"us", "united states"}
            and "core pce" in str(item.get("event", "")).lower()
        ]
        if pce_events:
            estimate = pce_events[0].get("estimate")
            if isinstance(estimate, (int, float)) and math.isfinite(estimate):
                inputs["pce_cons"] = float(estimate)
    if icsa_delta is not None:
        inputs["us_claims_norm"] = round(icsa_delta / 30.0, 4)
    adp = _calendar_match_item(calendar, {"us", "united states"}, ("adp nonfarm", "adp employment"))
    if adp:
        for source, target in (("actual", "nfp_adp"), ("estimate", "nfp_adp_c")):
            try:
                value = float(adp[source])
                if math.isfinite(value):
                    inputs[target] = value
            except (KeyError, TypeError, ValueError):
                pass
    nfp = _calendar_match_item(
        calendar, {"us", "united states"}, ("nonfarm payroll", "non-farm payroll", "non-farm employment change"),
        ("adp", "private", "unemployment"),
    )
    if nfp:
        try:
            estimate = float(nfp["estimate"])
            if math.isfinite(estimate):
                inputs["nfp_cons"] = estimate
        except (KeyError, TypeError, ValueError):
            pass
    cpi = _calendar_match_item(
        calendar, {"us", "united states"}, ("cpi", "consumer price"),
        ("core", "yoy", "year-over-year", "ppi", "producer"),
    )
    if cpi and any(term in str(cpi.get("event", "")).lower() for term in ("mom", "m/m", "month-over-month", "month over month")):
        try:
            estimate = float(cpi["estimate"])
            if math.isfinite(estimate):
                inputs["cpi_cons"] = estimate
        except (KeyError, TypeError, ValueError):
            pass
    ppi = _calendar_match_item(
        calendar, {"us", "united states"}, ("ppi", "producer price"),
        ("yoy", "year-over-year"),
    )
    if ppi and any(term in str(ppi.get("event", "")).lower() for term in ("mom", "m/m", "month-over-month", "month over month")):
        try:
            estimate = float(ppi["estimate"])
            if math.isfinite(estimate):
                inputs["ppi_cons"] = estimate
        except (KeyError, TypeError, ValueError):
            pass
    core_cpi_item = _calendar_match_item(calendar, {"us", "united states"}, ("core cpi", "core consumer price"))
    if core_cpi_item:
        try:
            surprise = float(core_cpi_item["actual"]) - float(core_cpi_item["estimate"])
            if math.isfinite(surprise):
                inputs["fomc_cpi"] = round(surprise, 4)
        except (KeyError, TypeError, ValueError):
            pass
    consensus_targets = {
        "USD_NFP": "nfp_cons",
        "USD_CPI": "cpi_cons",
        "USD_PPI": "ppi_cons",
        "GBP_CPI": "gbpcpi_uk_cpi_consensus",
        "EUR_CPI": "eurcpi_eur_cpi_consensus",
        "EUR_PMI": "eurpmi_eur_comp_pmi_consensus",
    }
    for item in calendar:
        target = consensus_targets.get(item.get("event_id"))
        estimate = item.get("estimate")
        if target and target not in inputs and isinstance(estimate, (int, float)) and math.isfinite(estimate):
            inputs[target] = float(estimate)
    return inputs

@app.get("/api/autofetch")
def autofetch_data(request: Request, user: str = Depends(require_admin)):
    primary_pair = request.query_params.get("primary_pair", "EUR/USD").strip().upper()
    allowed_pairs = {"EUR/USD", "EUR/JPY", "EUR/AUD", "USD/JPY", "XAU/USD", "GBP/CAD", "CAD/JPY",
                     "USD/CAD", "EUR/CAD", "GBP/AUD", "GBP/USD"}
    if primary_pair not in allowed_pairs:
        raise HTTPException(status_code=422, detail="'primary_pair' is not supported for auto-fetch.")
    icsa_vals = fetch_fred_obs("ICSA", 6)
    ccsa_vals = fetch_fred_obs("CCSA", 6)
    dgs2_vals = fetch_fred_obs("DGS2", 7)

    icsa_delta = round((icsa_vals[0] - icsa_vals[4]) / 1000.0, 1) if len(icsa_vals) >= 5 else None
    claims_delta = round((icsa_vals[0] - icsa_vals[4]) / 1000.0, 1) if len(icsa_vals) >= 5 else None
    ccsa_delta = round((ccsa_vals[0] - ccsa_vals[4]) / 1000.0, 1) if len(ccsa_vals) >= 5 else None
    us2y_change_bps = round((dgs2_vals[0] - dgs2_vals[5]) * 100, 1) if len(dgs2_vals) >= 6 else None
    oil_pct = fetch_wti_oil_pct()

    # GBP / EUR energy inputs: Brent crude (daily) and EU natural gas (monthly)
    brent = fetch_fred_obs("DCOILBRENTEU", 25)
    brent_pct = round(((brent[0] - brent[20]) / brent[20]) * 100.0, 2) if len(brent) >= 21 and brent[20] != 0 else 0.0
    eu_gas = fetch_fred_obs("PNGASEUUSDM", 3)
    eu_gas_pct = round(((eu_gas[0] - eu_gas[1]) / eu_gas[1]) * 100.0, 2) if len(eu_gas) >= 2 and eu_gas[1] != 0 else brent_pct
    eur_energy_pct = round((eu_gas_pct * 0.6) + (brent_pct * 0.4), 2)

    atr_data = None
    calendar_surprises = []
    upcoming_events = {}
    market_series = {}
    provider_futures = {}
    with ThreadPoolExecutor(max_workers=8) as executor:
        provider_futures["cleveland_pce"] = executor.submit(
            _cached_autofetch_provider, "cleveland_fed_core_pce", _fetch_cleveland_fed_core_pce
        )
        if TWELVE_DATA_API_KEY:
            provider_futures["atr"] = executor.submit(
                _cached_autofetch_provider, f"twelve_data_atr:{primary_pair}",
                lambda: _fetch_twelve_data_atr(primary_pair)
            )
        provider_futures["calendar"] = executor.submit(_fetch_ff_calendar_surprises)
        for key, symbol, days in (
            ("dax", "^GDAXI", 15), ("eurusd", "EURUSD=X", 22), ("wti", "CL=F", 5), ("iron", "TIO=F", 5),
            ("sp500", "^GSPC", 21)
        ):
            provider_futures[key] = executor.submit(
                _cached_autofetch_provider, f"yahoo_pct:{symbol}:{days}",
                lambda s=symbol, d=days: _fetch_yahoo_pct_change(s, d)
            )
        if "atr" in provider_futures:
            atr_data = provider_futures["atr"].result()
        if "calendar" in provider_futures:
            calendar_data = provider_futures["calendar"].result() or {}
            calendar_surprises = calendar_data.get("calendar_surprises", [])
            upcoming_events = calendar_data.get("upcoming_events", {})
        cleveland_data = provider_futures["cleveland_pce"].result()
        for key in ("dax", "eurusd", "wti", "iron", "sp500"):
            market_series[key] = provider_futures[key].result()

    auto_inputs = _calendar_autofetch_inputs(calendar_surprises, claims_delta)
    if cleveland_data is not None:
        auto_inputs.update(cleveland_data)
    if market_series["dax"] is not None:
        auto_inputs["dax40_3wk_pct"] = market_series["dax"]
    if market_series["eurusd"] is not None:
        auto_inputs["eurusd_30d_pct"] = market_series["eurusd"]
    if market_series["wti"] is not None:
        auto_inputs["wti_5d_momentum_norm"] = round(market_series["wti"] / 3.0, 4)
    if market_series["iron"] is not None:
        auto_inputs["iron_ore_5d_pct_norm"] = round(market_series["iron"] / 3.0, 4)
    source_note = "Live Federal Reserve (FRED API) & WTI Crude Feed" if FRED_API_KEY else "Live Federal Reserve Public CSV & WTI Crude Feed"
    provider_status = {
        "FRED": "succeeded" if any((icsa_vals, ccsa_vals, brent, eu_gas, dgs2_vals)) else "returned empty",
        "Cleveland Fed": "succeeded" if cleveland_data is not None else "returned empty",
        "Yahoo Finance": "succeeded" if any(value is not None for value in market_series.values()) else "returned empty",
        "Twelve Data": "succeeded" if atr_data is not None else "returned empty",
        "Forex Factory": "succeeded" if upcoming_events or calendar_surprises else "returned empty",
    }
    return {
        "source": source_note,
        "provider_status": provider_status,
        "nfp": {"icsa_change_k": icsa_delta, "ccsa_change_k": ccsa_delta},
        "cpi": {"gas_oil_pct_change": oil_pct,
                "cpi_clev": cleveland_data.get("cpi_clev") if cleveland_data else None},
        "ppi": {"sp500_prev_mom_pct": market_series["sp500"]},
        "gbp": {"uk_gas_petrol_pct": brent_pct},
        "eur": {"ttf_gas_brent_pct": eur_energy_pct},
        "fomc": {"us2y_change_bps": us2y_change_bps},
        "market_data": {
            "twelve_data_atr": atr_data,
            "primary_pair": ({"atr_14_pips": atr_data["atr_15m_pips"],
                              "pre_drift_2h_pips": atr_data["pre_drift_2h_pips"]}
                             if atr_data else None),
            "dax40_15d_pct": market_series["dax"], "eurusd_22d_pct": market_series["eurusd"],
            "sp500_prev_mom_pct": market_series["sp500"],
            "wti_5d_pct": market_series["wti"], "iron_ore_5d_pct": market_series["iron"],
        },
        "auto_inputs": auto_inputs,
        "upcoming_events": upcoming_events,
        "calendar_surprises": calendar_surprises,
        "calendar": {"forex_factory_surprises": calendar_surprises},
    }

@app.post("/api/predict-nfp")
def predict_nfp(data: NFPInput, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    clamp = lambda v: max(-1.0, min(1.0, v))

    sig_ism_srv = clamp(((data.ism_services_emp - data.ism_services_prev) + ((data.ism_services_emp - 50.0) * 0.5)) / 3.0)
    sig_icsa = clamp(-data.icsa_change_k / 25.0)
    sig_adp = clamp((data.adp_actual - data.adp_consensus) / 50.0)
    sig_ccsa = clamp(-data.ccsa_change_k / 100.0)
    sig_hb = clamp(data.homebase_hours_pct / 2.5)
    sig_nfib = clamp((data.nfib_hiring_actual - data.nfib_hiring_prev) / 4.0)
    sig_labor = clamp(data.labor_diff_change / 4.0)
    sig_ism_mfg = clamp((data.ism_mfg_emp - data.ism_mfg_prev) / 3.0)

    weighted_signal = (
        (sig_ism_srv * 0.22) +
        (sig_icsa * 0.16) +
        (sig_adp * 0.14) +
        (sig_ccsa * 0.12) +
        (sig_hb * 0.12) +
        (sig_nfib * 0.08) +
        (sig_labor * 0.08) +
        (sig_ism_mfg * 0.08)
    )

    proxy_delta = round(weighted_signal * 100.0, 1)
    school_adj = -0.5 * data.prev_govt_edu_swing if abs(data.prev_govt_edu_swing) >= 35.0 else 0.0
    predicted_nfp = round(data.consensus_nfp + proxy_delta + data.net_strike_weather_adj + school_adj, 1)
    edge = round(predicted_nfp - data.consensus_nfp, 1)

    buffer = 40.0 if data.is_summer_school_month else 25.0
    confidence = min(92, round(52 + abs(edge) * 0.55))

    if abs(edge) < buffer:
        bias = "NEUTRAL"
        tier = f"NO-TRADE / LOW EDGE (±{int(buffer)}K Gate)"
        summary = f"Edge ({edge:+.1f}K) inside ±{int(buffer)}K buffer — skip trade to avoid chop. Projected: {predicted_nfp:+.1f}K vs {data.consensus_nfp:+d}K consensus."
        mult = 0.5
    elif edge >= buffer:
        bias = "HOTTER"
        tier = "TIER 1 BEAT (HIGH CONVICTION)" if edge >= buffer + 20 else "TIER 2 BEAT (MODERATE)"
        summary = f"Model projects {predicted_nfp:+.1f}K vs {data.consensus_nfp:+d}K consensus (Edge: {edge:+.1f}K | School Adj: {school_adj:+.1f}K). Expect USD surge & Gold drop."
        mult = 1.25 if edge >= buffer + 20 else 0.95
    else:
        bias = "COOLER"
        tier = "TIER 1 MISS (HIGH CONVICTION)" if edge <= -(buffer + 20) else "TIER 2 MISS (MODERATE)"
        summary = f"Model projects {predicted_nfp:+.1f}K vs {data.consensus_nfp:+d}K consensus (Edge: {edge:+.1f}K | School Adj: {school_adj:+.1f}K). Expect USD sell-off & Gold rally."
        mult = 1.25 if edge <= -(buffer + 20) else 0.95

    assets = [
        {"pair": "XAU/USD (Gold)", "base": 210, "inv": True,  "note": "Highest liquidity & spike ($18–$26 move); let 1m wick settle before entry"},
        {"pair": "USD/JPY",        "base": 85,  "inv": False, "note": "Tracks 2Y/10Y Treasury yields directly"},
        {"pair": "EUR/USD",        "base": 72,  "inv": True,  "note": "Cleanest trend continuation after 5m candle", "measured": MEASURED_15M[("US_NFP", "EUR/USD")]},
        {"pair": "NAS100",         "base": 140, "inv": True,  "note": "Rate-sensitive; hot jobs/yields pressure tech equities"}
    ]
    bias_dir = 1 if bias == "HOTTER" else -1 if bias == "COOLER" else 0
    impacts = _spike_rows(
        assets, bias_dir, mult, "NO-TRADE / LOW EDGE",
        score=edge, max_score=100, neutral_chop=True
    )
    return {"score": edge, "bias": bias, "tier": tier, "confidence": confidence, "summary": summary, "pairs": impacts}

@app.post("/api/predict-cpi")
def predict_cpi(data: CPIInput, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    clamp = lambda v: max(-1.0, min(1.0, v))
    sig_clev = clamp((data.cleveland_nowcast_mom - data.cpi_mom_consensus) / 0.12)
    sig_gas = clamp(data.gas_oil_pct_change / 6.0)
    sig_srv_p = clamp(((data.ism_srv_prices - data.ism_srv_prices_prev) + ((data.ism_srv_prices - 55.0) * 0.3)) / 4.0)
    sig_mfg_p = clamp(((data.ism_mfg_prices - data.ism_mfg_prices_prev) + ((data.ism_mfg_prices - 52.0) * 0.3)) / 4.0)
    sig_ppi = clamp(data.ppi_surprise_mom / 0.2)
    sig_manheim = clamp(data.manheim_used_car_pct / 2.5)
    sig_rent = clamp((data.rent_index_pct - 0.25) / 0.35)
    sig_nfib = clamp((data.nfib_price_plans - 22.0) / 8.0)

    score = round(
        (sig_clev * 25) + (sig_gas * 18) + (sig_srv_p * 15) + (sig_mfg_p * 12) +
        (sig_ppi * 10) + (sig_manheim * 8) + (sig_rent * 7) + (sig_nfib * 5), 1
    )
    confidence = min(83, round(50 + abs(score) * 0.44))

    if score >= 25:
        bias = "HOTTER"
        tier = "TIER 1 (HIGH CONVICTION)" if score >= 45 else "TIER 2 (MODERATE)"
        summary = f"Inflation proxies sit above {data.cpi_mom_consensus}% consensus. Expect hotter CPI, USD surge & XAU/USD drop."
        mult = 1.25 if score >= 45 else 0.9
    elif score <= -25:
        bias = "COOLER"
        tier = "TIER 1 (HIGH CONVICTION)" if score <= -45 else "TIER 2 (MODERATE)"
        summary = f"Disinflation signals outweigh {data.cpi_mom_consensus}% consensus. Expect cooler CPI, USD drop & XAU/USD surge."
        mult = 1.25 if score <= -45 else 0.9
    else:
        bias = "NEUTRAL"
        tier = "NO CLEAR EDGE (|Score| < 25)"
        summary = "Inflation proxies are balanced. Wait for Core CPI MoM print before entering XAU/USD or FX."
        mult = 0.55

    pairs = [
        {"pair": "XAU/USD (Gold)", "base": 230, "inv": True,  "note": "Explosive $20–$30 reaction to Core CPI; wait 2m for spread to normalize"},
        {"pair": "USD/JPY",        "base": 90,  "inv": False, "note": "Most sensitive to US 2Y yield repricing"},
        {"pair": "EUR/USD",        "base": 75,  "inv": True,  "note": "Strong directional follow-through if Core aligns"},
        {"pair": "GBP/USD",        "base": 80,  "inv": True,  "note": "High volatility; wait 2 minutes for spread normalization"}
    ]
    bias_dir = 1 if bias == "HOTTER" else -1 if bias == "COOLER" else 0
    impacts = _spike_rows(
        pairs, bias_dir, mult, "WHIPSAW / TWO-WAY", score=score, max_score=100
    )
    return {"score": score, "bias": bias, "tier": tier, "confidence": confidence, "summary": summary, "pairs": impacts}

@app.post("/api/decode-nfp")
def decode_nfp(d: DecodeNFPReq, user: str = Depends(current_user)):
    check_numbers(d)
    nfp_diff = d.actual_nfp - d.consensus_nfp + (d.revisions_k * 0.5)
    unemp_diff = d.unemp_actual - d.unemp_forecast
    ahe_diff = d.ahe_actual - d.ahe_forecast

    if nfp_diff >= 25 and unemp_diff <= 0 and ahe_diff >= 0:
        verdict = "CLEAN USD BULLISH / GOLD BEARISH BREAKOUT"
        plan = "All 3 pillars (Jobs, Unemployment, Wages) beat expectations. Wait for the first 5-minute pullback to SELL XAU/USD (Gold) & EUR/USD or BUY USD/JPY and ride continuation for 45–60 mins."
    elif nfp_diff <= -25 and unemp_diff >= 0 and ahe_diff <= 0:
        verdict = "CLEAN USD BEARISH / GOLD BULLISH RALLY"
        plan = "Labor market cooled across jobs and wages. Look for 5-minute pullback entries to BUY XAU/USD (Gold) & EUR/USD or SELL USD/JPY."
    elif (nfp_diff > 20 and unemp_diff >= 0.2) or (nfp_diff < -20 and unemp_diff <= -0.2):
        verdict = "WHIPSAW REVERSAL TRAP DETECTED (WATCH XAU/USD)"
        plan = "Headline NFP contradicts the Unemployment Rate! Algorithms will violently reverse XAU/USD and USD pairs within 3–10 minutes. Do NOT chase the first candle; trade the reversal back through the pre-news level."
    else:
        verdict = "MIXED / CHOPPY PRINT — STAND ASIDE"
        plan = "Headline and secondary figures offset each other. XAU/USD spreads will widen with fakeouts—preserve capital for CPI."
    return {"verdict": verdict, "plan": plan}

@app.post("/api/decode-cpi")
def decode_cpi(d: DecodeCPIReq, user: str = Depends(current_user)):
    check_numbers(d)
    head_diff = round(d.headline_actual - d.headline_forecast, 2)
    core_diff = round(d.core_actual - d.core_forecast, 2)

    if core_diff >= 0.1 and head_diff >= 0:
        verdict = "HOT CORE & HEADLINE — USD SURGE / GOLD SELL-OFF"
        plan = "Sticky Core CPI locks in hawkish Fed pricing. SELL XAU/USD (Gold) & EUR/USD or BUY USD/JPY on the first 5m consolidation; trend typically holds into London close."
    elif core_diff <= -0.1 and head_diff <= 0:
        verdict = "COOL CORE & HEADLINE — USD DROP / GOLD BREAKOUT"
        plan = "Disinflation confirmed in Core CPI. BUY XAU/USD (Gold) & EUR/USD or SELL USD/JPY after the initial 2-minute spread settles."
    elif head_diff >= 0.1 and core_diff <= -0.1:
        verdict = "FALSE SPIKE TRAP (HEADLINE HOT, CORE COOL)"
        plan = "Core CPI missed! The Fed ignores energy-driven headline spikes when Core cools. Fade the initial XAU/USD drop and BUY Gold after the 5-minute candle closes."
    else:
        verdict = "INLINE CPI PRINT — FADE EXTREME WICKS"
        plan = "Numbers matched Wall Street consensus. Initial XAU/USD volatility is just stop-hunting; look for mean reversion back to pre-release levels."
    return {"verdict": verdict, "plan": plan}

# ---------------------------------------------------------------------------
# Self-service password reset (email + registered WhatsApp number, no email server needed)
# ---------------------------------------------------------------------------
class ResetPasswordReq(BaseModel):
    email: str
    whatsapp: str
    new_password: str

def _norm_phone(phone: str) -> str:
    return re.sub(r"[\s\-()]", "", phone or "")

@app.post("/api/reset-password")
def reset_password(req: ResetPasswordReq, request: Request):
    limiter.check(f"reset-ip:{client_ip(request)}", 8, 900)
    email = req.email.strip().lower()[:254]
    limiter.check(f"reset-email:{email}", 5, 900)  # also slow down guessing against one account
    if not 8 <= len(req.new_password) <= 128:
        raise HTTPException(status_code=400, detail="Password must be 8 to 128 characters long.")
    mismatch = HTTPException(status_code=400, detail="Email and WhatsApp number did not match our records.")
    submitted = _norm_phone(req.whatsapp)

    conn = get_db_conn()
    ph = ph_for(conn)
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT whatsapp FROM users WHERE email = {ph}", (email,))
        row = cur.fetchone()
        stored = _norm_phone(row["whatsapp"]) if row else ""
        numbers_match = hmac.compare_digest(stored.encode("utf-8"), submitted.encode("utf-8"))
        # The admin account is excluded: its WhatsApp number must never be enough to take it over,
        # because the admin can read every customer's number (the secret used by this reset).
        if not (row and submitted and numbers_match) or email == ADMIN_EMAIL:
            raise mismatch
        cur.execute(f"UPDATE users SET password_hash = {ph} WHERE email = {ph}", (hash_pwd(req.new_password), email))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    limiter.clear(f"login-email:{email}")
    log.info("Password reset completed for %s", email)
    return {"status": "ok"}

# ---------------------------------------------------------------------------
# Shared helpers for the new spike matrices
# ---------------------------------------------------------------------------
# Measured 15-minute high-low range, in pips, after each release (MT5 1-minute study, Aug 2023 to Nov 2026).
# q25 / med / q75 / q90 are percentiles across n releases. Only the event and pair combinations the study covered
# are listed; every other row keeps its old estimate until it is measured too.
MEASURED_15M = {
    ("UK_JOBS", "GBP/USD"): {"q25": 13.0, "med": 18.4, "q75": 23.9, "q90": 30.2, "n": 40},
    ("UK_JOBS", "GBP/JPY"): {"q25": 21.9, "med": 29.9, "q75": 35.5, "q90": 47.7, "n": 40},
    ("US_NFP", "EUR/USD"):  {"q25": 41.5, "med": 46.4, "q75": 59.7, "q90": 67.5, "n": 30},
    ("US_FOMC", "EUR/USD"): {"q25": 23.2, "med": 31.8, "q75": 41.7, "q90": 60.2, "n": 26},
}

BROKER_TRADE_BASELINES = {
    "XAU/USD": {"tp": 45, "sl": 28, "net_pips_per_month": 94.9},
    "USD/JPY": {"tp": 15, "sl": 9, "net_pips_per_month": 18.3},
    "EUR/USD": {"tp": 13, "sl": 8, "net_pips_per_month": 18.6},
    "GBP/USD": {"tp": 14, "sl": 9, "net_pips_per_month": 13.1},
    "GBP/CAD": {"tp": 18, "sl": 11, "net_pips_per_month": 10.1},
    "GBP/JPY": {"tp": 18, "sl": 11, "net_pips_per_month": 2.7},
    "GBP/AUD": {"tp": 17, "sl": 10, "net_pips_per_month": 7.1},
    "EUR/AUD": {"tp": 15, "sl": 9, "net_pips_per_month": 7.4},
    "CAD/JPY": {"tp": 15, "sl": 9, "net_pips_per_month": 9.0},
    "EUR/JPY": {"tp": 15, "sl": 9, "net_pips_per_month": 5.6},
    "USD/CAD": {"tp": 13, "sl": 8, "net_pips_per_month": 3.4},
    "EUR/CAD": {"tp": 15, "sl": 9, "net_pips_per_month": 2.2},
}

def _measured_range(m, mult):
    """Typical signal: the middle half of past releases. Strong signal (mult 1.2 or more): median up to the 90th percentile."""
    lo, hi = (m["med"], m["q90"]) if mult >= 1.2 else (m["q25"], m["q75"])
    return f"{round(lo)} – {round(hi)} pips"

def _measured_note(a):
    m = a["measured"]
    return f"{a['note']} (measured: median 15m range {m['med']:g} pips over {m['n']} releases)"

def _spike_rows(
    assets, bias_dir, mult, neutral_label="WHIPSAW / TWO-WAY",
    score=0, max_score=100, neutral_chop=False,
):
    """bias_dir: +1 = USD bullish, -1 = USD bearish, 0 = no edge."""
    signal_strength = min(100, round((abs(score) / max_score) * 100)) if max_score > 0 else 0
    if signal_strength >= 80:
        tp_mult, sl_mult = 1.4, 0.75
    elif signal_strength >= 60:
        tp_mult, sl_mult = 1.2, 0.85
    else:
        tp_mult, sl_mult = 1.0, 1.0
    rows = []
    for a in assets:
        pair = a["pair"].replace(" (Gold)", "")
        baseline = BROKER_TRADE_BASELINES.get(pair)
        # Only audited baseline pairs receive trade projections.
        if not baseline:
            continue
        mid = round(a["base"] * mult)
        if bias_dir == 0:
            direction = neutral_label
        elif bias_dir > 0:
            direction = "BEARISH (SELL)" if a["inv"] else "BULLISH (BUY)"
        else:
            direction = "BULLISH (BUY)" if a["inv"] else "BEARISH (SELL)"
        tp_pips = sl_pips = rr_ratio = None
        if a.get("measured"):
            legacy_range = _measured_range(a["measured"], mult)
            if bias_dir == 0 and neutral_chop:
                legacy_range += " (Chop)"
        elif bias_dir == 0 and neutral_chop:
            legacy_range = f"±{max(15, mid - 10)} pips (Chop)"
        else:
            legacy_range = f"{max(20, mid - 12)} – {mid + 15} pips"
        note = _measured_note(a) if a.get("measured") else a["note"]
        row_range = legacy_range
        if bias_dir != 0:
            tp_pips = math.floor(baseline["tp"] * tp_mult + 0.5)
            sl_pips = math.floor(baseline["sl"] * sl_mult + 0.5)
            rr_ratio = math.floor((tp_pips / sl_pips) * 10 + 0.5) / 10
            row_range = f"TP: +{tp_pips}p | SL: -{sl_pips}p (1:{rr_ratio:.1f} R:R)"
        rows.append({
            "pair": a["pair"],
            "direction": direction,
            "range": row_range,
            "note": note,
            "signal_strength_pct": signal_strength,
            "base_tp_pips": baseline["tp"],
            "base_sl_pips": baseline["sl"],
            "baseline_net_pips_per_month": baseline["net_pips_per_month"],
            "tp_pips": tp_pips,
            "sl_pips": sl_pips,
            "rr_ratio": rr_ratio,
        })
    return rows

# ---------------------------------------------------------------------------
# PPI V3 predictor + post-release decoder
# ---------------------------------------------------------------------------
class PPIInput(BaseModel):
    user_email: str
    ppi_mom_consensus: float = 0.3
    core_ppi_mom_consensus: float = 0.2
    sp500_prev_mom_pct: float = 0.0
    ism_srv_prices: float = 73.0
    ism_srv_prices_prev: float = 74.0
    ism_mfg_prices: float = 75.2
    ism_mfg_prices_prev: float = 77.9
    gas_oil_pct_change: float = -10.3
    regional_fed_prices: float = 28.0
    regional_fed_prices_prev: float = 24.0
    freight_rate_pct: float = 2.0
    agri_metals_pct: float = 1.5
    nfib_price_plans: float = 37.0
    import_price_surprise: float = 0.0
    is_jan_or_jul: bool = False

class DecodePPIReq(BaseModel):
    headline_forecast: float
    headline_actual: float
    core_forecast: float
    core_actual: float

@app.post("/api/predict-ppi")
def predict_ppi(data: PPIInput, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    clamp = lambda v: max(-1.0, min(1.0, v))
    srv_delta = data.ism_srv_prices - data.ism_srv_prices_prev
    mfg_delta = data.ism_mfg_prices - data.ism_mfg_prices_prev

    sig_srv = clamp(srv_delta / 4.0)
    sig_mfg = clamp(mfg_delta / 6.0)
    sig_sp500 = clamp(data.sp500_prev_mom_pct / 4.5)
    sig_oil = clamp(data.gas_oil_pct_change / 6.0)
    sig_frt = clamp(data.freight_rate_pct / 8.0)
    sig_met = clamp(data.agri_metals_pct / 5.0)

    raw_core = (sig_srv * 50.0) + (sig_sp500 * 30.0) + (sig_mfg * 20.0)
    consensus_hurdle = (data.core_ppi_mom_consensus - 0.22) * 55.0
    core_score = round(raw_core - consensus_hurdle, 1)

    headline_hurdle = (data.ppi_mom_consensus - 0.22) * 45.0
    headline_score = round(
        (core_score * 0.65) + (sig_oil * 22.0) + (sig_met * 8.0) +
        (sig_frt * 5.0) - headline_hurdle, 1
    )
    score = core_score

    buffer = 37.0 if data.is_jan_or_jul else 27.0
    buffer_reason = "Jan/Jul seasonal-reset window" if data.is_jan_or_jul else "standard ±27 Core gate"

    blocked_reason = None
    if abs(data.gas_oil_pct_change) > 10.0:
        blocked_reason = "Extreme oil swing (>±10%) distorts BLS retail fuel margins"
    elif (srv_delta >= 2.0 and mfg_delta <= -2.0) or (srv_delta <= -2.0 and mfg_delta >= 2.0):
        blocked_reason = "ISM Services and Manufacturing prices are diverging"
    elif (core_score != 0 and headline_score != 0 and
          (core_score > 0) != (headline_score > 0) and
          abs(headline_score - core_score) >= 35.0):
        blocked_reason = "Split signal: Core and Headline PPI pulling in opposite directions"

    if blocked_reason:
        bias, bias_dir, mult = "NEUTRAL", 0, 0.55
        verdict = "NO-TRADE / LOW EDGE"
        tier = f"NO-TRADE / LOW EDGE (guard: {blocked_reason})"
        summary = f"Core Score {core_score:+.1f}; Headline Score {headline_score:+.1f}. NO-TRADE guard: {blocked_reason}."
    elif abs(score) < buffer:
        bias, bias_dir, mult = "NEUTRAL", 0, 0.55
        verdict = "NO-TRADE / LOW EDGE"
        tier = f"NO-TRADE / LOW EDGE (±{buffer:g} gate: {buffer_reason})"
        summary = f"Core Score {score:+.1f}; Headline Score {headline_score:+.1f}. Core Score is inside the ±{buffer:g} gate ({buffer_reason}). Skip the PPI spike and wait for the print."
    else:
        directional_verdict = "HOTTER (USD BULLISH / GOLD BEARISH)" if score > 0 else "COOLER (USD BEARISH / GOLD BULLISH)"
        bias = "HOTTER" if score > 0 else "COOLER"
        bias_dir = 1 if score > 0 else -1
        abs_score = abs(score)

        if abs_score >= buffer + 18.0:
            mult = 1.2
            risk_label = "TIER 1 HIGH CONVICTION (1.0x Risk)"
        elif abs_score >= buffer + 3.0:
            mult = 0.9
            risk_label = "TIER 2 STANDARD CONVICTION (0.75x Risk)"
        else:
            mult = 0.65
            risk_label = "MODERATE LEAN (0.5x Reduced Risk)"

        verdict = directional_verdict
        tier = f"{risk_label} — {verdict}"
        if abs_score < buffer + 3.0:
            summary = f"Core Score {score:+.1f}; Headline Score {headline_score:+.1f}. Moderate Core lean — trade at 0.5x reduced risk."
        elif score > 0:
            summary = f"Core Score {score:+.1f}; Headline Score {headline_score:+.1f}. Core PPI momentum sits above its {data.core_ppi_mom_consensus}% consensus anchor (gate ±{buffer:g}). Lean USD up, Gold down."
        else:
            summary = f"Core Score {score:+.1f}; Headline Score {headline_score:+.1f}. Core PPI momentum sits below its {data.core_ppi_mom_consensus}% consensus anchor (gate ±{buffer:g}). Lean USD down, Gold up."

    assets = [
        {"pair": "XAU/USD (Gold)", "base": 145, "inv": True,  "note": "PPI moves are usually smaller than CPI; let the spread settle for 2 minutes"},
        {"pair": "USD/JPY",        "base": 65,  "inv": False, "note": "Follows US 2Y yield repricing after the print"},
        {"pair": "EUR/USD",        "base": 58,  "inv": True,  "note": "Cleaner follow-through when core PPI agrees with headline"},
        {"pair": "GBP/USD",        "base": 62,  "inv": True,  "note": "Wide spreads at 8:30 AM ET; wait for the 5m candle"},
    ]
    return {"score": score, "core_score": core_score, "headline_score": headline_score,
            "bias": bias, "verdict": verdict, "tier": tier, "buffer": buffer,
            "buffer_reason": buffer_reason, "blocked_reason": blocked_reason,
            "summary": summary,
            "pairs": _spike_rows(assets, bias_dir, mult, score=score, max_score=100)}

@app.post("/api/decode-ppi")
def decode_ppi(d: DecodePPIReq, user: str = Depends(current_user)):
    check_numbers(d)
    head_diff = round(d.headline_actual - d.headline_forecast, 2)
    core_diff = round(d.core_actual - d.core_forecast, 2)

    if head_diff >= 0.2 and core_diff <= 0.0:
        verdict = "PPI FALSE SPIKE / TRADE-MARGIN TRAP (HEADLINE HOT, CORE NOT)"
        plan = ("Headline beat without a matching core beat usually means energy or volatile trade margins, not broad pricing pressure. "
                "XAU/USD (Gold): fade the initial drop and look to BUY after the 5-minute candle closes. "
                "USD/JPY: do not chase the first spike higher; wait for a pullback and a clear hold. "
                "EUR/USD: expect the first dip to retrace; BUY only after the 5m close back above the pre-news level.")
    elif head_diff <= -0.2 and core_diff >= 0.1:
        verdict = "PPI MARGIN-DRIVEN HEADLINE MISS TRAP (CORE FIRM)"
        plan = ("Headline missed but core stayed firm, so the weakness is probably volatile margins or energy. "
                "XAU/USD (Gold): fade the initial rally and look to SELL a failed 5-minute breakout. "
                "USD/JPY: the first drop is often bought back; wait for a 5m close back above the pre-news level before buying. "
                "EUR/USD: treat the first push higher as suspect and SELL a failed breakout.")
    elif core_diff >= 0.1 and head_diff >= 0:
        verdict = "HOT CORE & HEADLINE PPI — LEAN USD BULLISH / GOLD BEARISH"
        plan = ("Both measures beat, so the move has support. "
                "XAU/USD (Gold): SELL the first 5-minute pullback. "
                "USD/JPY: BUY the first 5-minute pullback while 2Y yields hold their rise. "
                "EUR/USD: SELL the first 5-minute pullback. PPI usually moves price less than CPI, so keep size modest.")
    elif core_diff <= -0.1 and head_diff <= 0:
        verdict = "COOL CORE & HEADLINE PPI — LEAN USD BEARISH / GOLD BULLISH"
        plan = ("Both measures missed. "
                "XAU/USD (Gold): BUY the first 5-minute pullback once the spread has settled. "
                "USD/JPY: SELL the first 5-minute pullback. "
                "EUR/USD: BUY the first 5-minute pullback. Keep size modest because PPI reactions often fade.")
    else:
        verdict = "INLINE / MIXED PPI PRINT — STAND ASIDE"
        plan = ("Headline and core offset each other or matched forecasts. "
                "XAU/USD (Gold), USD/JPY and EUR/USD: expect two-way wicks with no clean trend, so skip it and keep capital for the next release.")
    return {"verdict": verdict, "plan": plan}

# ---------------------------------------------------------------------------
# FOMC pre-meeting gauge + instant statement / chair press-conference decoder
# ---------------------------------------------------------------------------
FOMC_MOVES = ("CUT_25", "HOLD", "HIKE_25")
FOMC_NFP = ("STRONG", "INLINE", "WEAK")
FOMC_RATE = ("MORE_HAWKISH", "INLINE", "MORE_DOVISH")
FOMC_DOTS = ("HAWKISH_SHIFT", "UNCHANGED", "DOVISH_SHIFT")
FOMC_VOTES = ("UNANIMOUS", "HAWKISH_DISSENT", "DOVISH_DISSENT")
FOMC_CUES = ("PENDING", "PUSHBACK_ON_CUTS", "DATA_DEPENDENT", "OPEN_TO_EASING")

class FOMCPreInput(BaseModel):
    user_email: str
    fedwatch_prob_pct: float = 82.0
    expected_move: str = "HOLD"
    us2y_yield_5d_bps: float = 8.0
    recent_core_cpi_surprise: float = 0.1
    nfp_recent_edge: str = "STRONG"

class DecodeFOMCReq(BaseModel):
    rate_surprise: str
    dot_plot_tone: str
    vote_split: str
    chair_presser_cue: str

def _one_of(name: str, value: str, allowed):
    if value not in allowed:
        raise HTTPException(status_code=422, detail=f"'{name}' must be one of: {', '.join(allowed)}.")

@app.post("/api/predict-fomc")
def predict_fomc(data: FOMCPreInput, user: str = Depends(require_admin)):
    check_numbers(data)
    _one_of("expected_move", data.expected_move, FOMC_MOVES)
    _one_of("nfp_recent_edge", data.nfp_recent_edge, FOMC_NFP)
    if not 0.0 <= data.fedwatch_prob_pct <= 100.0:
        raise HTTPException(status_code=422, detail="'fedwatch_prob_pct' must be between 0 and 100.")
    increment_usage(user)
    clamp = lambda v: max(-1.0, min(1.0, v))

    # Hawkish pressure score: positive = data and rates are leaning hawkish, negative = dovish
    sig_yield = clamp(data.us2y_yield_5d_bps / 15.0)
    sig_cpi = clamp(data.recent_core_cpi_surprise / 0.1)
    sig_nfp = {"STRONG": 1.0, "INLINE": 0.0, "WEAK": -1.0}[data.nfp_recent_edge]
    score = round((sig_yield * 40) + (sig_cpi * 35) + (sig_nfp * 25), 1)

    gate = 30.0
    crowded = data.fedwatch_prob_pct >= 85.0
    if data.fedwatch_prob_pct >= 85.0:
        reversal_risk = "ELEVATED"
    elif data.fedwatch_prob_pct >= 70.0:
        reversal_risk = "MODERATE"
    else:
        reversal_risk = "LOW"

    move_text = {"CUT_25": "a 25 bp cut", "HOLD": "a hold", "HIKE_25": "a 25 bp hike"}[data.expected_move]
    if score >= gate:
        bias, bias_dir, mult = "HAWKISH", 1, (1.25 if score >= 55 else 0.95)
        verdict = "HAWKISH LEAN (USD BULLISH / GOLD BEARISH)"
        summary = (f"Market prices {move_text} at {data.fedwatch_prob_pct:g}%, but 2Y yields, core CPI and payrolls lean hawkish "
                   f"(score {score:+.1f} vs ±{gate:g}). Risk is a hawkish Dot Plot / Statement tone.")
    elif score <= -gate:
        bias, bias_dir, mult = "DOVISH", -1, (1.25 if score <= -55 else 0.95)
        verdict = "DOVISH LEAN (USD BEARISH / GOLD BULLISH)"
        summary = (f"Market prices {move_text} at {data.fedwatch_prob_pct:g}%, but 2Y yields, core CPI and payrolls lean dovish "
                   f"(score {score:+.1f} vs ±{gate:g}). Risk is a dovish Dot Plot / Statement tone.")
    else:
        bias, bias_dir, mult = "NEUTRAL", 0, 0.5
        verdict = "NO-TRADE / INLINE HOLD"
        summary = (f"Score {score:+.1f} is inside the ±{gate:g} gate. Data do not lean against the priced {move_text}; "
                   "wait for the 2:00 PM ET statement before trading.")

    tier = verdict
    if crowded:
        tier = "CROWDED CONSENSUS (BUY RUMOR / SELL FACT RISK) — " + verdict
        summary += (f" FedWatch is at {data.fedwatch_prob_pct:g}% (85%+ is crowded): even an in-line decision can see the first spike fade, "
                    "so do not chase the 2:00 PM move.")

    assets = [
        {"pair": "XAU/USD (Gold)", "base": 260, "inv": True,  "note": "Two-stage spike: 2:00 PM ET Statement + 2:30 PM ET Chair Warsh Presser"},
        {"pair": "USD/JPY",        "base": 110, "inv": False, "note": "Moves with 2Y yields; the presser can reverse the statement move"},
        {"pair": "EUR/USD",        "base": 90,  "inv": True,  "note": "Wait for the 5m close after the statement before entering", "measured": MEASURED_15M[("US_FOMC", "EUR/USD")]},
        {"pair": "NAS100",         "base": 185, "inv": True,  "note": "Rate-sensitive; hawkish surprises pressure tech equities"},
    ]
    return {"score": score, "bias": bias, "verdict": verdict, "tier": tier, "gate": gate,
            "crowded": crowded, "reversal_risk": reversal_risk, "summary": summary,
            "pairs": _spike_rows(
                assets, bias_dir, mult, neutral_label="NO-TRADE / INLINE HOLD", score=score, max_score=100
            )}

@app.post("/api/decode-fomc")
def decode_fomc(d: DecodeFOMCReq, user: str = Depends(current_user)):
    _one_of("rate_surprise", d.rate_surprise, FOMC_RATE)
    _one_of("dot_plot_tone", d.dot_plot_tone, FOMC_DOTS)
    _one_of("vote_split", d.vote_split, FOMC_VOTES)
    _one_of("chair_presser_cue", d.chair_presser_cue, FOMC_CUES)

    # +1 = hawkish pillar, -1 = dovish pillar (a hawkish dissent means someone wanted tighter policy)
    statement = (
        {"MORE_HAWKISH": 1, "INLINE": 0, "MORE_DOVISH": -1}[d.rate_surprise]
        + {"HAWKISH_SHIFT": 1, "UNCHANGED": 0, "DOVISH_SHIFT": -1}[d.dot_plot_tone]
        + {"HAWKISH_DISSENT": 1, "UNANIMOUS": 0, "DOVISH_DISSENT": -1}[d.vote_split]
    )
    pending = d.chair_presser_cue == "PENDING"
    presser = {"PUSHBACK_ON_CUTS": 1, "DATA_DEPENDENT": 0, "OPEN_TO_EASING": -1, "PENDING": 0}[d.chair_presser_cue]
    total = statement + presser
    suffix = " (PROVISIONAL — WAIT FOR THE 2:30 PM PRESSER)" if pending else ""

    reversal = (not pending) and ((statement >= 2 and presser == -1) or (statement <= -2 and presser == 1))
    if reversal:
        verdict = "CHAIR PRESSER REVERSAL TRAP (FADE THE 2:00 PM SPIKE)"
        if statement > 0:
            plan = ("The statement read hawkish but the Chair sounded open to easing, so the 2:00 PM USD spike is likely to unwind. "
                    "XAU/USD (Gold): BUY the reversal once price reclaims the pre-statement level on a 5m close. "
                    "USD/JPY: SELL a failed breakout back through the pre-statement level. "
                    "EUR/USD: BUY after price reclaims the pre-statement level on a 5m close.")
        else:
            plan = ("The statement read dovish but the Chair pushed back on cuts, so the 2:00 PM USD sell-off is likely to unwind. "
                    "XAU/USD (Gold): SELL a failed rally back through the pre-statement level. "
                    "USD/JPY: BUY after price reclaims the pre-statement level on a 5m close. "
                    "EUR/USD: SELL a failed breakout back through the pre-statement level.")
    elif (pending and statement >= 2) or (not pending and total >= 2):
        verdict = "CLEAN HAWKISH BREAKOUT" + suffix
        plan = ("The pillars agree on a hawkish read. "
                "XAU/USD (Gold): SELL the first 5-minute pullback after the spike. "
                "USD/JPY: BUY the first 5-minute pullback while 2Y yields hold higher. "
                "EUR/USD: SELL the first 5-minute pullback. "
                + ("Do not size up until the Chair confirms at 2:30 PM." if pending else "Trend can run into the New York close; trail stops under the pullback low."))
    elif (pending and statement <= -2) or (not pending and total <= -2):
        verdict = "CLEAN DOVISH RALLY" + suffix
        plan = ("The pillars agree on a dovish read. "
                "XAU/USD (Gold): BUY the first 5-minute pullback after the spike. "
                "USD/JPY: SELL the first 5-minute pullback as 2Y yields slip. "
                "EUR/USD: BUY the first 5-minute pullback. "
                + ("Do not size up until the Chair confirms at 2:30 PM." if pending else "Trail stops under the pullback low."))
    else:
        verdict = "CHOPPY / UNCHANGED HOLD" + suffix
        plan = ("The pillars offset or add nothing new. "
                "XAU/USD (Gold), USD/JPY and EUR/USD: expect two-way wicks and fakeouts between 2:00 and 3:00 PM ET. "
                "Stand aside, or only trade a clear 5m break with the Chair's tone behind it.")
    return {"verdict": verdict, "plan": plan, "statement_score": statement, "presser_score": presser, "total": total}

# ---------------------------------------------------------------------------
# Research Desk: the admin publishes official forecasts, clients read them
# (stored in the site_settings table as signal_nfp / signal_cpi / signal_ppi / signal_fomc)
# ---------------------------------------------------------------------------
SIGNAL_MODULES = ("NFP", "CPI", "PPI", "FOMC")
MAX_SIGNAL_CHARS = 60_000
# Clients never receive the raw proxy inputs, except values the post-release decoder needs.
PUBLIC_INPUT_KEYS = {"NFP": ("consensus_nfp",)}

class PublishSignalReq(BaseModel):
    module: str
    inputs: dict
    result: dict
    updated_at: str = ""

def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

@app.post("/api/admin/publish-signal")
def publish_signal(req: PublishSignalReq, admin: str = Depends(require_admin)):
    module = req.module.strip().upper()
    if module not in SIGNAL_MODULES:
        raise HTTPException(status_code=422, detail="'module' must be one of: NFP, CPI, PPI, FOMC.")
    result = req.result
    pairs = result.get("pairs")
    if not ({"bias", "score", "summary"} <= set(result) and isinstance(pairs, list)
            and all(isinstance(p, dict) for p in pairs)):
        raise HTTPException(status_code=422, detail="'result' is not a valid forecast. Calculate it first, then publish.")
    inputs = {k: v for k, v in req.inputs.items() if k != "user_email"}
    # The server stamps the time, so the "Updated" label clients see cannot be wrong or back-dated.
    payload = {"module": module, "inputs": inputs, "result": result, "updated_at": _utc_iso()}
    text = json.dumps(payload, separators=(",", ":"))
    if len(text) > MAX_SIGNAL_CHARS:
        raise HTTPException(status_code=413, detail="That forecast is too large to publish.")

    conn = get_db_conn()
    cur = conn.cursor()
    try:
        if is_pg(conn):
            cur.execute(
                "INSERT INTO site_settings (setting_key, setting_value) VALUES (%s, %s) "
                "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value",
                (f"signal_{module.lower()}", text)
            )
        else:
            cur.execute(
                "INSERT OR REPLACE INTO site_settings (setting_key, setting_value) VALUES (?, ?)",
                (f"signal_{module.lower()}", text)
            )
        conn.commit()
    except Exception as e:
        conn.rollback()
        log.exception("Publishing signal failed")
        raise HTTPException(status_code=500, detail=f"Could not publish the signal: {_first_line(e)}")
    finally:
        cur.close()
        conn.close()
    log.info("Desk signal published: %s", module)
    return {"status": "ok", "module": module, "updated_at": payload["updated_at"], "storage": DB_STATUS_MSG}

@app.get("/api/signals")
def get_signals(response: Response, user: str = Depends(current_user)):
    response.headers["Cache-Control"] = "no-store"
    is_admin = user == ADMIN_EMAIL
    keys = [f"signal_{m.lower()}" for m in SIGNAL_MODULES]
    conn = get_db_conn()
    ph = ph_for(conn)
    cur = conn.cursor()
    try:
        cur.execute(
            f"SELECT setting_key, setting_value FROM site_settings WHERE setting_key IN ({', '.join([ph] * len(keys))})",
            tuple(keys)
        )
        rows = cur.fetchall()
    finally:
        cur.close()
        conn.close()
    stored = {}
    for row in rows:
        try:
            stored[row["setting_key"]] = json.loads(row["setting_value"])
        except Exception:
            continue
    signals = {}
    for module in SIGNAL_MODULES:
        item = stored.get(f"signal_{module.lower()}")
        if not item:
            signals[module] = None
            continue
        inputs = item.get("inputs") or {}
        if not is_admin:
            inputs = {k: inputs[k] for k in PUBLIC_INPUT_KEYS.get(module, ()) if k in inputs}
        signals[module] = {"module": module, "result": item.get("result"),
                           "updated_at": item.get("updated_at"), "inputs": inputs}
    return {"signals": signals}

# ---------------------------------------------------------------------------
# GBP V2 + EUR V2 predictors and post-release decoders
# ---------------------------------------------------------------------------
def _clamp(v):
    return max(-1.0, min(1.0, v))

def _gate_verdict(score, buffer, reason, subject, bull_text, bear_text):
    """Shared V2 guardrail. Returns (bias, bias_dir, mult, verdict, tier, summary)."""
    if abs(score) < buffer:
        verdict = "NO-TRADE / LOW EDGE"
        return ("NEUTRAL", 0, 0.55, verdict,
                f"NO-TRADE / LOW EDGE (±{buffer:g} gate: {reason})",
                f"Score {score:+.1f} is inside the ±{buffer:g} gate ({reason}). Skip the {subject} spike and wait for the print.")
    strong = abs(score) >= buffer + 20
    mult = 1.2 if strong else 0.9
    prefix = "TIER 1 " if strong else "TIER 2 "
    if score > 0:
        verdict = bull_text
        return ("HOTTER", 1, mult, verdict, prefix + verdict,
                f"{subject} proxies lean above consensus (score {score:+.1f} vs ±{buffer:g} gate; {reason}). {bull_text}.")
    verdict = bear_text
    return ("COOLER", -1, mult, verdict, prefix + verdict,
            f"{subject} proxies lean below consensus (score {score:+.1f} vs ±{buffer:g} gate; {reason}). {bear_text}.")

def _v2_payload(score, buffer, reason, bias, verdict, tier, summary, assets, bias_dir, mult, extra=None):
    out = {"score": score, "bias": bias, "verdict": verdict, "tier": tier,
           "confidence": min(85, round(50 + abs(score) * 0.44)),
           "buffer": buffer, "buffer_reason": reason, "summary": summary,
           "pairs": _spike_rows(
               assets, bias_dir, mult, "NO-TRADE / LOW EDGE", score=score, max_score=100
           )}
    if extra:
        out.update(extra)
    return out

# ----- GBP -----
class GBP_CPIInput(BaseModel):
    user_email: str
    uk_cpi_consensus: float = 2.4
    uk_srv_pmi_prices: float = 57.5
    uk_srv_pmi_prices_prev: float = 56.0
    brc_shop_price_yoy: float = 1.8
    brc_shop_price_prev: float = 1.5
    uk_input_ppi_mom: float = 0.3
    kantar_grocery_yoy: float = 2.6
    kantar_grocery_prev: float = 2.3
    uk_gas_petrol_pct: float = 3.5
    rec_starting_salaries: float = 53.0
    is_ofgem_reset_month: bool = False

class GBP_JobsInput(BaseModel):
    user_email: str
    boe_dmp_wage_exp: float = 4.2
    rec_starting_salaries: float = 53.5
    rec_starting_salaries_prev: float = 52.0
    rec_placements_idx: float = 48.5
    rec_placements_prev: float = 47.0
    uk_pmi_emp: float = 50.8
    uk_pmi_emp_prev: float = 49.9
    hmrc_paye_change_k: float = 15.0
    adzuna_job_ads_pct: float = 1.2

class DecodeGBPReq(BaseModel):
    event_type: str
    headline_forecast: float
    headline_actual: float
    core_or_wages_forecast: float
    core_or_wages_actual: float

@app.post("/api/predict-gbp-cpi")
def predict_gbp_cpi(data: GBP_CPIInput, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    sig_srv = _clamp(((data.uk_srv_pmi_prices - data.uk_srv_pmi_prices_prev) + ((data.uk_srv_pmi_prices - 55.0) * 0.3)) / 4.0)
    sig_brc = _clamp(((data.brc_shop_price_yoy - data.brc_shop_price_prev) + ((data.brc_shop_price_yoy - 1.5) * 0.5)) / 1.5)
    sig_ppi = _clamp((data.uk_input_ppi_mom - 0.1) / 0.5)
    sig_kan = _clamp(((data.kantar_grocery_yoy - data.kantar_grocery_prev) + ((data.kantar_grocery_yoy - 2.5) * 0.5)) / 1.5)
    sig_gas = _clamp(data.uk_gas_petrol_pct / 8.0)
    sig_sal = _clamp((data.rec_starting_salaries - 50.0) / 5.0)

    score = round((sig_srv * 30) + (sig_brc * 25) + (sig_ppi * 20) + (sig_kan * 10) + (sig_gas * 8) + (sig_sal * 7), 1)
    buffer = 35.0 if data.is_ofgem_reset_month else 25.0
    reason = "Ofgem energy-cap reset month" if data.is_ofgem_reset_month else "standard gate"
    bias, bias_dir, mult, verdict, tier, summary = _gate_verdict(
        score, buffer, reason, "UK CPI",
        "HOTTER UK CPI (GBP BULLISH): lean GBP up on BoE services-inflation repricing",
        "COOLER UK CPI (GBP BEARISH): lean GBP down as BoE cut pricing builds")
    assets = [
        {"pair": "GBP/JPY", "base": 135, "inv": False, "note": "Highest-beta GBP cross; let the first 2 minutes of spread settle"},
        {"pair": "GBP/USD", "base": 95,  "inv": False, "note": "Cleanest read of BoE rate-path repricing; wait for the 5m candle"},
        {"pair": "EUR/GBP", "base": 55,  "inv": True,  "note": "Inverse leg: a hot UK print pushes EUR/GBP lower; thin liquidity, wide spreads"},
    ]
    return _v2_payload(score, buffer, reason, bias, verdict, tier, summary, assets, bias_dir, mult)

@app.post("/api/predict-gbp-jobs")
def predict_gbp_jobs(data: GBP_JobsInput, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    sig_dmp = _clamp((data.boe_dmp_wage_exp - 4.0) / 1.0)
    sig_sal = _clamp(((data.rec_starting_salaries - data.rec_starting_salaries_prev) + ((data.rec_starting_salaries - 50.0) * 0.5)) / 3.0)
    plc_delta = data.rec_placements_idx - data.rec_placements_prev
    sig_plc = _clamp((plc_delta + ((data.rec_placements_idx - 50.0) * 0.5)) / 3.0)
    sig_pmi = _clamp(((data.uk_pmi_emp - data.uk_pmi_emp_prev) + ((data.uk_pmi_emp - 50.0) * 0.5)) / 2.5)
    sig_paye = _clamp(data.hmrc_paye_change_k / 50.0)
    sig_adz = _clamp(data.adzuna_job_ads_pct / 3.0)

    score = round((sig_dmp * 20) + (sig_sal * 15) + (sig_plc * 25) + (sig_pmi * 20) + (sig_paye * 12) + (sig_adz * 8), 1)

    # V2 guardrail: LFS divergence filter (HMRC PAYE vs REC placements pointing opposite ways)
    lfs_divergence = (data.hmrc_paye_change_k * plc_delta) < 0
    buffer = 32.0 if lfs_divergence else 25.0
    reason = "LFS divergence: HMRC PAYE and REC placements disagree" if lfs_divergence else "standard gate"
    bias, bias_dir, mult, verdict, tier, summary = _gate_verdict(
        score, buffer, reason, "UK labour-market",
        "HAWKISH WAGE-LED JOBS (GBP BULLISH): lean GBP up",
        "SOFT WAGE-LED JOBS (GBP BEARISH): lean GBP down")
    assets = [
        {"pair": "GBP/JPY", "base": 110, "inv": False, "note": "Wage prints move BoE pricing; wait for the first 5m candle", "measured": MEASURED_15M[("UK_JOBS", "GBP/JPY")]},
        {"pair": "GBP/USD", "base": 75,  "inv": False, "note": "Follows UK 2Y gilt repricing after the print", "measured": MEASURED_15M[("UK_JOBS", "GBP/USD")]},
        {"pair": "EUR/GBP", "base": 45,  "inv": True,  "note": "Inverse leg; low liquidity around the 7:00 UK release"},
    ]
    return _v2_payload(score, buffer, reason, bias, verdict, tier, summary, assets, bias_dir, mult,
                       {"lfs_divergence": lfs_divergence})

# ---------------------------------------------------------------------------
# UK Jobs v3 (pre-news spike predictor): the formula exactly as specified.
# The browser runs the same maths for instant feedback; this copy is the one that gets published.
# ---------------------------------------------------------------------------
V3_WEIGHTS = {"dmp": 0.20, "sal": 0.15, "perm": 0.25, "pmi": 0.20, "paye": 0.12, "adzuna": 0.08}
V3_LABELS = {
    "dmp":    "BoE DMP wage expectations",
    "sal":    "REC starting salaries",
    "perm":   "REC permanent placements",
    "pmi":    "UK PMI employment",
    "paye":   "HMRC PAYE payrolls change",
    "adzuna": "Adzuna job ads",
}

class GBP_JobsV3Input(BaseModel):
    user_email: str = ""
    dmp_curr: float = 4.2
    dmp_prev: float = 4.2
    rec_sal_curr: float = 53.5
    rec_sal_prev: float = 52.0
    rec_perm_curr: float = 48.5
    rec_perm_prev: float = 47.0
    pmi_curr: float = 50.8
    pmi_prev: float = 49.9
    paye_k: float = 15.0
    adzuna_pct: float = 1.2

def _v3c(v: float) -> float:
    return max(-100.0, min(100.0, v))

def _v3_engine(d) -> dict:
    # 1. normalise each indicator to -100..+100
    perm_delta = d.rec_perm_curr - d.rec_perm_prev
    perm_mom = perm_delta * (10 if abs(perm_delta) >= 3.0 else 5)
    s = {
        "dmp":    _v3c((d.dmp_curr - 3.5) * 40 + (d.dmp_curr - d.dmp_prev) * 20),
        "sal":    _v3c((d.rec_sal_curr - 50) * 10 + (d.rec_sal_curr - d.rec_sal_prev) * 5),
        "perm":   _v3c((d.rec_perm_curr - 50) * 10 + perm_mom),
        "pmi":    _v3c((d.pmi_curr - 50) * 15 + (d.pmi_curr - d.pmi_prev) * 10),
        "paye":   _v3c((d.paye_k / 30.0) * 100),
        "adzuna": _v3c((d.adzuna_pct / 5.0) * 100),
    }
    # 2. weighted composite
    composite = sum(s[k] * V3_WEIGHTS[k] for k in s)
    pos_count = sum(1 for k in s if s[k] > 0)
    neg_count = sum(1 for k in s if s[k] < 0)

    # 3. gate, first matching rule wins
    wage_override = d.dmp_curr >= 5.0 and d.rec_sal_curr >= 57.0 and composite > 0
    divergence = (d.paye_k > 0 and d.rec_perm_curr < 50) or (d.paye_k < 0 and d.rec_perm_curr > 50)
    vol_confirmed = (d.paye_k <= -20 and d.rec_perm_curr <= 48) or (d.paye_k >= 20 and d.rec_perm_curr >= 52)
    unanimous = pos_count >= 5 or neg_count >= 5
    if wage_override:
        gate, rule = 22.0, "Wage Override (±22)"
    elif divergence:
        gate, rule = 32.0, "LFS Divergence Filter (±32)"
    elif vol_confirmed or unanimous:
        gate, rule = 20.0, "Confirmed Breadth/Volume (±20)"
    else:
        gate, rule = 25.0, "Standard Baseline Gate (±25)"

    # 4. verdict
    if composite >= gate:
        verdict, vcode, bias, bias_dir = "UPSIDE SPIKE", "UPSIDE", "HOTTER", 1
        summary = f"Composite {composite:+.2f} is above the +{gate:g} gate ({rule}). Lean GBP up once the print confirms."
    elif composite <= -gate:
        verdict, vcode, bias, bias_dir = "DOWNSIDE SPIKE", "DOWNSIDE", "COOLER", -1
        summary = f"Composite {composite:+.2f} is below the -{gate:g} gate ({rule}). Lean GBP down once the print confirms."
    else:
        verdict, vcode, bias, bias_dir = "NO TRADE", "NO_TRADE", "NEUTRAL", 0
        summary = f"Composite {composite:+.2f} is inside the ±{gate:g} gate ({rule}). No pre-news edge: stand aside and let the print decide."

    mult = 0.55 if bias_dir == 0 else (1.2 if abs(composite) >= gate + 20 else 0.9)
    assets = [
        {"pair": "GBP/JPY", "base": 110, "inv": False, "note": "Wage prints move BoE pricing; let the first 5m candle settle", "measured": MEASURED_15M[("UK_JOBS", "GBP/JPY")]},
        {"pair": "GBP/USD", "base": 75,  "inv": False, "note": "Follows UK 2Y gilt repricing after the print", "measured": MEASURED_15M[("UK_JOBS", "GBP/USD")]},
        {"pair": "EUR/GBP", "base": 45,  "inv": True,  "note": "Inverse leg; thin liquidity around the 07:00 UK release"},
    ]
    return {
        "model": "UK Jobs v3", "composite": round(composite, 2), "gate": gate, "gate_rule": rule,
        "verdict": verdict, "verdict_code": vcode, "pos_count": pos_count, "neg_count": neg_count,
        "breakdown": [{"key": k, "label": V3_LABELS[k], "score": round(s[k], 2), "weight": V3_WEIGHTS[k],
                       "contribution": round(s[k] * V3_WEIGHTS[k], 4)} for k in V3_WEIGHTS],
        "pairs": _spike_rows(
            assets, bias_dir, mult, "NO-TRADE / LOW EDGE", score=round(composite, 1), max_score=100
        ),
        # same shape as the other modules, so publishing to clients and the ledger work unchanged
        "bias": bias, "tier": rule, "score": round(composite, 1), "buffer": gate,
        "confidence": min(85, round(50 + abs(composite) * 0.44)), "summary": summary,
        "inputs": d.model_dump() if hasattr(d, "model_dump") else d.dict(),
    }

@app.post("/api/predict-gbp-jobs-v3")
def predict_gbp_jobs_v3(data: GBP_JobsV3Input, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    return _v3_engine(data)

# ----- shared divergence classifier for the decoders -----
def _classify(h, c, thr):
    """h / c are signed so that positive = bullish for the currency. Headline = h, Core/Services/Wages = c."""
    if h <= -thr and c >= thr:
        return "TRAP_BULL"
    if h >= thr and c <= -thr:
        return "TRAP_BEAR"
    if c >= thr and h >= 0:
        return "CLEAN_BULL"
    if c <= -thr and h <= 0:
        return "CLEAN_BEAR"
    return "FLAT"

# From the MT5 price study (Aug 2023 to Nov 2026, 40 UK labour releases): the first-minute move was still pointing the same
# way 15 minutes later in 33 releases on GBP/USD and 26 on GBP/JPY, so fading it is the minority outcome.
UK_JOBS_TRAP_CAUTION = ("CAUTION: over the last 40 UK jobs releases the first-minute move was still pointing the same way "
                        "15 minutes later in 33 releases on GBP/USD and 26 on GBP/JPY, so fading it is the minority outcome. "
                        "This is a possible trap, not a confirmed one. ")

GBP_DECODER_TEXT = {
    "UK_CPI": {
        "TRAP_BULL": ("UK SERVICES CPI DIVERGENCE TRAP (HEADLINE MISS, SERVICES BEAT)",
            "Headline CPI missed but Services CPI, the BoE's focus, beat. The first dip is a trap. "
            "GBP/USD: fade the initial dip and BUY once a 5-minute candle closes back above the pre-news level. "
            "GBP/JPY: same plan, BUY the failed breakdown. EUR/GBP: SELL a failed push higher."),
        "TRAP_BEAR": ("UK FALSE SPIKE TRAP (HEADLINE HOT, SERVICES COOL)",
            "Headline beat but Services CPI missed, so the BoE is unlikely to turn hawkish. "
            "GBP/USD and GBP/JPY: fade the initial rally and SELL a failed 5-minute breakout. EUR/GBP: BUY the first dip."),
        "CLEAN_BULL": ("HOT SERVICES & HEADLINE CPI — GBP BULLISH",
            "Sticky services inflation cuts BoE easing hopes. BUY GBP/USD and GBP/JPY on the first 5-minute pullback; SELL EUR/GBP on bounces."),
        "CLEAN_BEAR": ("COOL SERVICES & HEADLINE CPI — GBP BEARISH",
            "Disinflation confirmed in services. SELL GBP/USD and GBP/JPY on the first 5-minute pullback; BUY EUR/GBP on dips."),
        "FLAT": ("INLINE / MIXED UK CPI — STAND ASIDE",
            "Headline and services offset or matched consensus. Expect two-way wicks in GBP/USD and GBP/JPY; skip it and keep capital for the next release."),
    },
    "UK_JOBS": {
        "TRAP_BULL": ("UK WAGE DIVERGENCE TRAP (JOBS MISS, WAGES BEAT)",
            "Headline labour data was weak but 3M YoY wage growth beat, which is what the BoE watches. "
            + UK_JOBS_TRAP_CAUTION +
            "Do not buy the dip on the headline alone. Only if a 5-minute candle closes back above the pre-news level: "
            "GBP/USD and GBP/JPY: BUY the reversal with a tight stop below the low of the dip; EUR/GBP: SELL a failed push higher. "
            "If price does not reclaim that level, stand aside."),
        "TRAP_BEAR": ("UK STRONG-HEADLINE / WEAK-WAGE TRAP",
            "Headline labour data beat but wage growth missed, so BoE hawkishness is not supported. "
            + UK_JOBS_TRAP_CAUTION +
            "Do not sell the rally on the headline alone. Only if a 5-minute candle closes back below the pre-news level: "
            "GBP/USD and GBP/JPY: SELL the reversal with a tight stop above the high of the spike; EUR/GBP: BUY the first dip. "
            "If price does not lose that level, stand aside."),
        "CLEAN_BULL": ("STRONG JOBS & WAGES — GBP BULLISH",
            "Labour market and wages both firm. BUY GBP/USD and GBP/JPY on the first 5-minute pullback; SELL EUR/GBP on bounces."),
        "CLEAN_BEAR": ("WEAK JOBS & WAGES — GBP BEARISH",
            "Labour market and wages both soft. SELL GBP/USD and GBP/JPY on the first 5-minute pullback; BUY EUR/GBP on dips."),
        "FLAT": ("INLINE / MIXED UK JOBS PRINT — STAND ASIDE",
            "Headline and wages offset or matched consensus. Skip GBP pairs and wait for the next release."),
    },
}

@app.post("/api/decode-gbp")
def decode_gbp(d: DecodeGBPReq, user: str = Depends(current_user)):
    check_numbers(d)
    ev = d.event_type.strip().upper()
    if ev not in GBP_DECODER_TEXT:
        raise HTTPException(status_code=422, detail="'event_type' must be UK_CPI or UK_JOBS.")
    head_diff = round(d.headline_actual - d.headline_forecast, 2)
    core_diff = round(d.core_or_wages_actual - d.core_or_wages_forecast, 2)
    # For UK_JOBS the headline is the unemployment rate, where a HIGHER number is weaker for GBP.
    h = -head_diff if ev == "UK_JOBS" else head_diff
    scenario = _classify(h, core_diff, 0.1)
    verdict, plan = GBP_DECODER_TEXT[ev][scenario]
    return {"verdict": verdict, "plan": plan}

# ----- EUR -----
class EUR_CPIInput(BaseModel):
    user_email: str
    eur_cpi_mode: str = "YoY"                 # "YoY" or "MoM"
    eur_cpi_consensus: float = 2.1
    germany_hicp: float = 2.3
    france_hicp: float = 2.1
    italy_hicp: float = 1.9
    spain_hicp: float = 2.5
    netherlands_hicp: Optional[float] = None  # optional, leave blank if not released
    belgium_hicp: Optional[float] = None      # optional, leave blank if not released
    hcob_srv_prices: float = 55.2             # HCOB flash services output prices index, this month
    hcob_srv_prices_prev: float = 54.0        # same index, previous month
    ttf_gas_brent_pct: float = 4.0            # TTF gas / Brent monthly % change (Auto-Fetch fills this)

class EUR_PMIInput(BaseModel):
    user_email: str
    eur_comp_pmi_consensus: float = 50.5
    german_flash_pmi: float = 51.4
    french_flash_pmi: float = 50.8
    zew_sentix_change: float = 3.5
    eur_new_orders_subidx: float = 51.0

class DecodeEURReq(BaseModel):
    event_type: str
    headline_forecast: float
    headline_actual: float
    core_or_services_forecast: float
    core_or_services_actual: float

def _half_up(x, digits):
    f = 10 ** digits
    return math.floor(x * f + 0.5) / f

@app.post("/api/predict-eur-cpi")
def predict_eur_cpi(data: EUR_CPIInput, user: str = Depends(require_admin)):
    """Eurozone Flash CPI Proxy v3: dynamic-weight nowcast from national HICP flashes with a strict DO NOT TRADE gate."""
    check_numbers(data)
    mode = data.eur_cpi_mode.strip().upper().replace("-", "")
    if mode not in ("YOY", "MOM"):
        raise HTTPException(status_code=422, detail="'eur_cpi_mode' must be YoY or MoM.")
    increment_usage(user)
    # lead indicator is derived: services output prices and gas both up = +0.05, both down = -0.05, otherwise 0
    srv_change = data.hcob_srv_prices - data.hcob_srv_prices_prev
    gas_change = data.ttf_gas_brent_pct
    if srv_change > 0 and gas_change > 0:
        lead, lead_label = 0.05, "BULLISH (+0.05%)"
    elif srv_change < 0 and gas_change < 0:
        lead, lead_label = -0.05, "BEARISH (-0.05%)"
    else:
        lead, lead_label = 0.0, "NEUTRAL (0.00%)"

    de, fr, it, es = data.germany_hicp, data.france_hicp, data.italy_hicp, data.spain_hicp
    nl, be = data.netherlands_hicp, data.belgium_hicp
    consensus = data.eur_cpi_consensus

    weighted_sum = (0.278 * de) + (0.203 * fr) + (0.168 * it) + (0.111 * es)
    total_weight = 0.760
    if nl is not None:
        weighted_sum += 0.057 * nl
        total_weight += 0.057
    if be is not None:
        weighted_sum += 0.038 * be
        total_weight += 0.038

    scaled = weighted_sum / total_weight
    spread = 0.08 if mode == "YOY" else 0.015
    predicted = scaled + spread + lead
    rounded = _half_up(predicted, 1)
    delta = predicted - consensus
    coverage = _half_up(total_weight * 100, 1)

    # --- safety gate (a tiny epsilon keeps float noise from flipping a threshold) ---
    EPS = 1e-9
    flag_a = abs(delta) < 0.12 - EPS
    # normalised so negative MoM prints land in the same 0-9 bucket as positive ones
    hundredths = int(_half_up(((predicted * 100) % 10 + 10) % 10, 0))
    flag_b = total_weight < 0.85 - EPS and hundredths in (4, 5, 6) and abs(delta) < 0.15 - EPS
    de_gap, fr_gap = de - consensus, fr - consensus
    flag_c = ((de_gap >= 0.10 - EPS and fr_gap <= -0.10 + EPS) or (de_gap <= -0.10 + EPS and fr_gap >= 0.10 - EPS))

    reasons = []
    if flag_a:
        reasons.append("Spread < 0.12% noise threshold")
    if flag_b:
        reasons.append("Rounding cliff danger zone")
    if flag_c:
        reasons.append("DE/FR core divergence")

    edge_txt = f"{delta:+.2f}%"
    if reasons:
        signal, bias, bias_dir, mult = "DO NOT TRADE (UNSURE)", "NEUTRAL", 0, 0.55
        note = f"Trade blocked to protect capital: {'; '.join(reasons)}."
    elif delta >= 0.12 - EPS:
        signal, bias, bias_dir, mult = "STRONG BUY EUR", "HOTTER", 1, (1.2 if abs(delta) >= 0.25 else 0.9)
        note = f"Proxy is {edge_txt} above consensus with no safety flags, so the confirmed bias is bullish EUR."
    else:
        signal, bias, bias_dir, mult = "STRONG SELL EUR", "COOLER", -1, (1.2 if abs(delta) >= 0.25 else 0.9)
        note = f"Proxy is {edge_txt} below consensus with no safety flags, so the confirmed bias is bearish EUR."

    assets = [
        {"pair": "EUR/JPY", "base": 105, "inv": False, "note": "High-beta EUR cross; wait 2 minutes for spreads to normalise"},
        {"pair": "EUR/USD", "base": 78,  "inv": False, "note": "Cleanest follow-through after the 5m candle closes"},
        {"pair": "EUR/GBP", "base": 50,  "inv": False, "note": "Slower mover; confirm the direction on EUR/USD first"},
    ]
    return {
        "signal": signal, "bias": bias, "verdict": signal, "tier": f"Coverage: {coverage:.1f}% HICP",
        "score": round(delta, 2), "summary": note, "note": note, "reasons": reasons,
        "mode": "YoY" if mode == "YOY" else "MoM", "lead_adjustment": lead, "lead_label": lead_label,
        "proxy_rounded": rounded, "predicted_cpi": round(predicted, 4), "consensus": consensus,
        "surprise_delta": round(delta, 4), "coverage_pct": coverage,
        "inputs": {"DE": de, "FR": fr, "IT": it, "ES": es, "NL": nl, "BE": be},
        "flags": {"insufficient_edge": flag_a, "rounding_cliff": flag_b, "core_divergence": flag_c},
        "pairs": _spike_rows(
            assets, bias_dir, mult, "DO NOT TRADE", score=round(delta, 2), max_score=0.25
        ),
    }

@app.post("/api/predict-eur-pmi")
def predict_eur_pmi(data: EUR_PMIInput, user: str = Depends(require_admin)):
    check_numbers(data)
    increment_usage(user)
    cons = data.eur_comp_pmi_consensus
    sig_ger = _clamp((data.german_flash_pmi - cons) / 1.5)
    sig_fr = _clamp((data.french_flash_pmi - cons) / 1.5)
    sig_zew = _clamp(data.zew_sentix_change / 10.0)
    sig_no = _clamp((data.eur_new_orders_subidx - 50.0) / 3.0)

    score = round((sig_ger * 40) + (sig_fr * 25) + (sig_zew * 20) + (sig_no * 15), 1)

    # V2 guardrail: Franco-German divergence gate
    divergence = (abs(data.german_flash_pmi - data.french_flash_pmi) >= 2.5
                  and (data.german_flash_pmi - 50.0) * (data.french_flash_pmi - 50.0) < 0)
    buffer = 36.0 if divergence else 25.0
    reason = "Franco-German PMIs sit on opposite sides of 50" if divergence else "standard gate"
    bias, bias_dir, mult, verdict, tier, summary = _gate_verdict(
        score, buffer, reason, "Eurozone flash PMI",
        "STRONGER EZ PMI (EUR BULLISH): lean EUR up",
        "WEAKER EZ PMI (EUR BEARISH): lean EUR down")
    assets = [
        {"pair": "EUR/JPY", "base": 80, "inv": False, "note": "Risk-sensitive; moves with the equity reaction to the PMI"},
        {"pair": "EUR/USD", "base": 60, "inv": False, "note": "Wait for the first 5m candle; PMI spikes often fade"},
        {"pair": "EUR/GBP", "base": 40, "inv": False, "note": "Low volatility; trade only if EUR/USD confirms"},
    ]
    return _v2_payload(score, buffer, reason, bias, verdict, tier, summary, assets, bias_dir, mult,
                       {"franco_german_divergence": divergence})

EUR_DECODER_TEXT = {
    "EUR_CPI": {
        "TRAP_BULL": ("CORE CPI DIVERGENCE TRAP (HEADLINE MISS, CORE BEAT)",
            "Headline flash CPI missed but Core beat, and the ECB watches Core. The first dip is a trap. "
            "EUR/USD: fade the dip and BUY after a 5-minute close back above the pre-news level. "
            "EUR/JPY: BUY the failed breakdown. EUR/GBP: BUY the first 5-minute pullback, but only if EUR/USD has already recovered."),
        "TRAP_BEAR": ("FALSE SPIKE TRAP (HEADLINE HOT, CORE COOL)",
            "Headline beat but Core missed, so the ECB is unlikely to turn hawkish. "
            "EUR/USD: fade the initial rally and SELL a failed 5-minute breakout. EUR/JPY: same plan. EUR/GBP: SELL the first failed push higher."),
        "CLEAN_BULL": ("HOT CORE & HEADLINE CPI — EUR BULLISH",
            "Sticky core inflation trims ECB easing bets. BUY EUR/USD, EUR/JPY and EUR/GBP on the first 5-minute pullback."),
        "CLEAN_BEAR": ("COOL CORE & HEADLINE CPI — EUR BEARISH",
            "Disinflation confirmed in Core. SELL EUR/USD, EUR/JPY and EUR/GBP on the first 5-minute pullback."),
        "FLAT": ("INLINE / MIXED EZ CPI — STAND ASIDE",
            "Headline and core offset or matched consensus. Expect two-way wicks on EUR/USD, EUR/JPY and EUR/GBP; preserve capital."),
    },
    "EUR_PMI": {
        "TRAP_BULL": ("SERVICES PMI DIVERGENCE TRAP (COMPOSITE MISS, SERVICES BEAT)",
            "Composite flash PMI missed but Services PMI beat; services drive Eurozone growth and inflation. "
            "EUR/USD: fade the dip and BUY after the 5-minute candle closes back above the pre-news level. "
            "EUR/JPY: BUY the failed breakdown. EUR/GBP: BUY only after EUR/USD confirms."),
        "TRAP_BEAR": ("MANUFACTURING-LED FALSE SPIKE (COMPOSITE BEAT, SERVICES MISS)",
            "Composite beat but Services PMI missed, so the strength is narrow. "
            "EUR/USD and EUR/JPY: fade the initial rally and SELL a failed 5-minute breakout. EUR/GBP: SELL the first failed push higher."),
        "CLEAN_BULL": ("STRONG COMPOSITE & SERVICES PMI — EUR BULLISH",
            "Broad-based strength. BUY EUR/USD, EUR/JPY and EUR/GBP on the first 5-minute pullback; PMI reactions fade quickly, so keep size modest."),
        "CLEAN_BEAR": ("WEAK COMPOSITE & SERVICES PMI — EUR BEARISH",
            "Broad-based weakness. SELL EUR/USD, EUR/JPY and EUR/GBP on the first 5-minute pullback; keep size modest."),
        "FLAT": ("INLINE / MIXED EZ PMI — STAND ASIDE",
            "Composite and services offset or matched consensus. Skip EUR pairs and wait for the next release."),
    },
}

@app.post("/api/decode-eur")
def decode_eur(d: DecodeEURReq, user: str = Depends(current_user)):
    check_numbers(d)
    ev = d.event_type.strip().upper()
    if ev not in EUR_DECODER_TEXT:
        raise HTTPException(status_code=422, detail="'event_type' must be EUR_CPI or EUR_PMI.")
    head_diff = round(d.headline_actual - d.headline_forecast, 2)
    core_diff = round(d.core_or_services_actual - d.core_or_services_forecast, 2)
    thr = 0.5 if ev == "EUR_PMI" else 0.1  # PMI points vs CPI percentage points
    verdict, plan = EUR_DECODER_TEXT[ev][_classify(head_diff, core_diff, thr)]
    return {"verdict": verdict, "plan": plan}

# ---------------------------------------------------------------------------
# Standardized macro catalysts. Component scores are signed values in [-1, 1].
# ---------------------------------------------------------------------------
CATALYSTS = {
    "USD_PCE": {
        "currency": "USD", "title": "US Core PCE Price Index",
        "proxy": {"core_cpi_surprise": 0.55, "core_ppi_surprise": 0.30, "cleveland_fed_nowcast": 0.15},
        "decoder": {"weights": {"core_mom": 0.60, "core_yoy": 0.25, "personal_spending": 0.15}, "trap": "pce"},
        "assets": [
            {"pair": "XAU/USD (Gold)", "inv": True, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
            {"pair": "USD/JPY", "inv": False, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
            {"pair": "GBP/USD", "inv": True, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
            {"pair": "EUR/USD", "inv": True, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
        ],
    },
    "USD_ISM_SRV": {
        "currency": "USD", "title": "US ISM Services PMI",
        "proxy": {"sp_flash_services": 0.55, "adp_employment": 0.25, "ism_mfg_prices": 0.20},
        "decoder": {"weights": {"headline": 0.45, "prices_paid": 0.35, "employment": 0.20}, "trap": "ism_services"},
        "assets": [
            {"pair": "XAU/USD (Gold)", "inv": True, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
            {"pair": "USD/JPY", "inv": False, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
            {"pair": "GBP/USD", "inv": True, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
            {"pair": "EUR/USD", "inv": True, "base": 100, "note": "USD shock; confirm the T+1m candle close."},
        ],
    },
    "EUR_ECB": {
        "currency": "EUR", "title": "ECB Rate Decision & Press Conf",
        "proxy": {"ez_core_flash_cpi": 0.40, "ez_composite_pmi": 0.35, "ez_wage_growth": 0.25},
        "decoder": {"weights": {"statement_tone": 1 / 3, "inflation_forecast": 1 / 3}, "trap": "ecb"},
        "assets": [
            {"pair": "EUR/JPY", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
            {"pair": "EUR/USD", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
        ],
    },
    "EUR_DE_CPI": {
        "currency": "EUR", "title": "German CPI Preliminary",
        "proxy": {"nrw_cpi": 0.40, "bavaria_cpi": 0.30, "hesse_saxony_cpi": 0.30},
        "decoder": {"weights": {"hicp_yoy": 0.60, "cpi_mom": 0.40}, "trap": "de_cpi"},
        "assets": [
            {"pair": "EUR/JPY", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
            {"pair": "EUR/USD", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
        ],
    },
    "EUR_ZEW": {
        "currency": "EUR", "title": "German ZEW Economic Sentiment",
        "proxy": {"dax40_3wk_trend": 0.45, "sentix_change": 0.35, "eurusd_30d_trend": 0.20},
        "decoder": {"weights": {"expectations": 0.70, "current_conditions": 0.30}, "trap": "zew"},
        "assets": [
            {"pair": "EUR/JPY", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
            {"pair": "EUR/USD", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": False, "base": 100, "note": "EUR shock; confirm the T+1m candle close."},
        ],
    },
    "CAD_BOC": {
        "currency": "CAD", "title": "BoC Rate Decision",
        "proxy": {"cad_cpi_trim_median": 0.40, "cad_unemployment_delta": 0.35, "ois_pricing_gap": 0.25},
        "decoder": {"weights": {"guidance": 0.5}, "trap": "boc"},
        "assets": [
            {"pair": "GBP/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "CAD/JPY", "inv": False, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "USD/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "EUR/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
        ],
    },
    "CAD_CPI": {
        "currency": "CAD", "title": "Canadian CPI Median & Trim",
        "proxy": {"ivey_pmi_prices": 0.35, "cfib_price_plans": 0.30, "wti_crude_mom": 0.20, "us_cpi_spillover": 0.15},
        "decoder": {"weights": {"trim": 0.40, "median": 0.40, "headline": 0.20}, "trap": "cad_cpi"},
        "assets": [
            {"pair": "GBP/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "CAD/JPY", "inv": False, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "USD/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "EUR/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
        ],
    },
    "CAD_JOBS": {
        "currency": "CAD", "title": "Canadian Employment Change",
        "proxy": {"ivey_pmi_employment": 0.40, "cfib_hiring_plans": 0.35, "us_nfp_claims": 0.25},
        "decoder": {"weights": {"fulltime_jobs": 0.50, "total_jobs": 0.30, "unemployment_rate": 0.20}, "trap": "cad_jobs"},
        "assets": [
            {"pair": "GBP/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "CAD/JPY", "inv": False, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "USD/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "EUR/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
        ],
    },
    "CAD_RETAIL": {
        "currency": "CAD", "title": "Canadian Monthly Retail Sales",
        "proxy": {"statcan_flash_advance": 0.50, "card_spending": 0.30, "cad_wages": 0.20},
        "decoder": {"weights": {"ex_autos_core": 0.65, "next_month_flash": 0.35}, "trap": "cad_retail"},
        "assets": [
            {"pair": "GBP/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "CAD/JPY", "inv": False, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "USD/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "EUR/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
        ],
    },
    "CAD_OIL": {
        "currency": "CAD", "title": "Crude Oil / OPEC+ Supply Shocks",
        "proxy": {"api_inventory_surprise": 0.45, "opec_delegate_bias": 0.35, "wti_trend": 0.20},
        "decoder": {"weights": {}, "trap": "oil"},
        "assets": [
            {"pair": "GBP/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "CAD/JPY", "inv": False, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "USD/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
            {"pair": "EUR/CAD", "inv": True, "base": 100, "note": "CAD shock; confirm the T+1m candle close."},
        ],
    },
    "AUD_RBA": {
        "currency": "AUD", "title": "RBA Rate Decision",
        "proxy": {"aud_trimmed_mean_cpi": 0.45, "aud_unemployment_gap": 0.35, "asx_cash_futures": 0.20},
        "decoder": {"weights": {"statement_tone": 0.5}, "trap": "rba"},
        "assets": [
            {"pair": "GBP/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
        ],
    },
    "AUD_CPI": {
        "currency": "AUD", "title": "Australian CPI Trimmed Mean",
        "proxy": {"mi_inflation_gauge": 0.40, "nab_purchase_costs": 0.35, "energy_rebate_filter": 0.25},
        "decoder": {"weights": {"trimmed_mean": 0.70, "headline": 0.30}, "trap": "aud_cpi"},
        "assets": [
            {"pair": "GBP/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
        ],
    },
    "AUD_JOBS": {
        "currency": "AUD", "title": "Australian Employment Change",
        "proxy": {"nab_employment_index": 0.40, "anz_job_ads": 0.35, "judo_flash_pmi_jobs": 0.25},
        "decoder": {"weights": {"unemployment_rate": 0.60, "employment_change": 0.40}, "trap": "aud_jobs"},
        "assets": [
            {"pair": "GBP/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
        ],
    },
    "AUD_RETAIL": {
        "currency": "AUD", "title": "Australian Monthly Retail Sales",
        "proxy": {"cba_household_spending": 0.45, "westpac_sentiment": 0.35, "nab_retail_conditions": 0.20},
        "decoder": {"weights": {"volume_discretionary": 0.65, "nominal_headline": 0.35}, "trap": "aud_retail"},
        "assets": [
            {"pair": "GBP/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
        ],
    },
    "AUD_CHINA_PMI": {
        "currency": "AUD", "title": "China Stimulus / Caixin PMI",
        "proxy": {"nbs_official_pmi": 0.45, "iron_ore_5d_trend": 0.35, "pboc_yuan_fixing": 0.20},
        "decoder": {"weights": {"caixin_pmi": 0.50, "usdcnh_reaction": 0.30, "iron_ore_reaction": 0.20}, "trap": "china"},
        "assets": [
            {"pair": "GBP/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
            {"pair": "EUR/AUD", "inv": True, "base": 100, "note": "AUD shock; confirm the T+1m candle close."},
        ],
    },
}

CATALYST_V3 = {
    "USD_PCE": {"buffer": 0.04, "terms": [
        ("cleveland_fed_pce", 0.50, 1), ("pce_cons", -0.50, 1),
        ("cpi_supercore_delta", 0.30, 1), ("ppi_services_surp", 0.20, 1)],
        "anchor": ("cleveland_fed_pce", "pce_cons")},
    "USD_ISM_SRV": {"buffer": 0.35, "terms": [
        ("sp_flash_services_surp", 0.50, 1), ("adp_surp", 0.30, 35), ("ism_mfg_neworders_surp", 0.20, 1.5)],
        "anchor": ("sp_flash_services_surp",)},
    "EUR_ECB": {"buffer": 0.25, "terms": [
        ("ois_unpriced_bps", 0.35, 1), ("ez_headline_hicp_surp", 0.30, 1),
        ("ez_core_cpi_surp", 0.20, 1), ("ez_composite_pmi_surp", 0.15, 1)],
        "anchor": ("ois_unpriced_bps",)},
    "EUR_DE_CPI": {"buffer": 0.10, "terms": [
        ("nrw_surp", 0.40, 1), ("bavaria_surp", 0.25, 1), ("bw_surp", 0.20, 1),
        ("hesse_saxony_surp", 0.15, 1)], "anchor": ("nrw_surp",)},
    "EUR_ZEW": {"buffer": 0.35, "terms": [
        ("dax40_3wk_pct", 0.45, 3), ("sentix_mom_delta", 0.35, 4), ("eurusd_30d_pct", 0.20, 1.5)],
        "anchor": ("dax40_3wk_pct",)},
    "CAD_BOC": {"buffer": 0.25, "terms": [
        ("ois_unpriced_bps", 0.45, 1), ("cad_trim_median_surp", 0.30, 1), ("cad_unemp_surp", 0.25, 1)],
        "anchor": ("ois_unpriced_bps",)},
    "CAD_CPI": {"buffer": 0.30, "terms": [
        ("ivey_prices_norm", 0.40, 1), ("cfib_price_plans_norm", 0.35, 1),
        ("us_core_cpi_spillover", 0.25, 1)], "anchor": ("ivey_prices_norm",)},
    "CAD_JOBS": {"buffer": 0.35, "terms": [
        ("ivey_emp_norm", 0.40, 1), ("cfib_hiring_norm", 0.35, 1), ("us_claims_norm", 0.25, 1)],
        "anchor": ("ivey_emp_norm",)},
    "CAD_RETAIL": {"buffer": 0.25, "terms": [
        ("statcan_flash_vs_cons", 0.45, 1), ("card_spending_mom", 0.40, 1),
        ("cad_wage_growth_surp", 0.15, 1)], "anchor": ("statcan_flash_vs_cons",)},
    "CAD_OIL": {"buffer": 0.35, "terms": [
        ("api_surp_norm", 0.45, 1), ("opec_bias_score", 0.35, 1), ("wti_5d_momentum_norm", 0.20, 1)],
        "anchor": ("api_surp_norm",)},
    "AUD_RBA": {"buffer": 0.25, "terms": [
        ("asx_unpriced_bps", 0.45, 1), ("aud_trimmed_cpi_surp", 0.35, 1), ("aud_unemp_surp", 0.20, 1)],
        "anchor": ("asx_unpriced_bps",)},
    "AUD_CPI": {"buffer": 0.25, "terms": [
        ("mi_inflation_gauge_surp", 0.55, 1), ("nab_purchase_costs_norm", 0.45, 1)],
        "anchor": ("mi_inflation_gauge_surp",)},
    "AUD_JOBS": {"buffer": 0.35, "terms": [
        ("nab_emp_norm", 0.40, 1), ("anz_job_ads_norm", 0.35, 1), ("judo_pmi_jobs_norm", 0.25, 1)],
        "anchor": ("nab_emp_norm",)},
    "AUD_RETAIL": {"buffer": 0.30, "terms": [
        ("cba_spending_norm", 0.55, 1), ("nab_retail_norm", 0.25, 1), ("westpac_sent_norm", 0.20, 1)],
        "anchor": ("cba_spending_norm",)},
    "AUD_CHINA_PMI": {"buffer": 0.35, "terms": [
        ("nbs_pmi_surp_norm", 0.45, 1), ("iron_ore_5d_pct_norm", 0.35, 1), ("pboc_fix_bias", 0.20, 1)],
        "anchor": ("nbs_pmi_surp_norm",)},
}

def _catalyst_score(data: dict, key: str, module: str) -> float:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not -1 <= value <= 1:
        raise HTTPException(status_code=422, detail=f"'{key}' must be a finite standardized score between -1 and +1.")
    return float(value)

def _catalyst_raw(data: dict, key: str, module: str) -> float:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise HTTPException(status_code=422, detail=f"'{key}' must be a finite number.")
    return float(value)

def _catalyst_select(data: dict, key: str, options: tuple, module: str) -> str:
    value = data.get(key)
    if value not in options:
        raise HTTPException(status_code=422, detail=f"'{key}' must be one of: {', '.join(options)}.")
    return value

def _catalyst_weighted_score(data: dict, weights: dict, module: str) -> float:
    return round(sum(_catalyst_score(data, key, module) * weight for key, weight in weights.items()), 4)

def _catalyst_toggle(data: dict, key: str) -> bool:
    value = data.get(key, False)
    if not isinstance(value, bool):
        raise HTTPException(status_code=422, detail=f"'{key}' must be a boolean.")
    return value

def _catalyst_v3_score(data: dict, module: str) -> tuple[float, float, float]:
    cfg = CATALYST_V3[module]
    score = 0.0
    for key, weight, scale in cfg["terms"]:
        value = _catalyst_raw(data, key, module) / scale
        score += value * weight
    if len(cfg["anchor"]) == 2:
        anchor = (_catalyst_raw(data, cfg["anchor"][0], module)
                  - _catalyst_raw(data, cfg["anchor"][1], module))
    else:
        anchor_key = cfg["anchor"][0]
        anchor_term = next(term for term in cfg["terms"] if term[0] == anchor_key)
        anchor = _catalyst_raw(data, anchor_key, module) / anchor_term[2]
    if module == "AUD_CPI":
        _catalyst_toggle(data, "energy_rebate_active")
    return round(score, 4), anchor, float(cfg["buffer"])

def _catalyst_primary_pair(module: str, data: dict) -> str:
    if module.startswith("USD_"):
        pair = data.get("primary_pair", "USD/JPY")
        if pair not in ("USD/JPY", "XAU/USD"):
            raise HTTPException(status_code=422, detail="'primary_pair' must be USD/JPY or XAU/USD.")
        return pair
    if module.startswith("EUR_"):
        return "EUR/JPY" if _catalyst_toggle(data, "competing_usd_news") else "EUR/AUD"
    if module.startswith("CAD_"):
        co_release = _catalyst_toggle(data, "co_release_us_news")
        nfp_release = _catalyst_toggle(data, "co_release_us_nfp") if module == "CAD_JOBS" else False
        return "CAD/JPY" if co_release or nfp_release else "USD/CAD"
    pair = data.get("primary_pair", "EUR/AUD")
    if pair not in ("GBP/AUD", "EUR/AUD"):
        raise HTTPException(status_code=422, detail="'primary_pair' for AUD must be GBP/AUD or EUR/AUD.")
    return pair

def _catalyst_assets(module: str, data: dict) -> list:
    assets = list(CATALYSTS[module]["assets"])
    primary = _catalyst_primary_pair(module, data)
    if module.startswith("CAD_") and primary == "CAD/JPY":
        return [asset for asset in assets if asset["pair"] == primary]
    return sorted(assets, key=lambda asset: asset["pair"].replace(" (Gold)", "") != primary)

def _catalyst_max_spread(pair: str) -> float:
    clean_pair = pair.replace(" (Gold)", "")
    return 2.0 if clean_pair in {"USD/JPY", "XAU/USD", "GBP/USD", "EUR/USD", "USD/CAD"} else 3.5

@app.post("/api/predict-catalyst/{event_id}")
def predict_catalyst(event_id: str, data: dict, user: str = Depends(require_admin)):
    module = event_id.strip().upper()
    cfg = CATALYSTS.get(module)
    if not cfg:
        raise HTTPException(status_code=404, detail="Unknown macro catalyst.")
    score, anchor, buffer = _catalyst_v3_score(data, module)
    primary_pair = _catalyst_primary_pair(module, data)
    max_spread = _catalyst_max_spread(primary_pair)
    spread = _catalyst_raw(data, "spread_pips", module)
    drift = _catalyst_raw(data, "pre_drift_2h", module)
    atr = _catalyst_raw(data, "atr_14", module)
    if spread < 0 or atr < 0:
        raise HTTPException(status_code=422, detail="'spread_pips' and 'atr_14' must be non-negative.")
    bias_dir = 1 if score > 0 else -1 if score < 0 else 0
    bias = "HOTTER" if bias_dir > 0 else "COOLER" if bias_dir < 0 else "NEUTRAL"
    strength = min(100, round(abs(score) * 100))
    tier = ""
    guard = ""
    risk_multiplier = stop_atr_multiplier = take_profit_r = None
    if spread > max_spread:
        bias_dir, bias, tier = 0, "NEUTRAL", "NO TRADE — WIDE SPREAD"
        guard = f"Spread {spread:g} pips exceeds the {max_spread:g}-pip limit for {primary_pair}."
    elif abs(score) < buffer:
        bias_dir, bias, tier = 0, "NEUTRAL", "NO TRADE — INLINE BUFFER"
        guard = f"Score {score:+.4f} is inside the ±{buffer:g} no-trade buffer."
    elif anchor != 0 and score != 0 and (anchor > 0) != (score > 0):
        bias_dir, bias, tier = 0, "NEUTRAL", "NO TRADE — SPLIT SIGNAL"
        guard = f"Primary anchor ({anchor:+.4f}) disagrees with composite score ({score:+.4f})."
    elif atr > 0 and drift * score > 0 and abs(drift) > 0.65 * atr:
        bias_dir, bias, tier = 0, "NEUTRAL", "WAIT FOR T+5M PULLBACK"
        guard = f"Two-hour drift {drift:+g} exceeds 0.65 × ATR-14 ({0.65 * atr:g}) in the signal direction."
    else:
        if abs(score) >= 1.6 * buffer:
            tier, risk_multiplier, stop_atr_multiplier, take_profit_r = (
                "TIER A+ (1.0x Risk) | SL: 0.50x M15 ATR | TP: 1.8R", 1.0, 0.50, 1.8
            )
        else:
            tier, risk_multiplier, stop_atr_multiplier, take_profit_r = (
                "TIER A (0.5x Risk) | SL: 0.40x M15 ATR | TP: 1.2R", 0.5, 0.40, 1.2
            )
        guard = "All execution guards passed."
        if module == "EUR_ECB" and 0.25 <= abs(score) < 0.45:
            bias_dir, bias = 0, "NEUTRAL"
            tier = "SKIP 14:15 CET — ENTER 14:50 POST-PRESSER"
            guard = "Two-stage ECB window: stand aside at 14:15 CET and reassess after the presser."
            risk_multiplier = stop_atr_multiplier = take_profit_r = None
    if module.startswith("CAD_") and _catalyst_toggle(data, "co_release_us_news"):
        guard += " Co-release routing: CAD/JPY."
    if module == "CAD_JOBS" and _catalyst_toggle(data, "co_release_us_nfp"):
        guard += " US NFP co-release routing: CAD/JPY."
    if module == "AUD_CPI" and _catalyst_toggle(data, "energy_rebate_active"):
        guard += " Energy rebate active: decoder should follow Trimmed Mean only."
    increment_usage(user)
    return {
        "bias": bias, "score": score, "buffer": buffer, "confidence": strength, "tier": tier,
        "verdict": tier, "summary": f"{cfg['currency']} v3 normalized composite: {score:+.4f}. {guard}",
        "primary_pair": primary_pair, "max_spread": max_spread,
        "risk_multiplier": risk_multiplier, "stop_atr_multiplier": stop_atr_multiplier, "take_profit_r": take_profit_r,
        "pairs": _spike_rows(_catalyst_assets(module, data), bias_dir, 1.0, neutral_label=tier,
                             score=score, max_score=1),
    }

@app.post("/api/decode-catalyst/{event_id}")
def decode_catalyst(event_id: str, data: dict, user: str = Depends(require_admin)):
    module = event_id.strip().upper()
    cfg = CATALYSTS.get(module)
    if not cfg:
        raise HTTPException(status_code=404, detail="Unknown macro catalyst.")
    cur = cfg["currency"]
    dec = cfg["decoder"]
    trap = ""
    trap_plan = ""
    if module in ("EUR_ECB", "CAD_BOC", "AUD_RBA"):
        rate_bps = _catalyst_raw(data, "rate_bps", module)
        tone_key = "guidance" if module == "CAD_BOC" else "statement_tone"
        tone = _catalyst_score(data, tone_key, module)
        rate_score = max(-1.0, min(1.0, rate_bps / 25))
        score = round((rate_score + tone) / 2, 4)
        opposite = (rate_bps > 0 and tone < 0) or (rate_bps < 0 and tone > 0)
        if opposite and module in ("EUR_ECB", "CAD_BOC"):
            trap = "DOVISH HIKE" if rate_bps > 0 else "HAWKISH CUT"
            trap_plan = "Rate decision and guidance conflict. Treat the first move as a reversal risk and wait for the T+1m candle close."
        if module == "EUR_ECB":
            inflation = _catalyst_score(data, "inflation_forecast", module)
            score = round((rate_score + tone + inflation) / 3, 4)
    elif module == "CAD_OIL":
        oil = _catalyst_select(data, "oil_surprise", ("1", "-1"), module)
        held = _catalyst_select(data, "wti_breakout_held", ("YES", "NO"), module)
        score = 100.0 * int(oil) if held == "YES" else 0.0
    else:
        score = _catalyst_weighted_score(data, dec["weights"], module)
        if module == "USD_PCE":
            core_mom_diff = _catalyst_raw(data, "core_mom_diff", module)
            spending_diff = _catalyst_raw(data, "spending_diff", module)
            if core_mom_diff == 0 and spending_diff >= 0.3:
                trap, trap_plan = "GROWTH-ONLY FADE", "Core MoM was unchanged while spending rose at least 0.3. Fade the inflation impulse; treat the move as growth-only."
        elif module == "USD_ISM_SRV":
            new_orders = _catalyst_score(data, "new_orders", module)
            headline = _catalyst_score(data, "headline", module)
            employment = _catalyst_score(data, "employment", module)
            if headline > 0 and new_orders < 0 and employment < 0:
                trap, trap_plan = "SUPPLY-DISTORTION TRAP", "Headline strength conflicted with falling new orders and employment. Stand aside until price confirms."
        elif module == "EUR_DE_CPI":
            if abs(_catalyst_raw(data, "net_diff", module)) < 0.1:
                trap, trap_plan = "PRICED-IN BY STATE CPIS", "The net surprise is under 0.1. State CPI releases appear priced in; avoid chasing the morning move."
        elif module == "EUR_ZEW":
            expectations = _catalyst_score(data, "expectations", module)
            conditions = _catalyst_score(data, "current_conditions", module)
            if expectations * conditions < 0 and min(abs(expectations), abs(conditions)) >= 0.5:
                trap, trap_plan = "SPLIT SENTIMENT WHIPSAW", "Expectations and current conditions have large opposite signs. Wait for price confirmation."
        elif module == "CAD_CPI":
            trim, median, headline = (_catalyst_score(data, k, module) for k in ("trim", "median", "headline"))
            gasoline_driven = _catalyst_select(data, "gasoline_driven_headline", ("YES", "NO"), module)
            if headline > 0 and trim < 0 and median < 0 and gasoline_driven == "YES":
                trap, trap_plan = "GASOLINE TRAP", "Headline beat while Trim and Median missed. Follow core inflation measures, not the gasoline-driven headline."
        elif module == "CAD_JOBS":
            fulltime, total = (_catalyst_score(data, k, module) for k in ("fulltime_jobs", "total_jobs"))
            if total > 0 and fulltime < 0:
                trap, trap_plan = "PART-TIME TRAP", "Total jobs beat while full-time jobs fell. Discount the headline employment beat."
        elif module == "CAD_RETAIL":
            headline = _catalyst_score(data, "headline", module)
            ex_autos = _catalyst_score(data, "ex_autos_core", module)
            next_month = _catalyst_score(data, "next_month_flash", module)
            if headline > 0 and (ex_autos < 0 or next_month < 0):
                trap, trap_plan = "RETAIL QUALITY TRAP", "Headline beat while core or next-month flash was negative. Wait for confirmation rather than trading the headline."
        elif module == "AUD_CPI":
            rebate_active = _catalyst_select(data, "energy_rebate_distortion", ("YES", "NO"), module) == "YES"
            if rebate_active:
                score = _catalyst_score(data, "trimmed_mean", module)
                trap, trap_plan = "ELECTRICITY SUBSIDY DISTORTION", "Ignore the distorted headline and follow the Trimmed Mean only."
        elif module == "AUD_JOBS":
            jobs_beat = _catalyst_select(data, "jobs_beat", ("YES", "NO"), module)
            unemployment_rise = _catalyst_raw(data, "unemployment_rise_pct", module)
            if jobs_beat == "YES" and unemployment_rise >= 0.2:
                trap, trap_plan = "PARTICIPATION SPIKE TRAP", "Employment beat while unemployment rose by at least 0.2%. Treat the rise as a participation spike; avoid chasing the headline."
        elif module == "AUD_RETAIL":
            food = _catalyst_score(data, "food_inflation", module)
            discretionary = _catalyst_score(data, "volume_discretionary", module)
            if food > 0 and discretionary < 0:
                trap, trap_plan = "FOOD-INFLATION TRAP", "Food inflation lifted the nominal headline while discretionary volume fell. Follow discretionary volume."
        elif module == "AUD_CHINA_PMI":
            caixin = _catalyst_score(data, "caixin_pmi", module)
            usdcnh = _catalyst_score(data, "usdcnh_reaction", module)
            iron_ore = _catalyst_score(data, "iron_ore_reaction", module)
            if caixin > 0 and usdcnh <= 0 and iron_ore <= 0:
                trap, trap_plan = "UNCONFIRMED CHINA SPIKE", "Caixin strength was not confirmed by USD/CNH or iron ore. Wait for both markets to confirm."
    if trap:
        verdict = f"{cur} TRAP — {trap}"
        plan = trap_plan
    elif score > 0:
        verdict = f"{cur} BULLISH"
        plan = f"Normalized decoder score: +{score:.4f}. Confirm direction at the T+1m candle close."
    elif score < 0:
        verdict = f"{cur} BEARISH"
        plan = f"Normalized decoder score: {score:.4f}. Confirm direction at the T+1m candle close."
    else:
        verdict = "STAND ASIDE — INLINE / NO EDGE"
        plan = ("The WTI T+5m breakout did not hold. Do not trade the inventory or OPEC headline direction."
                if module == "CAD_OIL" and data.get("wti_breakout_held") == "NO"
                else "Decoded components are neutral. Do not force a directional trade.")
    increment_usage(user)
    return {"verdict": verdict, "plan": plan, "score": score}

# ---------------------------------------------------------------------------
# Next-event queue: the admin schedules signals, clients only see what is next
# (stored in site_settings under setting_key = "active_calendar_events")
# ---------------------------------------------------------------------------
EVENTS_KEY = "active_calendar_events"
MACRO_HISTORY_KEY = "macro_history"
MACRO_HISTORY_MAX_CHARS = 3_000_000
EVENT_MODULES = {
    "USD": ("NFP", "CPI", "PPI", "FOMC", "PCE", "ISM_SRV"),
    "GBP": ("CPI", "JOBS"),
    "EUR": ("CPI", "PMI", "ECB", "DE_CPI", "ZEW"),
    "CAD": ("BOC", "CPI", "JOBS", "RETAIL", "OIL"),
    "AUD": ("RBA", "CPI", "JOBS", "RETAIL", "CHINA_PMI"),
}
EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
EVENT_WINDOW_SECONDS = 2 * 3600       # keep an event visible this long after its release
EVENT_ARCHIVE_SECONDS = 7 * 86400     # events older than this are dropped when the admin next publishes
MAX_EVENTS = 40
MAX_EVENTS_CHARS = 400_000
# Clients only receive the inputs the post-release decoder needs (the consensus), never the proxy inputs.
PUBLIC_EVENT_INPUT_KEYS = {
    "USD_NFP": ("consensus_nfp",), "USD_CPI": ("cpi_mom_consensus",), "USD_PPI": ("ppi_mom_consensus", "core_ppi_mom_consensus"),
    "GBP_CPI": ("uk_cpi_consensus",), "EUR_CPI": ("eur_cpi_consensus",), "EUR_PMI": ("eur_comp_pmi_consensus",),
}
_EVENTS_LOCK = threading.Lock()

class PublishEventReq(BaseModel):
    event_id: str
    currency: str
    title: str
    release_utc: str
    inputs: dict = {}
    result: dict = {}
    active: bool = True
    released: bool = False  # False = countdown only; True = projection visible to clients

def _parse_release(text: str) -> datetime:
    try:
        return datetime.strptime(str(text).strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise HTTPException(status_code=422, detail="'release_utc' must look like 2026-12-04T13:30:00Z.")

def _event_module(event_id: str, currency: str) -> str:
    parts = event_id.split("_")
    module = "_".join(parts[1:]).upper() if len(parts) >= 2 else ""
    if not module or parts[0].upper() != currency or module not in EVENT_MODULES[currency]:
        raise HTTPException(status_code=422, detail=f"'event_id' must start with {currency}_ followed by one of: {', '.join(EVENT_MODULES[currency])} (e.g. {currency}_{EVENT_MODULES[currency][0]}).")
    return module

def _read_events(cur, ph) -> dict:
    cur.execute(f"SELECT setting_value FROM site_settings WHERE setting_key = {ph}", (EVENTS_KEY,))
    row = cur.fetchone()
    if not row:
        return {}
    try:
        data = json.loads(row["setting_value"])
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}

def _write_events(conn, cur, events: dict):
    text = json.dumps(events, separators=(",", ":"))
    if len(text) > MAX_EVENTS_CHARS:
        raise HTTPException(status_code=413, detail="The event queue is too large. Remove some events first.")
    if is_pg(conn):
        cur.execute(
            "INSERT INTO site_settings (setting_key, setting_value) VALUES (%s, %s) "
            "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value",
            (EVENTS_KEY, text)
        )
    else:
        cur.execute("INSERT OR REPLACE INTO site_settings (setting_key, setting_value) VALUES (?, ?)", (EVENTS_KEY, text))


class AutoScheduleUpcomingReq(BaseModel):
    events: list


@app.post("/api/admin/auto-schedule-upcoming")
def auto_schedule_upcoming(req: AutoScheduleUpcomingReq, admin: str = Depends(require_admin)):
    now = datetime.now(timezone.utc)
    scheduled_ids = []
    with _EVENTS_LOCK:
        conn = get_db_conn()
        cur = conn.cursor()
        try:
            events = _read_events(cur, ph_for(conn))
            for item in req.events:
                if not isinstance(item, dict):
                    raise HTTPException(status_code=422, detail="Each event must be an object.")
                event_id = str(item.get("event_id", "")).strip()
                currency = str(item.get("currency", "")).strip().upper()
                if not EVENT_ID_RE.match(event_id) or currency not in EVENT_MODULES:
                    raise HTTPException(status_code=422, detail="Each event must have a valid event_id and currency.")
                module = _event_module(event_id, currency)
                try:
                    release = _parse_release(item.get("release_utc", ""))
                except HTTPException:
                    raise
                if release <= now:
                    continue
                existing = events.get(event_id)
                if isinstance(existing, dict) and (
                    existing.get("released") is True or existing.get("decoded")
                ):
                    continue
                if event_id not in events and len(events) >= MAX_EVENTS:
                    raise HTTPException(status_code=409, detail="The queue already holds the maximum number of events. Remove one first.")
                title = str(item.get("title") or "").strip() or event_id
                if len(title) > 120:
                    raise HTTPException(status_code=422, detail="Each event title must be 120 characters or fewer.")
                events[event_id] = {
                    "event_id": event_id,
                    "currency": currency,
                    "module": module,
                    "title": title,
                    "release_utc": release.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "active": True,
                    "released": False,
                    "inputs": {},
                    "result": {},
                    "updated_at": _utc_iso(),
                }
                if event_id not in scheduled_ids:
                    scheduled_ids.append(event_id)
            if scheduled_ids:
                _write_events(conn, cur, events)
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            log.exception("Auto-scheduling upcoming events failed")
            raise HTTPException(status_code=500, detail=f"Could not auto-schedule upcoming events: {_first_line(e)}")
        finally:
            cur.close()
            conn.close()
    return {"status": "ok", "scheduled_count": len(scheduled_ids), "scheduled_ids": scheduled_ids}


@app.post("/api/admin/publish-event")
def publish_event(req: PublishEventReq, admin: str = Depends(require_admin)):
    currency = req.currency.strip().upper()
    if currency not in EVENT_MODULES:
        raise HTTPException(status_code=422, detail="'currency' must be USD, GBP, EUR, CAD or AUD.")
    event_id = req.event_id.strip()
    if not EVENT_ID_RE.match(event_id):
        raise HTTPException(status_code=422, detail="'event_id' may only use letters, numbers, _ and - (3 to 64 characters).")
    module = _event_module(event_id, currency)
    title = req.title.strip()
    if not 1 <= len(title) <= 120:
        raise HTTPException(status_code=422, detail="'title' must be 1 to 120 characters.")
    release = _parse_release(req.release_utc)
    result = req.result
    if req.released:
        pairs = result.get("pairs")
        if not ({"bias", "score", "summary"} <= set(result) and isinstance(pairs, list)
                and all(isinstance(p, dict) for p in pairs)):
            raise HTTPException(status_code=422, detail="'result' is not a valid forecast. Calculate it first, then release.")
    else:
        result = {}  # countdown-only events never store a projection
    record = {
        "event_id": event_id, "currency": currency, "module": module, "title": title,
        "release_utc": release.strftime("%Y-%m-%dT%H:%M:%SZ"), "active": bool(req.active), "released": bool(req.released),
        "inputs": {k: v for k, v in req.inputs.items() if k != "user_email"},
        "result": result, "updated_at": _utc_iso(),  # server-stamped so it cannot be back-dated
    }
    now = datetime.now(timezone.utc)
    with _EVENTS_LOCK:
        conn = get_db_conn()
        cur = conn.cursor()
        try:
            events = _read_events(cur, ph_for(conn))
            for key in list(events):
                try:
                    old = _parse_release(events[key].get("release_utc", ""))
                except Exception:
                    del events[key]
                    continue
                if (now - old).total_seconds() > EVENT_ARCHIVE_SECONDS:
                    del events[key]
            if event_id not in events and len(events) >= MAX_EVENTS:
                raise HTTPException(status_code=409, detail="The queue already holds the maximum number of events. Remove one first.")
            events[event_id] = record
            _write_events(conn, cur, events)
            if record["released"]:
                history = _setting_get(cur, ph_for(conn), MACRO_HISTORY_KEY) or {}
                if not isinstance(history, dict):
                    history = {}
                entries = history.setdefault(event_id, [])
                if not isinstance(entries, list):
                    entries = []
                    history[event_id] = entries
                entries.append({
                    "release_utc": record["release_utc"],
                    "inputs": record["inputs"],
                })
                history[event_id] = entries[-24:]
                _setting_set(conn, cur, MACRO_HISTORY_KEY, history, MACRO_HISTORY_MAX_CHARS)
                with _CPI_LOCK:
                    _release_touch(conn, cur, record)
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            log.exception("Publishing event failed")
            raise HTTPException(status_code=500, detail=f"Could not publish the event: {_first_line(e)}")
        finally:
            cur.close()
            conn.close()
    log.info("Calendar event published: %s at %s", event_id, record["release_utc"])
    if record["released"]:
        signal = record["result"].get("bias") or record["result"].get("signal") or record["result"].get("verdict") or "Signal published"
        _notify_telegram_release(title, currency, "PROJECTION PUBLISHED", str(signal), event_id)
    return {"status": "ok", "event_id": event_id, "release_utc": record["release_utc"],
            "updated_at": record["updated_at"], "storage": DB_STATUS_MSG}

@app.get("/api/admin/macro-history")
def macro_history(admin: str = Depends(require_admin)):
    conn = get_db_conn(); cur = conn.cursor()
    try:
        history = _setting_get(cur, ph_for(conn), MACRO_HISTORY_KEY) or {}
    finally:
        cur.close(); conn.close()
    return {"macro_history": history if isinstance(history, dict) else {}}

class PublishDecodeReq(BaseModel):
    event_id: str
    verdict: str
    plan: str

@app.post("/api/admin/publish-decode")
def publish_decode(req: PublishDecodeReq, admin: str = Depends(require_admin)):
    """The admin decodes the actual print and sends the verdict + trade plan to the event's client card."""
    verdict, plan = req.verdict.strip(), req.plan.strip()
    if not 1 <= len(verdict) <= 300 or not 1 <= len(plan) <= 3000:
        raise HTTPException(status_code=422, detail="Run the decoder first, then publish its result.")
    with _EVENTS_LOCK:
        conn = get_db_conn()
        cur = conn.cursor()
        try:
            events = _read_events(cur, ph_for(conn))
            if req.event_id not in events:
                raise HTTPException(status_code=404, detail="Schedule or release this event first, then publish the decoded result.")
            ts = _utc_iso()
            events[req.event_id]["decoded"] = {"verdict": verdict, "plan": plan, "updated_at": ts}
            with _CPI_LOCK:
                _release_touch(conn, cur, events[req.event_id], verdict, ts)
            _write_events(conn, cur, events)
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            log.exception("Publishing decode failed")
            raise HTTPException(status_code=500, detail=f"Could not publish the decoded result: {_first_line(e)}")
        finally:
            cur.close()
            conn.close()
    log.info("Decoded result published: %s", req.event_id)
    event = events[req.event_id]
    _notify_telegram_release(
        event.get("title", req.event_id), event.get("currency", ""), "POST-RELEASE DECODE",
        verdict, req.event_id,
    )
    return {"status": "ok", "event_id": req.event_id}

@app.delete("/api/admin/publish-event/{event_id}")
def remove_event(event_id: str, admin: str = Depends(require_admin)):
    with _EVENTS_LOCK:
        conn = get_db_conn()
        cur = conn.cursor()
        try:
            events = _read_events(cur, ph_for(conn))
            if event_id not in events:
                raise HTTPException(status_code=404, detail="That event is not in the queue.")
            del events[event_id]
            _write_events(conn, cur, events)
            conn.commit()
        except HTTPException:
            conn.rollback()
            raise
        except Exception as e:
            conn.rollback()
            log.exception("Removing event failed")
            raise HTTPException(status_code=500, detail=f"Could not remove the event: {_first_line(e)}")
        finally:
            cur.close()
            conn.close()
    log.info("Calendar event removed: %s", event_id)
    return {"status": "ok", "event_id": event_id}

@app.get("/api/next-events")
def next_events(request: Request, response: Response, user: str = Depends(current_user)):
    """Clients get only the earliest upcoming date's events. The admin can add ?all=1 for the full queue manager."""
    response.headers["Cache-Control"] = "no-store"
    is_admin = user == ADMIN_EMAIL
    want_all = is_admin and request.query_params.get("all") == "1"
    conn = get_db_conn()
    cur = conn.cursor()
    pay_cfg, grants, payment_phone = None, {}, ""
    try:
        events = _read_events(cur, ph_for(conn))
        if not is_admin:
            pay_cfg = _pay_cfg_read(cur, ph_for(conn))
            if pay_cfg["enabled"]:
                grants = _grants_read(cur, ph_for(conn), user)
                cur.execute(f"SELECT whatsapp FROM users WHERE email = {ph_for(conn)}", (user,))
                user_row = cur.fetchone()
                payment_phone = user_row["whatsapp"] if user_row else ""
    finally:
        cur.close()
        conn.close()
    referral = {} if is_admin else _referral_profile(user, _base_url(request))
    now = datetime.now(timezone.utc)
    rows = []
    for ev in events.values():
        try:
            release = _parse_release(ev.get("release_utc", ""))
        except Exception:
            continue
        rows.append((release, ev))
    rows.sort(key=lambda r: (r[0], r[1].get("event_id", "")))

    def shape(ev):
        inputs = ev.get("inputs") or {}
        released = bool(ev.get("released", False))
        result = ev.get("result")
        if not want_all:
            keep = PUBLIC_EVENT_INPUT_KEYS.get(f"{ev.get('currency')}_{ev.get('module')}", ())
            inputs = {k: inputs[k] for k in keep if k in inputs}
            if not released:  # before the release clients get the countdown only, never the projection
                inputs, result = {}, None
        return {"released": released, "decoded": ev.get("decoded"), "event_id": ev.get("event_id"), "currency": ev.get("currency"), "module": ev.get("module"),
                "title": ev.get("title"), "release_utc": ev.get("release_utc"), "active": ev.get("active", True),
                "updated_at": ev.get("updated_at"), "result": result, "inputs": inputs}

    server_time = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if want_all:
        return {"server_time": server_time, "events": [shape(ev) for _, ev in rows]}
    live = [(r, ev) for r, ev in rows
            if ev.get("active") and (now - r).total_seconds() <= EVENT_WINDOW_SECONDS]
    if not live:
        return {"server_time": server_time, "next_date": None, "events": [], **referral}
    next_date = live[0][0].strftime("%Y-%m-%d")
    todays = [shape(ev) for r, ev in live if r.strftime("%Y-%m-%d") == next_date]
    if pay_cfg and pay_cfg["enabled"]:
        free_used = any(g.get("type") == "FREE" for g in grants.values())
        for e in todays:
            if not (e.get("released") or e.get("decoded")):
                continue   # countdown-only cards hold nothing to protect
            ekey = _event_key(e)
            if ekey in grants:
                e["locked"] = False
                continue
            if not free_used and _try_free_grant(user, e):
                free_used = True
                e["locked"] = False
                continue
            referral_grant = _try_referral_grant(user, e)
            if referral_grant is not False:
                if referral_grant:
                    referral["referral_credits"] = max(0, referral.get("referral_credits", 0) - 1)
                e["locked"] = False
                continue
            e["locked"] = True
            e["result"], e["decoded"], e["inputs"] = None, None, {}
    return {"server_time": server_time, "next_date": next_date, "events": todays,
            "payments": {"enabled": bool(pay_cfg and pay_cfg["enabled"]), "price_kes": (pay_cfg or PAY_CFG_DEFAULT)["price_kes"],
                         "whatsapp": payment_phone}, **referral}

# ---------------------------------------------------------------------------
# Eurozone CPI Post-Release Decoder v2 + admin ledger / calibration
# Config, ledger rows and everything admin-only live in site_settings (no schema change).
# ---------------------------------------------------------------------------
DECODER_CONFIG_DEFAULTS = {
    "weights": {"services": 0.40, "core": 0.40, "headline": 0.20},
    "deadzoneThreshold": 0.08,
    "standardThreshold": 0.10,
    "coldEntryThreshold": 0.15,   # higher bar when Proxy v3 said DO NOT TRADE
    "riskPerTradePct": 0.5,       # half-risk on post-release spikes
    "timeStopMinutes": 20,        # exit by 11:20 CET if the target is not hit
    "releaseTimeCET": "11:00",
    "trapThreshold": 0.10,        # headline vs core/services divergence size
    "trapSpikePips": 8,           # EUR/USD 1-minute spike needed for a trap
    "killSwitchScore": 0.05,      # proxy contradiction level
    "conflictThreshold": 0.10,
    "maxSpikePips": 30,           # skip EUR/USD if the first spike was already this big
    "pairs": {
        "EURUSD": {"stopPips": 12, "targetR": 1.8, "pipValuePerLot": 10},
        "EURGBP": {"stopPips": 10, "targetR": 1.8, "pipValuePerLot": 12.7},
        "EURJPY": {"stopPips": 20, "targetR": 1.8, "pipValuePerLot": 6.5},
    },
}
CPI_CONFIG_KEY = "cpi_decoder_config"
CPI_LEDGER_KEY = "cpi_decoder_ledger"
CPI_LEDGER_MAX_ROWS = 3000
CPI_LEDGER_MAX_CHARS = 3_000_000
PAIR_CODES = {"EUR/USD": "EURUSD", "EUR/GBP": "EURGBP", "EUR/JPY": "EURJPY"}
CPI_OUTCOMES = ("WIN", "LOSS", "TIME_EXIT", "SKIPPED")
PROXY_SIGNALS = ("STRONG BUY EUR", "STRONG SELL EUR", "DO NOT TRADE")
_CPI_LOCK = threading.Lock()

def _clone(obj):
    return json.loads(json.dumps(obj))

def _setting_get(cur, ph, key):
    cur.execute(f"SELECT setting_value FROM site_settings WHERE setting_key = {ph}", (key,))
    row = cur.fetchone()
    if not row:
        return None
    try:
        return json.loads(row["setting_value"])
    except Exception:
        return None

def _setting_set(conn, cur, key, obj, max_chars):
    text = json.dumps(obj, separators=(",", ":"))
    if len(text) > max_chars:
        raise HTTPException(status_code=413, detail="Stored data is too large. Export the ledger and contact support.")
    if is_pg(conn):
        cur.execute(
            "INSERT INTO site_settings (setting_key, setting_value) VALUES (%s, %s) "
            "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value",
            (key, text)
        )
    else:
        cur.execute("INSERT OR REPLACE INTO site_settings (setting_key, setting_value) VALUES (?, ?)", (key, text))

def _num(v, lo, hi, name):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < lo or v > hi:
        raise HTTPException(status_code=422, detail=f"'{name}' must be a number between {lo} and {hi}.")
    return float(v)

def _validate_cfg(inc, base):
    cfg = _clone(base)
    w = inc.get("weights")
    if isinstance(w, dict):
        for k in ("services", "core", "headline"):
            if k in w:
                cfg["weights"][k] = _num(w[k], 0, 1, "weights." + k)
    if abs(sum(cfg["weights"].values()) - 1.0) > 0.001:
        raise HTTPException(status_code=422, detail="The three weights must add up to 1.00.")
    scalars = {"deadzoneThreshold": (0, 1), "standardThreshold": (0, 1), "coldEntryThreshold": (0, 1),
               "riskPerTradePct": (0.01, 5), "timeStopMinutes": (1, 120), "trapThreshold": (0, 1),
               "trapSpikePips": (0, 100), "killSwitchScore": (0, 1), "conflictThreshold": (0, 1),
               "maxSpikePips": (1, 500)}
    for k, (lo, hi) in scalars.items():
        if k in inc:
            cfg[k] = _num(inc[k], lo, hi, k)
    if not (cfg["deadzoneThreshold"] <= cfg["standardThreshold"] <= cfg["coldEntryThreshold"]):
        raise HTTPException(status_code=422, detail="Thresholds must satisfy: deadzone <= standard <= cold-entry.")
    pairs = inc.get("pairs")
    if isinstance(pairs, dict):
        limits = {"stopPips": (1, 500), "targetR": (0.5, 10), "pipValuePerLot": (0.01, 1000)}
        for code in cfg["pairs"]:
            p = pairs.get(code)
            if isinstance(p, dict):
                for k, (lo, hi) in limits.items():
                    if k in p:
                        cfg["pairs"][code][k] = _num(p[k], lo, hi, f"pairs.{code}.{k}")
    return cfg

def _load_cfg(cur, ph):
    saved = _setting_get(cur, ph, CPI_CONFIG_KEY)
    cfg = _clone(DECODER_CONFIG_DEFAULTS)
    if isinstance(saved, dict):
        try:
            cfg = _validate_cfg(saved, cfg)
        except HTTPException:
            pass
    return cfg

def _exit_time(cfg):
    hh, mm = (int(x) for x in cfg["releaseTimeCET"].split(":"))
    t = hh * 60 + mm + int(cfg["timeStopMinutes"])
    return f"{t // 60:02d}:{t % 60:02d} CET"

class CPIDecodeV2Req(BaseModel):
    proxy_signal: Optional[str] = None
    account_balance: float = 0.0
    headline_actual: float
    headline_forecast: float
    core_actual: float
    core_forecast: float
    services_actual: float = 0.0
    services_benchmark: float = 0.0
    services_basis: str = "NONE"      # FORECAST, PRIOR or NONE
    spike_1m_pips: float = 0.0        # EUR/USD, 11:01 close minus 10:59 close, in pips
    reclaimed: bool = False           # 11:01 candle reclaimed (or broke back through) the 10:59 price
    uk_news: bool = False
    risk_off: bool = False

def _norm_proxy(p):
    p = (p or "DO NOT TRADE").strip().upper()
    if p.startswith("DO NOT TRADE"):
        return "DO NOT TRADE"
    if p in PROXY_SIGNALS:
        return p
    raise HTTPException(status_code=422, detail="'proxy_signal' must be STRONG BUY EUR, STRONG SELL EUR or DO NOT TRADE.")

def _norm_basis(b):
    b = (b or "NONE").strip().upper()
    if b not in ("FORECAST", "PRIOR", "NONE"):
        raise HTTPException(status_code=422, detail="'services_basis' must be FORECAST, PRIOR or NONE.")
    return b

def _pair_plans(direction, classification, r, cfg):
    side = "BUY" if direction == "BUY" else "SELL"
    trap = classification == "CONFIRMED TRAP"
    exit_txt = _exit_time(cfg)
    plans = {}
    balance = r.account_balance
    for pair, code in PAIR_CODES.items():
        pc = cfg["pairs"][code]
        stop = pc["stopPips"]
        target = round(stop * pc["targetR"], 1)
        status, text = "TRADE", ""
        entry = (f"enter once the 1-minute candle closes back through the 10:59 CET price" if trap
                 else "enter on a 38.2%–50% pullback of the 11:01 CET 1-minute bar")
        if code == "EURUSD":
            if abs(r.spike_1m_pips) > cfg["maxSpikePips"]:
                status = "SKIP"
                text = f"SKIP EUR/USD — the first 1-minute spike ({abs(r.spike_1m_pips):g} pips) is over the {cfg['maxSpikePips']:g} pip limit, so the move is already done."
            else:
                text = (f"{side} EUR/USD (primary rate play): {entry}. Stop: {stop:g} pips beyond the "
                        f"{'spike extreme' if trap else '10:59 CET anchor'}. Target: {target:g} pips ({pc['targetR']:g}R). Hard exit at {exit_txt}.")
        elif code == "EURGBP":
            if r.uk_news:
                status = "SKIP"
                text = "SKIP EUR/GBP — UK high-impact news today, so the UK catalyst overrides the Euro print."
            else:
                text = (f"{side} EUR/GBP (policy divergence filter): {entry}. Tight {stop:g} pip stop, "
                        f"{target:g} pip target, time stop at {exit_txt}.")
        else:
            if side == "BUY" and r.risk_off:
                status = "SKIP"
                text = "SKIP EUR/JPY — a hot print is tanking equities (DAX down more than 0.5%), so JPY safe-haven buying will fight EUR strength."
            else:
                extra = " Risk-off supports this sell, but spreads are wide, so keep size small." if (side == "SELL" and r.risk_off) else ""
                text = (f"{side} EUR/JPY (risk-sentiment filter): {entry}. {stop:g} pip stop, "
                        f"{target:g} pip target, time stop at {exit_txt}.{extra}")
        plan = {"status": status, "text": text, "stop": stop, "target": target,
                "target_r": pc["targetR"], "pip_value": pc["pipValuePerLot"]}
        if status == "TRADE" and balance > 0:
            risk_cash = balance * cfg["riskPerTradePct"] / 100.0
            plan["lot"] = math.floor((risk_cash / (stop * pc["pipValuePerLot"])) * 100) / 100
        plans[pair] = plan
    return plans

def _cpi_decode_v2(r, proxy, cfg):
    EPS = 1e-9
    h = round(r.headline_actual - r.headline_forecast, 4)
    c = round(r.core_actual - r.core_forecast, 4)
    basis = _norm_basis(r.services_basis)
    s = None if basis == "NONE" else round(r.services_actual - r.services_benchmark, 4)
    w = cfg["weights"]
    if s is None:
        ecb = (w["core"] * c + w["headline"] * h) / (w["core"] + w["headline"])
    else:
        ecb = (w["services"] * s) + (w["core"] * c) + (w["headline"] * h)
    ecb = round(ecb, 4)
    min_th = cfg["coldEntryThreshold"] if proxy == "DO NOT TRADE" else cfg["standardThreshold"]
    T = cfg["trapThreshold"]
    ks = cfg["killSwitchScore"]
    contradicted = ((proxy == "STRONG BUY EUR" and ecb <= -ks + EPS) or (proxy == "STRONG SELL EUR" and ecb >= ks - EPS))
    s_bull = s is None or s >= T - EPS
    s_bear = s is None or s <= -T + EPS
    bull_pat = h <= -T + EPS and c >= T - EPS and s_bull and r.spike_1m_pips <= -cfg["trapSpikePips"] + EPS
    bear_pat = h >= T - EPS and c <= -T + EPS and s_bear and r.spike_1m_pips >= cfg["trapSpikePips"] - EPS

    direction, label, classification, summary = None, "STAND ASIDE", "STAND ASIDE", ""
    if bull_pat or bear_pat:
        d_word = "bullish" if bull_pat else "bearish"
        if r.reclaimed:
            direction = "BUY" if bull_pat else "SELL"
            label = f"CONFIRMED TRAP ({d_word.upper()} REVERSAL)"
            classification = "CONFIRMED TRAP"
            summary = (f"Headline {'missed' if bull_pat else 'beat'} but core"
                       f"{' and services' if s is not None else ''} pointed the other way, and the 1-minute candle has "
                       f"{'reclaimed' if bull_pat else 'broken back through'} the 10:59 CET price. Bias: {d_word} reversal.")
        else:
            label = "STAND ASIDE (TRAP PENDING)"
            summary = ("The divergence pattern is there, but the 1-minute candle has not "
                       f"{'reclaimed' if bull_pat else 'broken back through'} the 10:59 CET price. Wait for it or skip.")
    elif contradicted:
        label = "STAND ASIDE (PROXY INVALIDATED)"
        summary = f"The proxy said {proxy} but the print contradicts it."
    elif abs(ecb) < cfg["deadzoneThreshold"] - EPS or abs(ecb) < min_th - EPS:
        summary = (f"The blended ECB score ({ecb:+.2f}) is inside the noise zone"
                   f"{' (higher bar because the proxy said DO NOT TRADE)' if proxy == 'DO NOT TRADE' else ''}.")
    elif ((h > 0) != (c > 0)) and abs(h) >= cfg["conflictThreshold"] - EPS and abs(c) >= cfg["conflictThreshold"] - EPS:
        label = "STAND ASIDE (CONFLICTING DATA)"
        summary = "Headline and core point in opposite directions and the trap conditions are not met."
    elif ecb >= min_th - EPS and c > 0 and (s is None or s >= 0):
        direction, label, classification = "BUY", "CLEAN BEAT (BULLISH EUR)", "CLEAN BEAT"
        summary = f"Core{' and services' if s is not None else ''} beat and the blended ECB score is {ecb:+.2f}. Bias: bullish EUR."
    elif ecb <= -min_th + EPS and c < 0 and (s is None or s <= 0):
        direction, label, classification = "SELL", "CLEAN MISS (BEARISH EUR)", "CLEAN MISS"
        summary = f"Core{' and services' if s is not None else ''} missed and the blended ECB score is {ecb:+.2f}. Bias: bearish EUR."
    else:
        summary = "The print does not meet the clean beat or clean miss conditions."

    close_note = ("The proxy contradicts this print: close any pre-release position immediately."
                  if contradicted else "")
    return {
        "label": label, "classification": classification, "direction": direction,
        "ecb_score": ecb, "min_threshold": min_th, "h_surp": h, "c_surp": c, "s_surp": s,
        "services_basis": basis, "summary": summary, "close_note": close_note,
        "proxy_signal": proxy, "spike_1m_pips": r.spike_1m_pips, "reclaimed": bool(r.reclaimed),
        "uk_news": bool(r.uk_news), "risk_off": bool(r.risk_off),
        "risk_pct": cfg["riskPerTradePct"], "exit_time": _exit_time(cfg),
        "pairs": _pair_plans(direction, classification, r, cfg) if direction else {},
    }

def _client_details(res):
    """Everything a member may see: the verdict and plain-language plans. No lots, balance, score or thresholds."""
    return {
        "label": res["label"], "classification": res["classification"], "direction": res["direction"],
        "h_surp": res["h_surp"], "c_surp": res["c_surp"], "s_surp": res["s_surp"],
        "services_basis": res["services_basis"], "summary": res["summary"], "close_note": res["close_note"],
        "risk_pct": res["risk_pct"], "exit_time": res["exit_time"],
        "pairs": {p: {k: v for k, v in plan.items() if k != "lot"} for p, plan in res["pairs"].items()},
    }

def _calc_r(row):
    out = row.get("outcome")
    if out not in ("WIN", "LOSS", "TIME_EXIT"):
        return None
    stop = row.get("stop_pips") or 0
    net = row.get("net_pips")
    if net is not None and stop:
        return round(net / stop, 2)
    if out == "WIN":
        return float(row.get("target_r") or 0)
    if out == "LOSS":
        return -1.0
    return 0.0

def _ledger_rows(res, release_utc, cfg, decode_ts):
    date = release_utc[:10]
    rows = {}
    for pair, code in PAIR_CODES.items():
        plan = res["pairs"].get(pair)
        if res["classification"] == "STAND ASIDE":
            outcome, plan_status = "NO_SIGNAL", "NONE"
        elif plan and plan["status"] == "SKIP":
            outcome, plan_status = "SKIPPED", "SKIP"
        else:
            outcome, plan_status = "PENDING", "TRADE"
        rows[f"{date}|{code}"] = {
            "id": f"{date}|{code}", "release_date": date, "release_utc": release_utc, "pair": pair,
            "proxy_signal": res["proxy_signal"], "classification": res["classification"], "label": res["label"],
            "ecb_score": res["ecb_score"], "h_surp": res["h_surp"], "c_surp": res["c_surp"], "s_surp": res["s_surp"],
            "services_basis": res["services_basis"], "spike_1m_pips": res["spike_1m_pips"],
            "reclaimed": res["reclaimed"], "uk_news": res["uk_news"], "risk_off": res["risk_off"],
            "plan_status": plan_status, "outcome": outcome, "net_pips": None, "r_multiple": None,
            "stop_pips": cfg["pairs"][code]["stopPips"], "target_r": cfg["pairs"][code]["targetR"],
            "manual": False, "decoded_at": decode_ts, "logged_at": None, "config": cfg,
        }
    return rows

def _merge_ledger(ledger, new_rows):
    for rid, row in new_rows.items():
        old = ledger.get(rid)
        if old and old.get("manual"):
            for k in ("outcome", "net_pips", "r_multiple", "logged_at", "manual"):
                row[k] = old.get(k)
        ledger[rid] = row
    if len(ledger) > CPI_LEDGER_MAX_ROWS:
        for rid in sorted(ledger, key=lambda k: ledger[k].get("release_date", ""))[: len(ledger) - CPI_LEDGER_MAX_ROWS]:
            del ledger[rid]

def _ledger_stats(rows):
    out = {}
    for cls in ("CLEAN BEAT", "CLEAN MISS", "CONFIRMED TRAP"):
        done = [r for r in rows if r.get("classification") == cls and r.get("outcome") in ("WIN", "LOSS", "TIME_EXIT")]
        n = len(done)
        wins = sum(1 for r in done if r["outcome"] == "WIN")
        rs = [r["r_multiple"] for r in done if r.get("r_multiple") is not None]
        out[cls] = {
            "n": n, "wins": wins, "win_rate": round(wins / n * 100, 1) if n else None,
            "net_pips": round(sum(r.get("net_pips") or 0 for r in done), 1),
            "avg_r": round(sum(rs) / len(rs), 2) if rs else None, "warning": False,
        }
    trap = out["CONFIRMED TRAP"]
    trap["warning"] = trap["n"] >= 5 and trap["win_rate"] is not None and trap["win_rate"] < 45
    return {
        "by_class": out,
        "pending": sum(1 for r in rows if r.get("outcome") == "PENDING"),
        "skipped": sum(1 for r in rows if r.get("outcome") == "SKIPPED"),
        "no_signal": sum(1 for r in rows if r.get("outcome") == "NO_SIGNAL"),
        "releases": len({r.get("release_date") for r in rows}),
    }

def _release_for(events, event_id, supplied):
    if supplied:
        return _parse_release(supplied).strftime("%Y-%m-%dT%H:%M:%SZ")
    ev = events.get(event_id) or events.get("EUR_CPI")
    if ev and ev.get("release_utc"):
        return ev["release_utc"]
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

@app.get("/api/admin/cpi-config")
def get_cpi_config(admin: str = Depends(require_admin)):
    conn = get_db_conn(); cur = conn.cursor()
    try:
        return {"config": _load_cfg(cur, ph_for(conn)), "defaults": DECODER_CONFIG_DEFAULTS}
    finally:
        cur.close(); conn.close()

class CPIConfigReq(BaseModel):
    config: dict

@app.post("/api/admin/cpi-config")
def save_cpi_config(req: CPIConfigReq, admin: str = Depends(require_admin)):
    with _CPI_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            cfg = _validate_cfg(req.config, _load_cfg(cur, ph))
            _setting_set(conn, cur, CPI_CONFIG_KEY, cfg, 20_000)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception as e:
            conn.rollback(); log.exception("Saving decoder config failed")
            raise HTTPException(status_code=500, detail=f"Could not save the config: {_first_line(e)}")
        finally:
            cur.close(); conn.close()
    log.info("CPI decoder config updated by admin")
    return {"status": "ok", "config": cfg}

@app.post("/api/admin/cpi-decode")
def cpi_decode(req: CPIDecodeV2Req, admin: str = Depends(require_admin)):
    check_numbers(req)
    proxy = _norm_proxy(req.proxy_signal)
    conn = get_db_conn(); cur = conn.cursor()
    try:
        cfg = _load_cfg(cur, ph_for(conn))
    finally:
        cur.close(); conn.close()
    res = _cpi_decode_v2(req, proxy, cfg)
    res["config_used"] = cfg   # admin only
    return res

class PublishCPIDecodeReq(BaseModel):
    event_id: str
    inputs: CPIDecodeV2Req

@app.post("/api/admin/publish-cpi-decode")
def publish_cpi_decode(req: PublishCPIDecodeReq, admin: str = Depends(require_admin)):
    """Decode on the server with the saved config, send the plain-language result to the client card
    and write the release into the ledger (so every released decode is accounted for)."""
    check_numbers(req.inputs)
    if _event_module(req.event_id, "EUR") != "CPI":
        raise HTTPException(status_code=422, detail="This decoder is for the EUR CPI event only.")
    with _EVENTS_LOCK, _CPI_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            events = _read_events(cur, ph)
            ev = events.get(req.event_id)
            if not ev:
                raise HTTPException(status_code=404, detail="Schedule or release this event first, then publish the decoded result.")
            cfg = _load_cfg(cur, ph)
            proxy = _norm_proxy(req.inputs.proxy_signal or (ev.get("result") or {}).get("signal"))
            res = _cpi_decode_v2(req.inputs, proxy, cfg)
            ts = _utc_iso()
            plan_line = res["summary"] + ((" " + res["close_note"]) if res["close_note"] else "")
            ev["decoded"] = {"verdict": res["label"], "plan": plan_line, "updated_at": ts, "details": _client_details(res)}
            events[req.event_id] = ev
            _write_events(conn, cur, events)
            _release_touch(conn, cur, ev, res["label"], ts)
            ledger = _setting_get(cur, ph, CPI_LEDGER_KEY) or {}
            _merge_ledger(ledger, _ledger_rows(res, ev["release_utc"], cfg, ts))
            _setting_set(conn, cur, CPI_LEDGER_KEY, ledger, CPI_LEDGER_MAX_CHARS)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception as e:
            conn.rollback(); log.exception("Publishing CPI decode failed")
            raise HTTPException(status_code=500, detail=f"Could not publish the decoded result: {_first_line(e)}")
        finally:
            cur.close(); conn.close()
    log.info("CPI decode published and ledgered: %s", req.event_id)
    _notify_telegram_release(
        "Eurozone CPI", "EUR", "POST-RELEASE DECODE", res["label"], req.event_id
    )
    return {"status": "ok", "label": res["label"]}

class CPILogReq(BaseModel):
    pair: str
    outcome: str
    net_pips: Optional[float] = None
    release_utc: Optional[str] = None
    release_date: Optional[str] = None
    inputs: Optional[CPIDecodeV2Req] = None

@app.post("/api/admin/cpi-ledger/log")
def cpi_ledger_log(req: CPILogReq, admin: str = Depends(require_admin)):
    pair = req.pair.strip().upper().replace("/", "")
    code_to_pair = {v: k for k, v in PAIR_CODES.items()}
    if pair not in code_to_pair:
        raise HTTPException(status_code=422, detail="'pair' must be EUR/USD, EUR/GBP or EUR/JPY.")
    outcome = req.outcome.strip().upper()
    if outcome not in CPI_OUTCOMES:
        raise HTTPException(status_code=422, detail="'outcome' must be WIN, LOSS, TIME_EXIT or SKIPPED.")
    net = req.net_pips
    if outcome == "SKIPPED":
        net = 0.0
    elif net is not None:
        net = _num(net, -1000, 1000, "net_pips")
    with _EVENTS_LOCK, _CPI_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            ledger = _setting_get(cur, ph, CPI_LEDGER_KEY) or {}
            events = _read_events(cur, ph)
            if req.release_date:
                date = req.release_date.strip()
                if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
                    raise HTTPException(status_code=422, detail="'release_date' must look like 2026-12-01.")
                release_utc = date + "T00:00:00Z"
            else:
                release_utc = _release_for(events, "EUR_CPI", req.release_utc)
            if req.inputs is not None:
                check_numbers(req.inputs)
                cfg = _load_cfg(cur, ph)
                proxy = _norm_proxy(req.inputs.proxy_signal or ((events.get("EUR_CPI") or {}).get("result") or {}).get("signal"))
                res = _cpi_decode_v2(req.inputs, proxy, cfg)
                _merge_ledger(ledger, _ledger_rows(res, release_utc, cfg, _utc_iso()))
            rid = f"{release_utc[:10]}|{pair}"
            row = ledger.get(rid)
            if not row:
                raise HTTPException(status_code=404, detail="No ledger row for that release and pair. Decode the release first.")
            if net is None:  # no pips typed: use the planned outcome so the pip totals stay meaningful
                stop = row.get("stop_pips") or 0
                net = {"WIN": round(stop * (row.get("target_r") or 0), 1), "LOSS": -float(stop)}.get(outcome, 0.0)
            row["outcome"], row["net_pips"] = outcome, net
            row["r_multiple"] = _calc_r(row)
            row["manual"], row["logged_at"] = True, _utc_iso()
            _setting_set(conn, cur, CPI_LEDGER_KEY, ledger, CPI_LEDGER_MAX_CHARS)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception as e:
            conn.rollback(); log.exception("Ledger log failed")
            raise HTTPException(status_code=500, detail=f"Could not save the log: {_first_line(e)}")
        finally:
            cur.close(); conn.close()
    return {"status": "ok", "id": rid, "outcome": outcome, "net_pips": net, "r_multiple": row["r_multiple"]}

def _read_ledger_rows():
    conn = get_db_conn(); cur = conn.cursor()
    try:
        ledger = _setting_get(cur, ph_for(conn), CPI_LEDGER_KEY) or {}
    finally:
        cur.close(); conn.close()
    return sorted(ledger.values(), key=lambda r: (r.get("release_date", ""), r.get("pair", "")), reverse=True)

@app.get("/api/admin/cpi-ledger")
def cpi_ledger(response: Response, admin: str = Depends(require_admin)):
    response.headers["Cache-Control"] = "no-store"
    rows = _read_ledger_rows()
    return {"rows": rows[:200], "total_rows": len(rows), "stats": _ledger_stats(rows)}

CSV_COLUMNS = ["release_date", "release_utc", "pair", "proxy_signal", "classification", "label", "ecb_score",
               "h_surp", "c_surp", "s_surp", "services_basis", "spike_1m_pips", "reclaimed", "uk_news", "risk_off",
               "plan_status", "outcome", "net_pips", "r_multiple", "stop_pips", "target_r", "decoded_at", "logged_at", "config_json"]

def _csv_cell(v):
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@"):
        return "'" + v   # stops spreadsheet formula injection in text cells
    return "" if v is None else v

@app.get("/api/admin/cpi-ledger.csv")
def cpi_ledger_csv(admin: str = Depends(require_admin)):
    rows = list(reversed(_read_ledger_rows()))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for r in rows:
        line = []
        for col in CSV_COLUMNS:
            line.append(json.dumps(r.get("config"), separators=(",", ":")) if col == "config_json" else _csv_cell(r.get(col)))
        w.writerow(line)
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="cpi_decoder_ledger.csv"', "Cache-Control": "no-store"})

# ---------------------------------------------------------------------------
# Release Ledger (all news): was each release a HIT, MISS or TRAP versus our projection?
# One row per release date + event, stored in site_settings. Rows are created when the projection
# is released and completed when the decoder result is sent to clients.
# ---------------------------------------------------------------------------
REL_LEDGER_KEY = "release_ledger"
REL_LEDGER_MAX_ROWS = 3000
REL_LEDGER_MAX_CHARS = 3_000_000
REL_RESULTS = ("HIT", "MISS", "TRAP", "INLINE", "NO CALL")
REL_OUTCOMES = ("PENDING", "WIN", "LOSS", "BUFFER SKIP")
BULL_WORDS = ("USD BULLISH", "USD SURGE", "HAWKISH BREAKOUT", "GBP BULLISH", "EUR BULLISH", "BULLISH EUR", "CAD BULLISH", "AUD BULLISH")
BEAR_WORDS = ("USD BEARISH", "USD DROP", "DOVISH RALLY", "GBP BEARISH", "EUR BEARISH", "BEARISH EUR", "CAD BEARISH", "AUD BEARISH")

def _projected_dir(result):
    bias = str((result or {}).get("bias", "")).upper()
    if bias in ("HOTTER", "HAWKISH", "BULLISH"):
        return "BULLISH"
    if bias in ("COOLER", "DOVISH", "BEARISH"):
        return "BEARISH"
    return "NONE"

def _actual_dir(verdict):
    v = str(verdict or "").upper()
    if v.startswith("STAND ASIDE"):
        return "NEUTRAL"
    if "TRAP" in v:
        return "TRAP"
    bull = any(w in v for w in BULL_WORDS)
    bear = any(w in v for w in BEAR_WORDS)
    if bull and not bear:
        return "BULLISH"
    if bear and not bull:
        return "BEARISH"
    return "NEUTRAL"

def _call_result(projected, actual):
    if actual is None:
        return "PENDING"
    if actual == "TRAP":
        return "TRAP"
    if projected == "NONE":
        return "NO CALL"
    if actual == "NEUTRAL":
        return "INLINE"
    return "HIT" if projected == actual else "MISS"

def _release_touch(conn, cur, ev, verdict=None, ts=None):
    """Create or update the ledger row for this release. The caller holds the locks and commits."""
    ph = ph_for(conn)
    ledger = _setting_get(cur, ph, REL_LEDGER_KEY) or {}
    date = str(ev.get("release_utc", ""))[:10]
    rid = f"{date}|{ev.get('event_id')}"
    res = ev.get("result") or {}
    row = ledger.get(rid)
    if row is None:
        row = {"id": rid, "release_date": date, "release_utc": ev.get("release_utc"), "event_id": ev.get("event_id"),
               "currency": ev.get("currency"), "module": ev.get("module"), "title": ev.get("title"),
               "decoder_verdict": None, "actual": None, "result": "PENDING", "manual": False,
               "outcome": "PENDING", "projected_at": None, "decoded_at": None}
    row.setdefault("outcome", "PENDING")
    if ev.get("released") or row.get("projected") is None:
        row["projected"] = _projected_dir(res)
        row["projection_label"] = str(res.get("signal") or res.get("verdict") or res.get("bias") or "")[:120]
        row["projection_score"] = res.get("score")
        row["projection_summary"] = str(res.get("summary") or "")[:300]
        row["projected_at"] = ev.get("updated_at") or _utc_iso()
    if verdict is not None:
        row["decoder_verdict"] = str(verdict)[:300]
        row["actual"] = _actual_dir(verdict)
        row["decoded_at"] = ts or _utc_iso()
    if not row.get("manual"):
        row["result"] = _call_result(row.get("projected", "NONE"), row.get("actual"))
    ledger[rid] = row
    if len(ledger) > REL_LEDGER_MAX_ROWS:
        for k in sorted(ledger, key=lambda x: ledger[x].get("release_date", ""))[: len(ledger) - REL_LEDGER_MAX_ROWS]:
            del ledger[k]
    _setting_set(conn, cur, REL_LEDGER_KEY, ledger, REL_LEDGER_MAX_CHARS)

def _release_stats(rows):
    def blank():
        return {"releases": 0, "HIT": 0, "MISS": 0, "TRAP": 0, "INLINE": 0, "NO CALL": 0, "PENDING": 0, "hit_rate": None}
    out = {"ALL": blank()}
    for r in rows:
        key = f"{r.get('currency')}_{r.get('module')}"
        for k in (key, "ALL"):
            b = out.setdefault(k, blank())
            b["releases"] += 1
            b[r.get("result", "PENDING")] = b.get(r.get("result", "PENDING"), 0) + 1
    for b in out.values():
        scored = b["HIT"] + b["MISS"]
        b["hit_rate"] = round(b["HIT"] / scored * 100, 1) if scored else None
    return out

def _read_release_rows():
    conn = get_db_conn(); cur = conn.cursor()
    try:
        ledger = _setting_get(cur, ph_for(conn), REL_LEDGER_KEY) or {}
    finally:
        cur.close(); conn.close()
    rows = list(ledger.values())
    for row in rows:
        row.setdefault("outcome", "PENDING")
    return sorted(rows, key=lambda r: (r.get("release_date", ""), r.get("event_id", "")), reverse=True)

@app.get("/api/admin/release-diagnostics")
def release_diagnostics(admin: str = Depends(require_admin)):
    conn = get_db_conn(); cur = conn.cursor()
    try:
        ph = ph_for(conn)
        ledger = _setting_get(cur, ph, REL_LEDGER_KEY) or {}
        history = _setting_get(cur, ph, MACRO_HISTORY_KEY) or {}
    finally:
        cur.close(); conn.close()
    if not isinstance(ledger, dict):
        ledger = {}
    if not isinstance(history, dict):
        history = {}
    history_counts = {
        event_id: len(entries) if isinstance(entries, list) else 0
        for event_id, entries in history.items()
    }
    grouped = defaultdict(list)
    for row in ledger.values():
        if not isinstance(row, dict):
            continue
        event_id = str(row.get("event_id") or f"{row.get('currency', '')}_{row.get('module', '')}")
        grouped[event_id].append(row)
    for event_id in history_counts:
        grouped.setdefault(event_id, [])

    def summarize(rows, history_count=0):
        hits = [row for row in rows if str(row.get("result", "")).upper() == "HIT"]
        misses = [row for row in rows if str(row.get("result", "")).upper() == "MISS"]
        traps = [row for row in rows if str(row.get("result", "")).upper() == "TRAP"]
        scored = len(hits) + len(misses)
        completed = scored + len(traps)

        def average_score(selected):
            values = []
            for row in selected:
                try:
                    value = float(row.get("projection_score"))
                except (TypeError, ValueError):
                    continue
                if math.isfinite(value):
                    values.append(value)
            return round(sum(values) / len(values), 2) if values else None

        return {
            "total_scored_calls": scored,
            "hit_count": len(hits),
            "miss_count": len(misses),
            "trap_count": len(traps),
            "hit_rate_pct": round(len(hits) / scored * 100, 1) if scored else None,
            "trap_rate_pct": round(len(traps) / completed * 100, 1) if completed else None,
            "average_hit_score": average_score(hits),
            "average_miss_score": average_score(misses),
            "history_entries": history_count,
        }

    all_rows = [row for rows in grouped.values() for row in rows]
    overall = summarize(all_rows, sum(history_counts.values()))
    catalysts = []
    insights = []
    for event_id, rows in sorted(grouped.items()):
        metrics = summarize(rows, history_counts.get(event_id, 0))
        catalysts.append({"event_id": event_id, **metrics})
        if metrics["total_scored_calls"] >= 5 and metrics["hit_rate_pct"] < 50:
            insights.append(
                f"{event_id} is below 50% accuracy across {metrics['total_scored_calls']} scored calls. "
                "Review its input quality and consider tightening its no-trade gate before changing the model."
            )
        elif (
            metrics["total_scored_calls"] >= 5
            and metrics["average_miss_score"] is not None
            and metrics["average_hit_score"] is not None
            and abs(metrics["average_miss_score"]) >= abs(metrics["average_hit_score"])
        ):
            insights.append(
                f"{event_id} misses have at least as much average score magnitude as hits; "
                "review calibration and whether a wider gate would avoid weak calls."
            )
    if not insights:
        if overall["total_scored_calls"] < 5:
            insights.append("Collect at least five HIT/MISS outcomes before drawing a reliable calibration conclusion.")
        else:
            insights.append("No catalyst currently meets the low-hit-rate warning threshold; continue monitoring the sample.")
    return {"overall": overall, "catalysts": catalysts, "insights": insights}

@app.get("/api/admin/release-ledger")
def release_ledger(response: Response, admin: str = Depends(require_admin)):
    response.headers["Cache-Control"] = "no-store"
    rows = _read_release_rows()
    return {"rows": rows[:300], "total_rows": len(rows), "stats": _release_stats(rows)}

class ReleaseOverrideReq(BaseModel):
    id: str
    result: str

class ReleaseOutcomeReq(BaseModel):
    id: str
    outcome: str

@app.post("/api/admin/release-ledger/outcome")
def release_ledger_outcome(req: ReleaseOutcomeReq, admin: str = Depends(require_admin)):
    outcome = req.outcome.strip().upper()
    if outcome not in REL_OUTCOMES:
        raise HTTPException(status_code=422, detail="'outcome' must be PENDING, WIN, LOSS or BUFFER SKIP.")
    with _CPI_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            ledger = _setting_get(cur, ph, REL_LEDGER_KEY) or {}
            row = ledger.get(req.id)
            if not row:
                raise HTTPException(status_code=404, detail="That release is not in the ledger.")
            row["outcome"] = outcome
            _setting_set(conn, cur, REL_LEDGER_KEY, ledger, REL_LEDGER_MAX_CHARS)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception as e:
            conn.rollback(); log.exception("Ledger outcome update failed")
            raise HTTPException(status_code=500, detail=f"Could not save the outcome: {_first_line(e)}")
        finally:
            cur.close(); conn.close()
    return {"status": "ok", "id": req.id, "outcome": outcome}

@app.post("/api/admin/release-ledger/override")
def release_ledger_override(req: ReleaseOverrideReq, admin: str = Depends(require_admin)):
    result = req.result.strip().upper()
    if result not in REL_RESULTS:
        raise HTTPException(status_code=422, detail="'result' must be HIT, MISS, TRAP, INLINE or NO CALL.")
    with _CPI_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            ledger = _setting_get(cur, ph, REL_LEDGER_KEY) or {}
            row = ledger.get(req.id)
            if not row:
                raise HTTPException(status_code=404, detail="That release is not in the ledger.")
            row["result"], row["manual"] = result, True
            _setting_set(conn, cur, REL_LEDGER_KEY, ledger, REL_LEDGER_MAX_CHARS)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception as e:
            conn.rollback(); log.exception("Ledger override failed")
            raise HTTPException(status_code=500, detail=f"Could not save the change: {_first_line(e)}")
        finally:
            cur.close(); conn.close()
    return {"status": "ok", "id": req.id, "result": result}

REL_CSV_COLUMNS = ["release_date", "release_utc", "event_id", "currency", "module", "title", "projected",
                   "projection_label", "projection_score", "decoder_verdict", "actual", "result", "outcome", "manual",
                   "projected_at", "decoded_at"]

@app.get("/api/admin/release-ledger.csv")
def release_ledger_csv(admin: str = Depends(require_admin)):
    rows = list(reversed(_read_release_rows()))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(REL_CSV_COLUMNS)
    for r in rows:
        w.writerow([_csv_cell(r.get(c)) for c in REL_CSV_COLUMNS])
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="release_ledger.csv"', "Cache-Control": "no-store"})

# ---------------------------------------------------------------------------
# Payments (PayHero M-Pesa Till) + per-event access + sign-up abuse checks
# Nothing here changes behaviour until the admin turns payments ON in the Payments card.
# Everything is stored in site_settings (no schema change). Provider credentials come from environment settings.
# ---------------------------------------------------------------------------
PAYHERO_AUTH_TOKEN = os.getenv("PAYHERO_AUTH_TOKEN", "").strip()
PAYHERO_CHANNEL_ID = os.getenv("PAYHERO_CHANNEL_ID", "").strip()
PAYHERO_CALLBACK_SECRET = os.getenv("PAYHERO_CALLBACK_SECRET", "").strip()
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
_TELEGRAM_EXECUTOR = ThreadPoolExecutor(max_workers=2)
PAYHERO_BASE_URL = "https://backend.payhero.co.ke/api/v2"
PAY_CFG_KEY = "pay_config"
PAY_PAYMENTS_KEY = "pay_payments"
PAY_FREE_KEY = "pay_free_ids"
PAY_DENIED_KEY = "pay_denied"
SIGNUP_META_KEY = "signup_meta"
PAY_CFG_DEFAULT = {"enabled": False, "price_kes": 400, "free_first_event": True}
PAY_MAX_PAYMENTS = 6000
PAY_STORE_CHARS = 5_000_000
_PAY_LOCK = threading.Lock()
REFERRAL_LEDGER_KEY = "referral_ledger"

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "guerrillamail.net", "guerrillamail.org", "10minutemail.com",
    "10minutemail.net", "tempmail.com", "temp-mail.org", "temp-mail.io", "yopmail.com", "yopmail.net",
    "throwawaymail.com", "trashmail.com", "trashmail.net", "sharklasers.com", "getnada.com", "maildrop.cc",
    "dispostable.com", "fakeinbox.com", "mintemail.com", "mohmal.com", "emailondeck.com", "mailnesia.com",
    "tempr.email", "discard.email", "spambox.us", "mytemp.email", "burnermail.io", "inboxkitten.com",
    "moakt.com", "tmpmail.org", "tmail.ws", "tempail.com", "tempinbox.com", "mailcatch.com", "spamgourmet.com",
    "getairmail.com", "mailforspam.com", "mail-temp.com", "emailfake.com", "fakemail.net", "luxusmail.org",
    "33mail.com", "anonbox.net", "grr.la", "guerrillamailblock.com", "pokemail.net", "tempmailo.com",
}

def _norm_email(email: str) -> str:
    local, _, domain = (email or "").strip().lower().partition("@")
    local = local.split("+", 1)[0]
    if domain in ("gmail.com", "googlemail.com"):
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}"

def _phone_key(phone: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    return digits[-9:] if len(digits) >= 9 else ""

def _screen_signup(email: str):
    if email.rsplit("@", 1)[-1] in DISPOSABLE_DOMAINS:
        raise HTTPException(status_code=400, detail="Please use a permanent email address. Temporary email services are not accepted.")

def _record_signup(email: str, whatsapp: str, ip: str):
    """Remember where each account came from, for the admin review list. Never blocks a sign-up."""
    try:
        with _PAY_LOCK:
            conn = get_db_conn(); cur = conn.cursor()
            try:
                ph = ph_for(conn)
                meta = _setting_get(cur, ph, SIGNUP_META_KEY) or {}
                meta[email] = {"ip": ip, "norm": _norm_email(email), "phone": _phone_key(whatsapp), "at": _utc_iso()}
                if len(meta) > 15000:
                    for k in sorted(meta, key=lambda x: meta[x].get("at", ""))[: len(meta) - 15000]:
                        del meta[k]
                _setting_set(conn, cur, SIGNUP_META_KEY, meta, PAY_STORE_CHARS)
                conn.commit()
            finally:
                cur.close(); conn.close()
    except Exception:
        log.exception("Could not record sign-up details")

def _referral_code(email: str) -> str:
    return "am" + hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:6]

def _referral_ledger_read(cur, ph) -> dict:
    data = _setting_get(cur, ph, REFERRAL_LEDGER_KEY)
    if not isinstance(data, dict):
        data = {}
    for key in ("codes", "attributions", "credits", "awarded"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    return data

def _record_referral_signup(email: str, whatsapp: str, ip: str, referral_code: Optional[str]):
    email = email.strip().lower()
    referral_code = (referral_code or "").strip().lower()
    if referral_code and not re.fullmatch(r"am[0-9a-f]{6}", referral_code):
        log.info("Ignoring malformed referral code during registration.")
        referral_code = ""
    try:
        with _PAY_LOCK:
            conn = get_db_conn(); cur = conn.cursor()
            try:
                ph = ph_for(conn)
                ledger = _referral_ledger_read(cur, ph)
                codes = ledger["codes"]
                codes[email] = _referral_code(email)
                ledger["credits"].setdefault(email, 0)
                if referral_code:
                    cur.execute("SELECT email, whatsapp FROM users")
                    referrer_row = next(
                        (row for row in cur.fetchall() if _referral_code(row["email"]) == referral_code),
                        None,
                    )
                    if referrer_row:
                        referrer = referrer_row["email"].strip().lower()
                        codes[referrer] = referral_code
                        signup_meta = _setting_get(cur, ph, SIGNUP_META_KEY) or {}
                        ref_meta = signup_meta.get(referrer, {})
                        referrer_phone = _phone_key(referrer_row["whatsapp"])
                        referred_meta = {
                            "ip": ip, "phone": _phone_key(whatsapp), "norm": _norm_email(email)
                        }
                        same_identity = (
                            referrer == email
                            or _norm_email(referrer) == referred_meta["norm"]
                            or (referrer_phone and referred_meta["phone"] and
                                referrer_phone == referred_meta["phone"])
                            or (ref_meta.get("norm") and ref_meta.get("norm") == referred_meta["norm"])
                            or (ref_meta.get("phone") and referred_meta["phone"] and
                                ref_meta.get("phone") == referred_meta["phone"])
                            or (ref_meta.get("ip") not in (None, "", "unknown") and ip not in ("", "unknown") and
                                ref_meta.get("ip") == ip)
                        )
                        if not same_identity and email not in ledger["attributions"]:
                            ledger["attributions"][email] = {
                                "referrer": referrer, "code": referral_code, "status": "PENDING",
                                "created_at": _utc_iso(),
                            }
                _setting_set(conn, cur, REFERRAL_LEDGER_KEY, ledger, PAY_STORE_CHARS)
                conn.commit()
            finally:
                cur.close(); conn.close()
    except Exception:
        log.exception("Could not save referral attribution")

def _referral_profile(email: str, base_url: str) -> dict:
    email = email.strip().lower()
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            ledger = _referral_ledger_read(cur, ph)
            code = _referral_code(email)
            changed = ledger["codes"].get(email) != code
            ledger["codes"][email] = code
            if email not in ledger["credits"]:
                ledger["credits"][email] = 0
                changed = True
            credits = ledger["credits"].get(email, 0)
            if isinstance(credits, bool) or not isinstance(credits, int) or credits < 0:
                credits = 0
                ledger["credits"][email] = credits
                changed = True
            if changed:
                _setting_set(conn, cur, REFERRAL_LEDGER_KEY, ledger, PAY_STORE_CHARS)
                conn.commit()
            return {
                "referral_code": code,
                "referral_link": f"{base_url.rstrip('/')}/?ref={code}",
                "referral_credits": credits,
            }
        finally:
            cur.close(); conn.close()

def _try_referral_grant(email: str, ev: dict) -> Optional[bool]:
    """Consume one earned referral credit and grant the event in one locked transaction."""
    email = email.strip().lower()
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            ekey = _event_key(ev)
            grants = _grants_read(cur, ph, email)
            if ekey in grants:
                return None
            ledger = _referral_ledger_read(cur, ph)
            credits = ledger["credits"].get(email, 0)
            if isinstance(credits, bool) or not isinstance(credits, int) or credits < 1:
                return False
            now = _utc_iso()
            ledger["credits"][email] = credits - 1
            _grant_access(conn, cur, ph, email, ekey, {
                "type": "REFERRAL", "at": now, "event_id": ev.get("event_id")
            })
            _setting_set(conn, cur, REFERRAL_LEDGER_KEY, ledger, PAY_STORE_CHARS)
            conn.commit()
            return True
        except Exception:
            conn.rollback()
            log.exception("Referral event grant failed")
            return False
        finally:
            cur.close(); conn.close()

def _award_referral_credit(conn, cur, ph, referred_email: str, now: str):
    referred_email = referred_email.strip().lower()
    ledger = _referral_ledger_read(cur, ph)
    attribution = ledger["attributions"].get(referred_email)
    if not isinstance(attribution, dict) or attribution.get("status") != "PENDING":
        return
    referrer = str(attribution.get("referrer", "")).strip().lower()
    signup_meta = _setting_get(cur, ph, SIGNUP_META_KEY) or {}
    ref_meta = signup_meta.get(referrer, {})
    referred_meta = signup_meta.get(referred_email, {})
    cur.execute(f"SELECT whatsapp FROM users WHERE email = {ph}", (referrer,))
    referrer_row = cur.fetchone()
    cur.execute(f"SELECT whatsapp FROM users WHERE email = {ph}", (referred_email,))
    referred_row = cur.fetchone()
    referrer_phone = _phone_key(referrer_row["whatsapp"]) if referrer_row else ""
    referred_phone = _phone_key(referred_row["whatsapp"]) if referred_row else ""
    same_identity = (
        not referrer or referrer == referred_email
        or _norm_email(referrer) == _norm_email(referred_email)
        or (referrer_phone and referred_phone and referrer_phone == referred_phone)
        or (ref_meta.get("norm") and ref_meta.get("norm") == referred_meta.get("norm"))
        or (ref_meta.get("phone") and referred_meta.get("phone") and ref_meta.get("phone") == referred_meta.get("phone"))
        or (ref_meta.get("ip") not in (None, "", "unknown") and
            referred_meta.get("ip") not in (None, "", "unknown") and
            ref_meta.get("ip") == referred_meta.get("ip"))
    )
    attribution["status"] = "BLOCKED" if same_identity else "CREDITED"
    attribution["completed_at"] = now
    if same_identity:
        attribution["reason"] = "matching account identity"
    else:
        current = ledger["credits"].get(referrer, 0)
        if isinstance(current, bool) or not isinstance(current, int) or current < 0:
            current = 0
        ledger["credits"][referrer] = current + 1
        ledger["awarded"][referred_email] = {"referrer": referrer, "at": now}
    _setting_set(conn, cur, REFERRAL_LEDGER_KEY, ledger, PAY_STORE_CHARS)

def _send_telegram_release(title: str, currency: str, stage: str, bias_or_verdict: str, event_id: str):
    if not (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID):
        return
    url = f"{PUBLIC_BASE_URL}/?event={event_id}" if PUBLIC_BASE_URL else f"/?event={event_id}"
    message = (
        f"🏛️ A&M Group Release Alert\n"
        f"Event: {currency} — {title}\n"
        f"Stage: {stage}\n"
        f"Signal: {bias_or_verdict}\n"
        f"Open terminal: {url}"
    )
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": message, "disable_web_page_preview": True},
            timeout=5,
        )
        response.raise_for_status()
    except Exception:
        log.warning("Telegram release alert could not be delivered for %s.", event_id)

def _notify_telegram_release(title: str, currency: str, stage: str, bias_or_verdict: str, event_id: str = ""):
    if not (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID):
        return
    try:
        _TELEGRAM_EXECUTOR.submit(
            _send_telegram_release, title, currency, stage, bias_or_verdict, event_id
        )
    except Exception:
        log.warning("Telegram release alert could not be queued for %s.", event_id)

def _pay_cfg_read(cur, ph):
    cfg = dict(PAY_CFG_DEFAULT)
    saved = _setting_get(cur, ph, PAY_CFG_KEY)
    if isinstance(saved, dict):
        if isinstance(saved.get("enabled"), bool):
            cfg["enabled"] = saved["enabled"]
        if isinstance(saved.get("free_first_event"), bool):
            cfg["free_first_event"] = saved["free_first_event"]
        p = saved.get("price_kes")
        if isinstance(p, (int, float)) and not isinstance(p, bool) and 1 <= p <= 200000:
            cfg["price_kes"] = p
    return cfg

def _grants_read(cur, ph, email):
    g = _setting_get(cur, ph, f"pay_grants:{email}")
    return g if isinstance(g, dict) else {}

def _event_key(ev):
    return f"{str(ev.get('release_utc', ''))[:10]}|{ev.get('event_id')}"

def _record_payment_row(payments, rec):
    payments[rec["reference"]] = rec
    if len(payments) > PAY_MAX_PAYMENTS:
        for k in sorted(payments, key=lambda x: payments[x].get("created_at", ""))[: len(payments) - PAY_MAX_PAYMENTS]:
            del payments[k]

def _grant_access(conn, cur, ph, email, ekey, grant, payments=None):
    """Caller holds _PAY_LOCK and commits."""
    grants = _grants_read(cur, ph, email)
    grants[ekey] = grant
    _setting_set(conn, cur, f"pay_grants:{email}", grants, 200_000)

def _try_free_grant(email, ev):
    """Give a new account its one free event. Returns True if the event is now unlocked for it."""
    ekey = _event_key(ev)
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            cfg = _pay_cfg_read(cur, ph)
            if not (cfg["enabled"] and cfg["free_first_event"]):
                return False
            grants = _grants_read(cur, ph, email)
            if ekey in grants:
                return True
            if any(g.get("type") == "FREE" for g in grants.values()):
                return False
            denied = _setting_get(cur, ph, PAY_DENIED_KEY) or {}
            if email in denied:
                return False
            cur.execute(f"SELECT whatsapp FROM users WHERE email = {ph}", (email,))
            row = cur.fetchone()
            ids = ["e:" + _norm_email(email)]
            pk = _phone_key(row["whatsapp"]) if row else ""
            if pk:
                ids.append("p:" + pk)
            free_ids = _setting_get(cur, ph, PAY_FREE_KEY) or {}
            clash = [i for i in ids if free_ids.get(i) not in (None, email)]
            if clash:
                denied[email] = {"reason": "Free event already used by " + str(free_ids.get(clash[0])), "at": _utc_iso()}
                _setting_set(conn, cur, PAY_DENIED_KEY, denied, 500_000)
                conn.commit()
                return False
            for i in ids:
                free_ids[i] = email
            _setting_set(conn, cur, PAY_FREE_KEY, free_ids, PAY_STORE_CHARS)
            now = _utc_iso()
            _grant_access(conn, cur, ph, email, ekey, {"type": "FREE", "at": now})
            payments = _setting_get(cur, ph, PAY_PAYMENTS_KEY) or {}
            _record_payment_row(payments, {
                "reference": "free-" + secrets.token_hex(6), "email": email, "event_key": ekey,
                "event_id": ev.get("event_id"), "release_date": ekey.split("|")[0], "amount_kes": 0,
                "amount_cents": 0, "currency": "KES", "method": "FREE", "status": "SUCCESS",
                "created_at": now, "paid_at": now})
            _setting_set(conn, cur, PAY_PAYMENTS_KEY, payments, PAY_STORE_CHARS)
            conn.commit()
            return True
        except Exception:
            conn.rollback(); log.exception("Free event grant failed")
            return False
        finally:
            cur.close(); conn.close()

def _base_url(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    proto = request.headers.get("x-forwarded-proto") or ("https" if COOKIE_SECURE else "http")
    return f"{proto.split(',')[0].strip()}://{request.headers.get('host', 'localhost')}"

def _payhero_configured() -> bool:
    return bool(
        PAYHERO_AUTH_TOKEN and PAYHERO_CHANNEL_ID.isdigit() and PAYHERO_CALLBACK_SECRET
        and PUBLIC_BASE_URL.startswith("https://")
    )

def _payhero_auth_header() -> str:
    token = PAYHERO_AUTH_TOKEN
    if token.lower().startswith("basic "):
        token = token.split(None, 1)[1]
    return f"Basic {token}"

def _payhero_callback_url(mask_secret: bool = False) -> str:
    secret = PAYHERO_CALLBACK_SECRET
    if mask_secret and secret:
        secret = ("*" * max(8, len(secret) - 4)) + (secret[-4:] if len(secret) > 4 else "")
    return f"{PUBLIC_BASE_URL}/api/payhero/callback/{secret}" if PUBLIC_BASE_URL else ""

def _normalise_mpesa_phone(phone: str) -> str:
    value = re.sub(r"[\s()\-]", "", (phone or "").strip())
    if not re.fullmatch(r"(?:07|01)\d{8}", value):
        if re.fullmatch(r"\+?254[71]\d{8}", value):
            return value.lstrip("+")
        raise HTTPException(status_code=422, detail="Enter a valid Kenyan M-Pesa number, such as 0712345678 or 254712345678.")
    return "254" + value[1:]

def _mpesa_amount(value):
    if isinstance(value, bool):
        return None
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return None
    return int(amount) if amount >= 0 and amount.is_integer() else None

class PayStartReq(BaseModel):
    event_id: str
    phone: str
    accepted_terms: bool = False

class PayCheckReq(BaseModel):
    event_id: str

@app.post("/api/pay/start")
def pay_start(req: PayStartReq, request: Request, user: str = Depends(current_user)):
    if req.accepted_terms is not True:
        raise HTTPException(
            status_code=400,
            detail="You must accept the Terms & Conditions and risk disclaimer before unlocking this event.",
        )
    limiter.check(f"pay-start:{user}", 10, 600)
    if not _payhero_configured():
        raise HTTPException(status_code=503, detail="M-Pesa payments are not set up yet. Please try again later.")
    conn = get_db_conn(); cur = conn.cursor()
    try:
        ph = ph_for(conn)
        cfg = _pay_cfg_read(cur, ph)
        events = _read_events(cur, ph)
        grants = _grants_read(cur, ph, user)
    finally:
        cur.close(); conn.close()
    if not cfg["enabled"]:
        raise HTTPException(status_code=400, detail="Payments are not open yet.")
    ev = events.get(req.event_id)
    if not ev or not (ev.get("released") or ev.get("decoded")):
        raise HTTPException(status_code=404, detail="That event is not available to unlock.")
    ekey = _event_key(ev)
    if ekey in grants:
        return {"already": True}
    phone = _normalise_mpesa_phone(req.phone)
    amount = _mpesa_amount(cfg["price_kes"])
    if amount is None or amount < 1:
        raise HTTPException(status_code=503, detail="The event price is not a valid whole number of Kenyan shillings. Please contact support.")
    reference = "am" + secrets.token_hex(5)
    body = {
        "amount": amount,
        "phone_number": phone,
        "channel_id": int(PAYHERO_CHANNEL_ID),
        "provider": "m-pesa",
        "external_reference": reference,
        "customer_name": user,
        "callback_url": _payhero_callback_url(),
    }
    try:
        response = requests.post(
            f"{PAYHERO_BASE_URL}/payments", json=body,
            headers={"Authorization": _payhero_auth_header()}, timeout=15,
        )
    except requests.RequestException:
        log.exception("PayHero payment request failed.")
        raise HTTPException(status_code=502, detail="Could not reach M-Pesa. Please try again.")
    try:
        data = response.json()
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    accepted = data.get("success") is True or data.get("status") == "QUEUED"
    if response.status_code not in (200, 201) or not accepted:
        log.warning("PayHero payment request was not accepted (HTTP %s).", response.status_code)
        raise HTTPException(status_code=502, detail="M-Pesa did not accept the payment request. Check the number and try again.")
    payhero_reference = data.get("reference")
    checkout_id = data.get("CheckoutRequestID")
    now = _utc_iso()
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            payments = _setting_get(cur, ph, PAY_PAYMENTS_KEY) or {}
            _record_payment_row(payments, {
                "reference": reference, "email": user, "event_key": ekey, "event_id": ev["event_id"],
                "release_date": ekey.split("|")[0], "amount_kes": amount,
                "currency": "KES", "method": "PAID", "status": "PENDING", "created_at": now, "paid_at": None,
                "payhero_reference": payhero_reference, "checkout_request_id": checkout_id})
            _setting_set(conn, cur, PAY_PAYMENTS_KEY, payments, PAY_STORE_CHARS)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception:
            conn.rollback(); log.exception("Saving pending payment failed")
            raise HTTPException(status_code=500, detail="Could not start the payment. Please try again.")
        finally:
            cur.close(); conn.close()
    return {"reference": reference, "pending": True}

def _fulfil_payment(reference: str, callback_amount=None, callback_receipt=None):
    """Confirm payment directly with PayHero before granting access. Safe to call repeatedly."""
    conn = get_db_conn(); cur = conn.cursor()
    try:
        payments = _setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}
    finally:
        cur.close(); conn.close()
    pay = payments.get(reference)
    if not pay:
        raise HTTPException(status_code=404, detail="Payment not found.")
    if pay.get("status") == "SUCCESS":
        return {"status": "SUCCESS", "event_id": pay.get("event_id")}
    if not _payhero_configured():
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    try:
        response = requests.get(
            f"{PAYHERO_BASE_URL}/transaction-status",
            params={"reference": pay.get("payhero_reference") or reference},
            headers={"Authorization": _payhero_auth_header()}, timeout=15,
        )
    except requests.RequestException:
        log.exception("PayHero transaction status request failed.")
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    if response.status_code >= 400:
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    try:
        data = response.json()
    except ValueError:
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    if not isinstance(data, dict):
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    result = data.get("result", data)
    if not isinstance(result, dict):
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    status = str(result.get("status", "")).upper()
    result_code = result.get("ResultCode")
    successful = status in ("SUCCESS", "COMPLETED") or result_code == 0 or result_code == "0"
    if status in ("FAILED", "CANCELLED"):
        _set_payment_status(reference, "FAILED", result)
        return {"status": "FAILED", "event_id": pay.get("event_id")}
    if not successful:
        return {"status": "PENDING", "event_id": pay.get("event_id")}
    expected_amount = _mpesa_amount(pay.get("amount_kes"))
    amount_key = next((key for key in ("amount", "Amount") if key in result), None)
    query_amount = _mpesa_amount(result.get(amount_key)) if amount_key else None
    if amount_key and query_amount is None:
        query_amount = -1
    if (
        expected_amount is None or expected_amount < 1
        or (callback_amount is not None and callback_amount != expected_amount)
        or (query_amount is not None and query_amount != expected_amount)
    ):
        log.warning("PayHero payment amount mismatch for reference %s.", reference)
        _set_payment_status(reference, "FAILED", result, note="amount mismatch")
        return {"status": "FAILED", "event_id": pay.get("event_id")}
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            payments = _setting_get(cur, ph, PAY_PAYMENTS_KEY) or {}
            rec = payments.get(reference)
            if rec and rec.get("status") != "SUCCESS":
                now = _utc_iso()
                rec.update({
                    "status": "SUCCESS", "paid_at": now,
                    "mpesa_receipt_number": (
                        result.get("third_party_reference") or result.get("MpesaReceiptNumber") or callback_receipt
                    ),
                })
                _grant_access(conn, cur, ph, rec["email"], rec["event_key"], {"type": "PAID", "at": now, "reference": reference})
                _setting_set(conn, cur, PAY_PAYMENTS_KEY, payments, PAY_STORE_CHARS)
                if is_pg(conn):
                    cur.execute("SAVEPOINT referral_credit_award")
                    try:
                        _award_referral_credit(conn, cur, ph, rec["email"], now)
                    except Exception:
                        cur.execute("ROLLBACK TO SAVEPOINT referral_credit_award")
                        log.exception("Referral credit could not be awarded after the paid unlock.")
                    finally:
                        cur.execute("RELEASE SAVEPOINT referral_credit_award")
                else:
                    try:
                        _award_referral_credit(conn, cur, ph, rec["email"], now)
                    except Exception:
                        log.exception("Referral credit could not be awarded after the paid unlock.")
                conn.commit()
        except Exception:
            conn.rollback(); log.exception("Unlocking after payment failed")
            raise HTTPException(status_code=500, detail="Payment received but unlocking failed. Please contact support with your reference.")
        finally:
            cur.close(); conn.close()
    return {"status": "SUCCESS", "event_id": pay.get("event_id")}

def _set_payment_status(reference, status, d, note=None):
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            payments = _setting_get(cur, ph, PAY_PAYMENTS_KEY) or {}
            rec = payments.get(reference)
            if rec and rec.get("status") != "SUCCESS":
                rec["status"] = status
                if note:
                    rec["note"] = note
                _setting_set(conn, cur, PAY_PAYMENTS_KEY, payments, PAY_STORE_CHARS)
                conn.commit()
        except Exception:
            conn.rollback(); log.exception("Updating payment status failed")
        finally:
            cur.close(); conn.close()

@app.get("/api/pay/verify")
def pay_verify(reference: str, user: str = Depends(current_user)):
    limiter.check(f"pay-verify:{user}", 30, 600)
    conn = get_db_conn(); cur = conn.cursor()
    try:
        pay = (_setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}).get(reference)
    finally:
        cur.close(); conn.close()
    if not pay or (pay.get("email") != user and user != ADMIN_EMAIL):
        raise HTTPException(status_code=404, detail="Payment not found.")
    return _fulfil_payment(reference)

@app.post("/api/pay/check")
def pay_check(req: PayCheckReq, user: str = Depends(current_user)):
    """The client says 'I already paid': re-check their most recent pending payments for this event."""
    limiter.check(f"pay-check:{user}", 20, 600)
    conn = get_db_conn(); cur = conn.cursor()
    try:
        payments = _setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}
    finally:
        cur.close(); conn.close()
    mine_for_event = [p for p in payments.values() if p.get("email") == user and p.get("event_id") == req.event_id]
    mine = sorted([p for p in mine_for_event if p.get("status") == "PENDING"],
                  key=lambda p: p.get("created_at", ""), reverse=True)[:3]
    unlocked = any(p.get("status") == "SUCCESS" for p in mine_for_event)
    for p in mine:
        if _fulfil_payment(p["reference"]).get("status") == "SUCCESS":
            unlocked = True
    return {"unlocked": unlocked, "checked": len(mine)}

@app.post("/api/payhero/callback/{secret}")
async def payhero_callback(secret: str, request: Request):
    if not PAYHERO_CALLBACK_SECRET or not hmac.compare_digest(
        secret.encode("utf-8"), PAYHERO_CALLBACK_SECRET.encode("utf-8")
    ):
        raise HTTPException(status_code=404, detail="Not found.")
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid payment callback.")
        callback = body.get("response") if isinstance(body.get("response"), dict) else body
        external_reference = callback.get("external_reference") or body.get("external_reference")
        provider_reference = callback.get("reference") or body.get("reference")
        status = str(callback.get("status") or body.get("status") or "").upper()
        amount_value = callback.get("amount", body.get("amount"))
        callback_amount = _mpesa_amount(amount_value) if amount_value is not None else None
        if amount_value is not None and callback_amount is None:
            callback_amount = -1
        callback_receipt = (
            callback.get("third_party_reference") or callback.get("MpesaReceiptNumber")
            or body.get("third_party_reference") or body.get("MpesaReceiptNumber")
        )
        if status in ("SUCCESS", "COMPLETED"):
            conn = get_db_conn(); cur = conn.cursor()
            try:
                payments = _setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}
            finally:
                cur.close(); conn.close()
            payment = payments.get(external_reference) if external_reference else None
            if payment is None and provider_reference:
                payment = payments.get(provider_reference)
            if payment is None and provider_reference:
                payment = next(
                    (p for p in payments.values() if p.get("payhero_reference") == provider_reference),
                    None,
                )
            reference = payment.get("reference") if payment else None
            if reference:
                _fulfil_payment(reference, callback_amount=callback_amount, callback_receipt=callback_receipt)
    except ValueError:
        log.warning("PayHero callback contained invalid JSON.")
        raise HTTPException(status_code=400, detail="Invalid payment callback.")
    return {"ResultCode": 0, "ResultDesc": "Accepted"}

# ---------------- admin: config, payments list, manual approval, review list ----------------
class PayConfigReq(BaseModel):
    enabled: bool
    price_kes: float
    free_first_event: bool

@app.get("/api/admin/pay-config")
def get_pay_config(request: Request, admin: str = Depends(require_admin)):
    conn = get_db_conn(); cur = conn.cursor()
    try:
        cfg = _pay_cfg_read(cur, ph_for(conn))
    finally:
        cur.close(); conn.close()
    callback_url = _payhero_callback_url(mask_secret=True)
    if not callback_url:
        callback_url = _base_url(request) + "/api/payhero/callback/not-configured"
    return {"config": cfg, "payhero_configured": _payhero_configured(), "callback_url": callback_url}

@app.post("/api/admin/pay-config")
def save_pay_config(req: PayConfigReq, admin: str = Depends(require_admin)):
    price = _num(req.price_kes, 1, 200000, "price_kes")
    if req.enabled and not _payhero_configured():
        raise HTTPException(status_code=400, detail="Configure the PayHero auth token, channel ID, callback secret, and HTTPS public base URL before turning payments on.")
    if not float(price).is_integer():
        raise HTTPException(status_code=422, detail="'price_kes' must be a whole number of Kenyan shillings.")
    cfg = {"enabled": bool(req.enabled), "price_kes": int(price), "free_first_event": bool(req.free_first_event)}
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            _setting_set(conn, cur, PAY_CFG_KEY, cfg, 5_000)
            conn.commit()
        except Exception:
            conn.rollback(); raise
        finally:
            cur.close(); conn.close()
    log.info("Payment settings updated: enabled=%s price=%s", cfg["enabled"], cfg["price_kes"])
    return {"status": "ok", "config": cfg}

def _abuse_review():
    conn = get_db_conn(); cur = conn.cursor()
    try:
        ph = ph_for(conn)
        cur.execute("SELECT email, whatsapp, created_at FROM users")
        users = [dict(r) for r in cur.fetchall()]
        meta = _setting_get(cur, ph, SIGNUP_META_KEY) or {}
        denied = _setting_get(cur, ph, PAY_DENIED_KEY) or {}
    finally:
        cur.close(); conn.close()
    groups = defaultdict(list)
    for u in users:
        groups[("SAME EMAIL INBOX", _norm_email(u["email"]))].append(u["email"])
        pk = _phone_key(u.get("whatsapp", ""))
        if pk:
            groups[("SAME PHONE NUMBER", pk)].append(u["email"])
    for email, m in meta.items():
        if m.get("ip"):
            groups[("SAME NETWORK (IP)", m["ip"])].append(email)
    out = []
    for (kind, key), emails in groups.items():
        emails = sorted(set(emails))
        if len(emails) >= (3 if kind.startswith("SAME NETWORK") else 2):
            out.append({"kind": kind, "key": key, "accounts": emails})
    for email, d in denied.items():
        out.append({"kind": "FREE EVENT REFUSED", "key": d.get("reason", ""), "accounts": [email]})
    return out

def _payment_summary(payments):
    rows = sorted(payments.values(), key=lambda p: p.get("created_at", ""), reverse=True)
    paid = [p for p in rows if p["method"] == "PAID" and p["status"] == "SUCCESS"]
    by_event = {}
    for p in rows:
        if p["status"] != "SUCCESS":
            continue
        b = by_event.setdefault(p["event_key"], {"paid": 0, "free": 0, "admin": 0, "revenue_kes": 0})
        b[{"PAID": "paid", "FREE": "free", "ADMIN": "admin"}.get(p["method"], "paid")] += 1
        b["revenue_kes"] += p.get("amount_kes") or 0
    return rows, {
        "revenue_kes": sum(p.get("amount_kes") or 0 for p in paid), "paid_count": len(paid),
        "free_count": sum(1 for p in rows if p["method"] == "FREE"),
        "admin_count": sum(1 for p in rows if p["method"] == "ADMIN"),
        "pending": sum(1 for p in rows if p["status"] == "PENDING"), "by_event": by_event}

@app.get("/api/admin/payments")
def admin_payments(response: Response, admin: str = Depends(require_admin)):
    response.headers["Cache-Control"] = "no-store"
    conn = get_db_conn(); cur = conn.cursor()
    try:
        payments = _setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}
    finally:
        cur.close(); conn.close()
    rows, summary = _payment_summary(payments)
    return {"payments": rows[:200], "summary": summary, "review": _abuse_review()}

class PayApproveReq(BaseModel):
    email: str
    event_id: str
    release_date: Optional[str] = None

@app.post("/api/admin/payments/approve")
def approve_payment(req: PayApproveReq, admin: str = Depends(require_admin)):
    """Manual approval (backup if a payment confirmation never arrives, or to gift an event)."""
    email = req.email.strip().lower()
    with _PAY_LOCK:
        conn = get_db_conn(); cur = conn.cursor()
        try:
            ph = ph_for(conn)
            cur.execute(f"SELECT 1 FROM users WHERE email = {ph}", (email,))
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="No account with that email.")
            date = (req.release_date or "").strip()
            if date:
                if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
                    raise HTTPException(status_code=422, detail="'release_date' must look like 2026-12-04.")
            else:
                ev = _read_events(cur, ph).get(req.event_id)
                if not ev:
                    raise HTTPException(status_code=404, detail="That event is not in the queue. Enter its release date.")
                date = str(ev["release_utc"])[:10]
            ekey = f"{date}|{req.event_id}"
            now = _utc_iso()
            _grant_access(conn, cur, ph, email, ekey, {"type": "ADMIN", "at": now})
            payments = _setting_get(cur, ph, PAY_PAYMENTS_KEY) or {}
            _record_payment_row(payments, {
                "reference": "admin-" + secrets.token_hex(6), "email": email, "event_key": ekey,
                "event_id": req.event_id, "release_date": date, "amount_kes": 0, "amount_cents": 0,
                "currency": "KES", "method": "ADMIN", "status": "SUCCESS", "created_at": now, "paid_at": now})
            _setting_set(conn, cur, PAY_PAYMENTS_KEY, payments, PAY_STORE_CHARS)
            conn.commit()
        except HTTPException:
            conn.rollback(); raise
        except Exception as e:
            conn.rollback(); log.exception("Manual approval failed")
            raise HTTPException(status_code=500, detail=f"Could not approve: {_first_line(e)}")
        finally:
            cur.close(); conn.close()
    return {"status": "ok", "event_key": ekey}

@app.post("/api/admin/payments/recheck")
def recheck_payments(admin: str = Depends(require_admin)):
    conn = get_db_conn(); cur = conn.cursor()
    try:
        payments = _setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}
    finally:
        cur.close(); conn.close()
    pending = [p for p in payments.values() if p.get("status") == "PENDING"][:25]
    fixed = 0
    for p in pending:
        try:
            if _fulfil_payment(p["reference"]).get("status") == "SUCCESS":
                fixed += 1
        except HTTPException:
            pass
    return {"checked": len(pending), "unlocked": fixed}

PAY_CSV_COLUMNS = ["created_at", "paid_at", "reference", "email", "event_id", "release_date", "method", "status",
                   "amount_kes", "currency", "channel", "note"]

@app.get("/api/admin/payments.csv")
def payments_csv(admin: str = Depends(require_admin)):
    conn = get_db_conn(); cur = conn.cursor()
    try:
        payments = _setting_get(cur, ph_for(conn), PAY_PAYMENTS_KEY) or {}
    finally:
        cur.close(); conn.close()
    rows, _ = _payment_summary(payments)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(PAY_CSV_COLUMNS)
    for r in reversed(rows):
        w.writerow([_csv_cell(r.get(c)) for c in PAY_CSV_COLUMNS])
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="payments.csv"', "Cache-Control": "no-store"})

@app.get("/", response_class=HTMLResponse)
def index():
    return r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>A&amp;M Group | Impacting Lives</title>
<style>
  html { scroll-behavior: smooth; overflow-x: hidden; }
  :root {
    --bg: #051c15; --card: #0a2920; --border: #17493a;
    --gold: #d4af37; --gold-bright: #f3cf65; --text: #f3f6f4;
    --muted: #9cb3ab; --green: #10b981; --red: #ef4444; --amber: #f59e0b;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 1.25rem; line-height: 1.5; }
  .container { max-width: 1220px; margin: auto; }
  header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.25rem; }
  .brand { display: flex; align-items: center; gap: 0.85rem; }
  .crest { width: 48px; height: 48px; border-radius: 50%; border: 2px solid var(--gold); background: #04140f; display: flex; align-items: center; justify-content: center; font-weight: 900; color: var(--gold); font-size: 1rem; overflow: hidden; }
  .crest img { width: 100%; height: 100%; object-fit: cover; }
  .dept-tag { font-size: 0.78rem; letter-spacing: 1.5px; color: var(--gold); font-weight: 700; text-transform: uppercase; }
  .top-actions { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; }
  .btn { background: linear-gradient(135deg, var(--gold), #b58e22); color: #051c15; border: none; padding: 0.65rem 1rem; border-radius: 8px; font-weight: 800; cursor: pointer; font-size: 0.88rem; }
  .btn:hover { background: var(--gold-bright); }
  .btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .btn-outline { background: transparent; border: 1px solid var(--gold); color: var(--gold); padding: 0.55rem 0.9rem; border-radius: 8px; font-weight: 700; cursor: pointer; font-size: 0.82rem; }
  .tabs { display: flex; gap: 0.75rem; margin-bottom: 1.25rem; flex-wrap: wrap; }
  .tab { padding: 0.7rem 1.4rem; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--muted); font-weight: 700; cursor: pointer; }
  .tab.active { background: var(--gold); color: #051c15; border-color: var(--gold); }
  .grid { display: grid; grid-template-columns: 1.15fr 1.25fr; gap: 1.25rem; }
  @media (max-width: 920px) { .grid { grid-template-columns: 1fr; } }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.25rem; margin-bottom: 1.25rem; }
  h2 { font-size: 1.05rem; color: var(--gold-bright); margin-bottom: 0.9rem; display: flex; justify-content: space-between; align-items: center; }
  .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }
  label { display: block; font-size: 0.75rem; color: var(--muted); margin-bottom: 0.2rem; }
  input[type="number"], input[type="text"], input[type="email"], input[type="password"] { width: 100%; background: #04140f; border: 1px solid var(--border); color: #fff; padding: 0.5rem; border-radius: 6px; font-size: 0.9rem; }
  select { width: 100%; background: #04140f; border: 1px solid var(--border); color: #fff; padding: 0.5rem; border-radius: 6px; font-size: 0.9rem; }
  .check-row { grid-column: span 2; display: flex; align-items: center; gap: 0.5rem; background: #04140f; padding: 0.6rem; border-radius: 6px; border: 1px solid var(--border); }
  .check-row input { width: auto; accent-color: var(--gold); }
  .verdict-box { padding: 1rem; border-radius: 8px; background: #04140f; border-left: 4px solid var(--gold); margin-bottom: 1rem; }
  .big-score { font-size: 1.3rem; font-weight: 800; }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { text-align: left; padding: 0.6rem 0.45rem; border-bottom: 1px solid var(--border); }
  th { color: var(--gold); font-weight: 600; }
  .bull { color: var(--green); font-weight: 700; }
  .bear { color: var(--red); font-weight: 700; }
  .neut { color: var(--amber); font-weight: 700; }
  .auth-wrap { max-width: 440px; margin: 3rem auto; background: var(--card); border: 1px solid var(--gold); border-radius: 14px; padding: 2rem; }
  .hidden { display: none !important; }
  .client-only { display: none; }
  .client-mode .client-only { display: block; }
  .client-mode .desk-only { display: none !important; }
  .client-mode .grid { grid-template-columns: 1fr; }
  .desk-badge { background: #04140f; border: 1px solid var(--gold); color: var(--gold-bright); padding: 0.55rem 0.9rem; border-radius: 8px; font-weight: 800; font-size: 0.82rem; }
  .decoder-box { margin-top: 0.9rem; padding: 0.9rem; background: #04140f; border: 1px solid var(--gold); border-radius: 8px; }
  .source-guide { margin-top: 1rem; padding: 0.85rem; background: #04140f; border: 1px solid var(--border); border-radius: 8px; font-size: 0.8rem; }
  .source-guide summary { cursor: pointer; color: var(--gold-bright); font-weight: 700; }
  .source-guide ul { margin-top: 0.6rem; padding-left: 1.1rem; color: var(--muted); }
  .source-guide li { margin-bottom: 0.35rem; }
  .source-guide a { color: var(--gold); text-decoration: underline; }
  .countdown { font-size: 1.15rem; font-weight: 800; color: var(--gold-bright); background: #04140f; border: 1px solid var(--gold); border-radius: 8px; padding: 0.7rem 0.9rem; margin-bottom: 0.9rem; text-align: center; letter-spacing: 0.5px; font-variant-numeric: tabular-nums; }
  .countdown.live { color: #fff; background: #7f1d1d; border-color: var(--red); animation: pulse 1.4s infinite; }
  @keyframes pulse { 0% { opacity: 1; } 50% { opacity: 0.7; } 100% { opacity: 1; } }
  .btn-publish { width: 100%; padding: 0.85rem 1rem; font-size: 1rem; background: linear-gradient(135deg, #f3cf65, #d4af37 55%, #b58e22); box-shadow: 0 0 0 2px rgba(243,207,101,0.35), 0 6px 18px rgba(212,175,55,0.25); }
  .cur-filter { display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.9rem; }
  .cur-chip { padding: 0.5rem 1rem; border-radius: 999px; border: 1px solid var(--border); background: var(--card); color: var(--muted); font-weight: 800; cursor: pointer; font-size: 0.85rem; }
  .cur-chip.active { border-color: var(--gold); color: var(--gold-bright); background: #04140f; }
  .pill { display: inline-block; padding: 0.15rem 0.55rem; border-radius: 999px; font-size: 0.72rem; font-weight: 800; border: 1px solid var(--border); }
  .pill.up { color: var(--gold-bright); border-color: var(--gold); }
  .pill.live { color: #fff; background: #7f1d1d; border-color: var(--red); }
  .pill.done { color: var(--muted); }
  .pill.hit { color: #34d399; border-color: #34d399; }
  .pill.miss { color: #fff; background: #7f1d1d; border-color: var(--red); }
  .pill.trap { color: #fbbf24; border-color: #fbbf24; }
  .sched-box { border-color: var(--gold); }
  .sched-box input[type="datetime-local"] { width: 100%; background: #04140f; border: 1px solid var(--border); color: #fff; padding: 0.5rem; border-radius: 6px; font-size: 0.9rem; color-scheme: dark; }
  body { background: radial-gradient(ellipse at 12% 0%, rgba(212,175,55,0.08), transparent 35%), var(--bg); font-variant-numeric: tabular-nums; }
  .card { background: linear-gradient(145deg, rgba(14,48,38,0.96), rgba(7,31,24,0.96)); border-color: rgba(212,175,55,0.2); box-shadow: 0 12px 32px rgba(0,0,0,0.16); backdrop-filter: blur(8px); }
  .auth-wrap, .verdict-box, .decoder-box { backdrop-filter: blur(8px); }
  .signal-pill { display:inline-flex; align-items:center; border-radius:999px; padding:0.25rem 0.65rem; border:1px solid currentColor; font-size:0.78rem; font-weight:900; }
  .signal-pill.bull { color:#34d399; background:rgba(16,185,129,0.1); }
  .signal-pill.bear { color:#f87171; background:rgba(239,68,68,0.1); }
  .signal-pill.neut { color:#fbbf24; background:rgba(245,158,11,0.1); }
  .conviction-track { height:5px; background:#16372d; border-radius:99px; overflow:hidden; margin-top:0.55rem; }
  .conviction-fill { height:100%; background:linear-gradient(90deg,var(--gold),var(--gold-bright)); border-radius:inherit; }
  .live-window-banner { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.7rem; border:1px solid var(--amber); background:rgba(120,74,7,0.2); border-radius:10px; padding:0.75rem 1rem; margin-bottom:0.9rem; }
  .spread-warning { color:#fbbf24; background:rgba(120,74,7,0.18); border:1px solid rgba(245,158,11,0.45); border-radius:7px; padding:0.45rem 0.65rem; font-size:0.8rem; margin:0.5rem 0; }
  .client-tools { display:grid; grid-template-columns:1.2fr 1fr; gap:0.8rem; margin-bottom:1rem; }
  .referral-card, .risk-bar { border:1px solid rgba(212,175,55,0.35); background:rgba(7,31,24,0.92); border-radius:10px; padding:0.8rem; }
  .risk-bar { display:flex; align-items:end; flex-wrap:wrap; gap:0.6rem; }
  .risk-bar label { margin-bottom:0.15rem; }
  .risk-bar input { width:8rem !important; }
  .mt5-actions { display:flex; flex-wrap:wrap; align-items:center; gap:0.3rem; margin-top:0.35rem; }
  .mini-copy { background:transparent; color:var(--gold-bright); border:1px solid var(--border); border-radius:5px; padding:0.18rem 0.35rem; font-size:0.68rem; cursor:pointer; }
  .lot-estimate { color:var(--muted); font-size:0.7rem; }
  .payment-steps { display:flex; justify-content:space-between; gap:0.25rem; margin:0.8rem 0; }
  .payment-step { flex:1; text-align:center; border:1px solid var(--border); border-radius:7px; padding:0.4rem 0.2rem; color:var(--muted); font-size:0.7rem; }
  .payment-step.active { color:var(--gold-bright); border-color:var(--gold); background:rgba(212,175,55,0.1); }
  .payment-step.complete { color:#34d399; border-color:#34d399; }
  .desk-edit-range, .desk-edit-note { width:100%; min-width:8rem; background:#04140f; border:1px solid rgba(212,175,55,0.35); color:var(--text); padding:0.45rem; border-radius:6px; font:inherit; }
  .desk-edit-range:focus, .desk-edit-note:focus { outline:2px solid rgba(243,207,101,0.55); border-color:var(--gold-bright); }
  .terms-check { display:flex; align-items:flex-start; gap:0.5rem; color:var(--text); font-size:0.78rem; line-height:1.45; margin:0.65rem 0; }
  .terms-check input { flex:0 0 auto; margin-top:0.18rem; accent-color:var(--gold); }
  .terms-link { color:var(--gold-bright); text-decoration:underline; cursor:pointer; background:none; border:0; font:inherit; padding:0; }
  .terms-footer { border-top:1px solid var(--border); margin-top:1.25rem; padding:1rem 0; text-align:center; }
  .terms-modal { position:fixed; inset:0; z-index:1000; display:flex; align-items:center; justify-content:center; padding:1rem; background:rgba(0,0,0,0.78); }
  .terms-dialog { width:min(760px,100%); max-height:85vh; overflow:auto; background:#08251c; border:1px solid var(--gold); border-radius:14px; padding:1.25rem; box-shadow:0 24px 70px rgba(0,0,0,0.55); }
  .terms-dialog h2 { margin-top:1rem; }
  .terms-dialog p { color:#d1d5db; font-size:0.88rem; margin:0.45rem 0; }
  .terms-dialog ul { color:#d1d5db; font-size:0.86rem; padding-left:1.2rem; }
  .terms-dialog li { margin:0.55rem 0; }
  .terms-dialog-head { display:flex; align-items:center; justify-content:space-between; gap:0.7rem; position:sticky; top:-1.25rem; background:#08251c; padding:0.3rem 0 0.75rem; border-bottom:1px solid var(--border); }
  .event-focus { outline:2px solid var(--gold-bright); box-shadow:0 0 0 5px rgba(243,207,101,0.16), 0 0 28px rgba(212,175,55,0.18); }
  @media (max-width:680px) { body { padding:0.7rem; } .client-tools { grid-template-columns:1fr; } .risk-bar input { width:7rem !important; } .card { padding:1rem; } }
  #clientQueue { display: none; }
  .client-mode #clientQueue { display: block; }
  .client-mode .grid, .client-mode #tabsRow, .client-mode #curFilter, .client-mode #fetchStatus { display: none !important; }
  #authSection { color: #f8f7f2; background: #041c18; width: 100vw; margin-left: calc(50% - 50vw); margin-top: -1.25rem; overflow-x: clip; }
  #scrollProgress { position: fixed; top: 0; left: 0; z-index: 2000; width: 100%; height: 3px; background: #d4af37; transform: scaleX(0); transform-origin: left center; pointer-events: none; }
  #authSection a { text-decoration: none; }
  #authSection a:focus-visible, #authSection button:focus-visible { outline: 2px solid #f3cf65; outline-offset: 3px; }
  .landing-nav { position: sticky; top: 0; z-index: 1200; min-height: 82px; display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; gap: 1.5rem; padding: 0.85rem clamp(1rem, 5vw, 5rem); border-bottom: 1px solid rgba(140,192,173,0.24); background: rgba(4,28,24,0.82); -webkit-backdrop-filter: blur(12px); backdrop-filter: blur(12px); transition: background-color 220ms ease, box-shadow 220ms ease; }
  .landing-nav.is-scrolled { background: rgba(4,28,24,0.97); box-shadow: 0 10px 28px rgba(0,0,0,0.22); }
  .landing-brand { display: flex; align-items: center; gap: 0.8rem; color: #f8f7f2; min-width: 220px; }
  .landing-brand-mark { width: auto; height: 44px; flex: 0 0 auto; border: 0; border-radius: 0; display: flex; align-items: center; justify-content: center; overflow: visible; color: #f3cf65; font-weight: 900; }
  .landing-brand-mark img { display: block; width: auto; height: 44px; max-width: 64px; object-fit: contain; }
  .landing-brand-name { font-size: 0.82rem; font-weight: 900; letter-spacing: 0.16em; }
  .landing-brand-tagline { color: #8cc0ad; font-size: 0.78rem; letter-spacing: 0.06em; margin-top: 0.15rem; }
  .landing-nav-links { display: flex; align-items: center; justify-content: center; gap: clamp(1rem, 3vw, 2.5rem); }
  .landing-nav-links a, .landing-footer-links a { color: #e4eee8; font-size: 0.87rem; transition: color 160ms ease; }
  .landing-nav-links a:hover, .landing-footer-links a:hover { color: #f3cf65; }
  .landing-nav-links a.active { color: #f3cf65; text-decoration: underline; text-decoration-color: #d4af37; text-decoration-thickness: 2px; text-underline-offset: 0.4rem; }
  .landing-nav-actions { display: flex; align-items: center; justify-self: end; gap: 0.7rem; }
  .landing-nav-actions .btn, .landing-nav-actions .btn-outline { padding: 0.65rem 1rem; border-radius: 4px; }
  .landing-nav-actions .btn { color: #041c18; background: linear-gradient(135deg,#f3cf65,#d4af37); }
  .landing-nav-actions .btn-outline { color: #f8f7f2; border-color: rgba(140,192,173,0.65); }
  .landing-hero { display: grid; grid-template-columns: minmax(0,1.1fr) minmax(330px,0.72fr); align-items: center; gap: clamp(2rem, 7vw, 7rem); max-width: 1440px; margin: 0 auto; padding: clamp(3.5rem, 8vw, 7.5rem) clamp(1.25rem, 8vw, 8rem); }
  .hero-copy { max-width: 670px; }
  .hero-crest { display: block; width: 150px; height: auto; object-fit: contain; border: 1px solid rgba(212,175,55,0.62); border-radius: 12px; padding: 0; margin-bottom: 1.6rem; }
  .hero-eyebrow { color: #8cc0ad; font-size: 0.78rem; font-weight: 800; letter-spacing: 0.26em; margin-bottom: 0.7rem; }
  .hero-copy h1 { color: #f8f7f2; font-family: Georgia, "Times New Roman", serif; font-weight: 500; font-size: clamp(2rem, 7.2vw, 5.7rem); line-height: 0.98; letter-spacing: 0.035em; }
  .hero-subtitle { color: #f3cf65; font-size: clamp(0.78rem, 1.5vw, 1.06rem); letter-spacing: 0.045em; margin-top: 1.25rem; }
  .hero-description { color: #c6d6cf; max-width: 590px; font-size: 1.06rem; line-height: 1.8; margin-top: 1.25rem; }
  .hero-actions { display: flex; flex-wrap: wrap; gap: 0.8rem; margin-top: 2rem; }
  .hero-actions .btn, .hero-actions .btn-outline { padding: 0.85rem 1.15rem; border-radius: 4px; font-size: 0.88rem; }
  .hero-actions .btn { color: #041c18; background: linear-gradient(135deg,#f3cf65,#d4af37); }
  .hero-actions .btn-outline { color: #f8f7f2; border-color: rgba(140,192,173,0.7); }
  .auth-panel { background: #f8f7f2; color: #112420; border: 1px solid rgba(140,192,173,0.8); border-top: 3px solid #d4af37; padding: clamp(1.3rem, 3vw, 2.1rem); box-shadow: 0 24px 60px rgba(0,0,0,0.28); }
  .auth-panel-logo { display: flex; justify-content: center; margin-bottom: 1rem; }
  .auth-panel-logo .crest { width: 54px !important; height: 54px !important; background: #041c18; }
  .auth-panel h2 { color: #112420; justify-content: center; text-align: center; font-family: Georgia, "Times New Roman", serif; font-size: clamp(1.15rem, 2.5vw, 1.5rem); font-weight: 500; margin: 0 0 1.2rem; }
  #authSection label { color: #43564f; font-size: 0.77rem; font-weight: 700; letter-spacing: 0.02em; margin-bottom: 0.3rem; }
  #authSection input[type="text"], #authSection input[type="email"], #authSection input[type="password"] { background: #fff; color: #112420; border-color: #b9cec4; border-radius: 3px; padding: 0.72rem; }
  #authSection .terms-check { background: #fff; color: #112420; border-color: #c5d7ce; }
  #authSection .terms-check label { color: #112420 !important; }
  #authSection .terms-link { color: #755b0a; }
  #authSection .auth-submit { color: #041c18; background: linear-gradient(135deg,#f3cf65,#d4af37); border-radius: 3px; padding: 0.8rem 1rem; }
  #authSection .auth-links, #authSection .auth-links a { color: #52665e; }
  #authSection .auth-links a { color: #755b0a; }
  #authSection #authErr, #authSection #resetErr { color: #a32828 !important; }
  #authSection #resetOk { color: #16704d !important; }
  .landing-light { background: #f8f7f2; color: #112420; padding: clamp(3.5rem, 7vw, 6rem) clamp(1.25rem, 7vw, 7rem); }
  .landing-inner { max-width: 1240px; margin: 0 auto; }
  .section-kicker { color: #866c19; font-size: 0.72rem; font-weight: 900; letter-spacing: 0.22em; text-transform: uppercase; }
  .section-heading { color: #112420; font-family: Georgia, "Times New Roman", serif; font-size: clamp(1.65rem, 4vw, 3.2rem); font-weight: 500; line-height: 1.12; margin: 0.55rem 0 2rem; }
  .identity-layout { display: grid; grid-template-columns: minmax(0,3fr) minmax(240px,1fr); align-items: stretch; gap: clamp(1.2rem, 3vw, 2.5rem); }
  .identity-cards { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); align-items: stretch; gap: 0.9rem; }
  .identity-card { background: #fff; border: 1px solid #dce5df; border-top: 3px solid #d4af37; padding: 1.25rem 1.35rem; }
  .identity-card h3, .value-card h3 { color: #112420; font-family: Georgia, "Times New Roman", serif; font-size: 1.2rem; font-weight: 600; margin-bottom: 0.55rem; }
  .identity-card p, .value-card p { color: #42554e; font-size: 0.9rem; line-height: 1.72; }
  .editorial-frame { border: 1px solid #8cc0ad; padding: 0.55rem; background: #fff; min-height: 100%; overflow: hidden; }
  .editorial-frame img { width: 100%; height: 100%; min-height: 420px; max-height: 650px; display: block; object-fit: cover; transition: transform 800ms cubic-bezier(0.2,0.7,0.2,1); }
  .purpose-section { background: #041c18; color: #f8f7f2; padding: clamp(3.5rem, 8vw, 7rem) clamp(1.25rem, 7vw, 7rem); }
  .purpose-layout { display: grid; grid-template-columns: minmax(0,1fr) minmax(280px,0.9fr); align-items: center; gap: clamp(2rem, 6vw, 6rem); }
  .purpose-copy h2 { color: #f8f7f2; font-family: Georgia, "Times New Roman", serif; font-size: clamp(1.8rem, 4.8vw, 3.5rem); font-weight: 500; line-height: 1.12; margin: 0.7rem 0 1.3rem; }
  .purpose-copy p { color: #c6d6cf; line-height: 1.85; margin-top: 1rem; }
  .purpose-section .section-kicker { color: #8cc0ad; }
  .purpose-photo { border: 1px solid #8cc0ad; padding: 0.55rem; overflow: hidden; }
  .purpose-photo img { display: block; width: 100%; min-height: 340px; max-height: 560px; object-fit: cover; transition: transform 800ms cubic-bezier(0.2,0.7,0.2,1); }
  .values-section { background: #f8f7f2; color: #112420; padding: clamp(3.5rem, 7vw, 6rem) clamp(1.25rem, 7vw, 7rem); }
  .values-section .section-heading { text-transform: uppercase; }
  .values-grid { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 1rem; }
  .value-card { background: #fff; border: 1px solid #dce5df; padding: 1.4rem; min-height: 185px; }
  .identity-card, .value-card { transition: transform 220ms ease, box-shadow 220ms ease, border-color 220ms ease; }
  @media (hover: hover) {
    #authSection .identity-card:hover, #authSection .value-card:hover { transform: translateY(-4px); border-color: rgba(212,175,55,0.75); box-shadow: 0 14px 34px rgba(168,132,23,0.16); }
    .editorial-frame:hover img, .purpose-photo:hover img { transform: scale(1.03); }
  }
  #authSection .identity-card:active, #authSection .value-card:active { transform: translateY(-2px); }
  .value-icon { width: 36px; height: 36px; color: #a98417; margin-bottom: 0.8rem; }
  .value-icon svg { width: 100%; height: 100%; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
  .landing-footer { background: #041c18; color: #f8f7f2; text-align: center; padding: 3.5rem 1.25rem 2rem; border-top: 1px solid rgba(140,192,173,0.25); }
  .footer-crest { display: block; width: auto; height: 44px; max-width: 64px; object-fit: contain; border: 0; border-radius: 0; padding: 0; margin: 0 auto 1rem; }
  .footer-motto { max-width: 740px; margin: 0 auto; color: #e0e9e3; font-family: Georgia, "Times New Roman", serif; font-size: clamp(1.1rem, 2.2vw, 1.5rem); line-height: 1.6; }
  .landing-footer-links { display: flex; justify-content: center; flex-wrap: wrap; gap: 1.3rem 2rem; margin-top: 1.8rem; }
  .landing-footer-links button { color: #e4eee8; background: transparent; border: 0; font: inherit; font-size: 0.87rem; cursor: pointer; }
  .landing-footer-links button:hover { color: #f3cf65; }
  #authSection .reveal { opacity: 1; transform: none; transition: opacity 650ms ease, transform 650ms cubic-bezier(0.2,0.7,0.2,1); transition-delay: var(--reveal-delay,0ms); }
  #authSection.reveal-ready .reveal:not(.is-visible) { opacity: 0; transform: translateY(24px); }
  .identity-card:nth-child(2), .value-card:nth-child(2) { --reveal-delay: 80ms; }
  .identity-card:nth-child(3), .value-card:nth-child(3) { --reveal-delay: 160ms; }
  .value-card:nth-child(4) { --reveal-delay: 80ms; }
  .value-card:nth-child(5) { --reveal-delay: 160ms; }
  .value-card:nth-child(6) { --reveal-delay: 240ms; }
  @media (min-width: 960px) {
    .landing-hero { grid-template-columns: minmax(0,1.1fr) minmax(330px,0.72fr); }
    .identity-layout { grid-template-columns: minmax(0,3fr) minmax(240px,1fr); }
    .identity-cards { grid-template-columns: repeat(3,minmax(0,1fr)); }
    .purpose-layout { grid-template-columns: minmax(0,1fr) minmax(280px,0.9fr); }
    .values-grid { grid-template-columns: repeat(3,minmax(0,1fr)); }
  }
  @media (min-width: 640px) and (max-width: 959px) {
    .landing-nav { display: flex; flex-wrap: wrap; }
    .landing-nav-links { order: 3; width: 100%; padding: 0.2rem 0 0; }
    .landing-hero { grid-template-columns: 1fr; max-width: 760px; gap: 2.5rem; text-align: center; }
    .hero-copy { max-width: 680px; margin: 0 auto; }
    .hero-description { margin-left: auto; margin-right: auto; }
    .hero-actions { justify-content: center; }
    .auth-panel { width: min(100%,560px); margin: 0 auto; text-align: left; }
    .identity-layout, .purpose-layout { grid-template-columns: 1fr; }
    .identity-cards { grid-template-columns: repeat(2,minmax(0,1fr)); }
    .identity-card:last-child { grid-column: 1 / -1; }
    .editorial-frame img { min-height: 0; height: clamp(260px,42vw,420px); max-height: 420px; }
    .purpose-photo img { min-height: 0; height: clamp(260px,42vw,420px); max-height: 420px; }
    .values-grid { grid-template-columns: repeat(2,minmax(0,1fr)); }
  }
  @media (max-width: 680px) {
    #authSection { margin-top: -0.7rem; }
  }
  @media (max-width: 639px) {
    #authSection button { min-height: 44px; }
    .landing-hero { grid-template-columns: 1fr; }
    .landing-nav { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 0.35rem 0.65rem; min-height: 0; padding: 0.45rem 0.75rem; }
    .landing-brand { min-width: 0; gap: 0.5rem; }
    .landing-brand-mark { width: auto; height: 44px; flex-basis: auto; }
    .landing-brand-name { font-size: 0.72rem; letter-spacing: 0.1em; }
    .landing-brand-tagline { font-size: 0.68rem; }
    .landing-nav-actions { grid-column: 2; grid-row: 1; gap: 0.35rem; }
    .landing-nav-actions .btn, .landing-nav-actions .btn-outline { min-height: 44px; padding: 0.35rem 0.5rem; font-size: 0.7rem; }
    .landing-nav-links { grid-column: 1 / -1; grid-row: 2; order: initial; display: flex; justify-content: space-between; width: 100%; gap: 0.2rem; padding: 0; }
    .landing-nav-links a { display: flex; align-items: center; min-height: 44px; font-size: clamp(0.68rem,3vw,0.78rem); white-space: nowrap; }
    .landing-hero { padding-top: 3rem; padding-bottom: 3.5rem; }
    .hero-crest { width: clamp(112px, 35vw, 150px); height: auto; }
    .hero-actions { flex-direction: column; align-items: stretch; }
    .hero-actions > * { min-height: 44px; display: flex; align-items: center; justify-content: center; text-align: center; }
    .identity-layout, .identity-cards, .purpose-layout { grid-template-columns: 1fr; }
    .identity-card:last-child { grid-column: auto; }
    .identity-card, .value-card { width: 100%; }
    .editorial-frame img, .purpose-photo img { min-height: 0; height: clamp(220px,68vw,360px); max-height: 360px; }
    .values-grid { grid-template-columns: 1fr; }
    .value-card { min-height: 0; }
    .landing-light, .purpose-section, .values-section { padding-left: 1rem; padding-right: 1rem; }
  }
  @media (max-width: 380px) {
    .landing-brand-mark { width: auto; height: 44px; flex-basis: auto; }
    .landing-brand-name { font-size: 0.66rem; letter-spacing: 0.06em; }
    .landing-nav-actions { gap: 0.25rem; }
    .landing-nav-actions .btn, .landing-nav-actions .btn-outline { padding: 0.3rem 0.38rem; font-size: 0.66rem; }
    .landing-nav-links { gap: 0; }
    .landing-nav-links a { font-size: 0.66rem; }
  }
  @media (prefers-reduced-motion: reduce) {
    html { scroll-behavior: auto; }
    #authSection *, #scrollProgress { transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; }
  }
</style>
</head>
<body>
<div class="container">
  <div id="authSection">
    <div id="scrollProgress" role="progressbar" aria-label="Page scroll progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"></div>
    <nav class="landing-nav" aria-label="Main navigation">
      <a class="landing-brand" href="#authSection" aria-label="A&M Group home">
        <span class="landing-brand-mark"><img src="/static/crest.jpeg" alt="A&amp;M Group Crest" onerror="this.style.display='none'; this.nextElementSibling.style.display='block'" /><span style="display:none;">A&amp;M</span></span>
        <span><span class="landing-brand-name">A&amp;M GROUP</span><span class="landing-brand-tagline" style="display:block;">Impacting Lives</span></span>
      </a>
      <div class="landing-nav-links">
        <a href="#who-we-are">Who We Are</a>
        <a href="#our-purpose">Our Purpose</a>
        <a href="#our-values">Our Values</a>
      </div>
      <div class="landing-nav-actions">
        <button type="button" class="btn-outline" onclick="focusAuthEmail()">Sign In</button>
        <button type="button" class="btn" onclick="focusAuthEmail()">Enter Terminal</button>
      </div>
    </nav>

    <section class="landing-hero" aria-labelledby="landing-title">
      <div class="hero-copy reveal">
        <img class="hero-crest" src="/static/crest.jpeg" alt="A&amp;M Group Crest" />
        <p class="hero-eyebrow">A&amp;M GROUP</p>
        <h1 id="landing-title" class="reveal">IMPACTING LIVES</h1>
        <p class="hero-subtitle">Vision &bull; Purpose &bull; Leadership &bull; Strategic Direction</p>
        <p class="hero-description">Building sustainable businesses that create opportunities, meet essential needs, and make life better for people and communities.</p>
        <div class="hero-actions">
          <button type="button" class="btn" onclick="focusAuthEmail()">Enter Trading Terminal (1st Event Free)</button>
          <a class="btn-outline" href="#who-we-are">Read Our Story</a>
        </div>
      </div>

      <div class="auth-panel reveal">
        <div id="authMain">
          <div class="auth-panel-logo"><div class="crest" id="authLogoSlot">A&amp;M</div></div>
          <h2 id="authHeading">Sign In to Trading Terminal</h2>
          <div id="regFields" class="hidden">
            <label for="regName">Full Name</label><input type="text" id="regName" placeholder="e.g. John Kamau" style="margin-bottom:0.75rem;" />
            <label for="regPhone">WhatsApp / Phone Number</label><input type="text" id="regPhone" placeholder="e.g. +254 712 345678" style="margin-bottom:0.75rem;" />
            <div class="terms-check">
              <input type="checkbox" id="registerTerms" required />
              <div><label for="registerTerms" style="color:var(--text); font-size:inherit; margin:0;">I have read and agree to the Terms &amp; Conditions, Risk Disclaimer, and Educational-Only Policy.</label>
                <button type="button" class="terms-link" onclick="openTerms()">Read terms</button>
              </div>
            </div>
          </div>
          <label for="authEmail">Email Address</label><input type="email" id="authEmail" placeholder="you@example.com" style="margin-bottom:0.75rem;" />
          <label for="authPass">Password</label>
          <div style="position:relative;">
            <input type="password" id="authPass" placeholder="••••••••" style="margin-bottom:1rem; padding-right:2.5rem;" />
            <button type="button" aria-label="Show password" title="Show password" onclick="togglePasswordVisibility('authPass', this)" style="position:absolute; right:10px; top:50%; transform:translateY(-50%); color:var(--gold); background:transparent; border:0; padding:0; cursor:pointer;">👁</button>
          </div>
          <p id="forgotRow" style="text-align:right; font-size:0.8rem; margin:-0.5rem 0 1rem 0;"><a href="#" onclick="showReset(); return false;">Forgot Password?</a></p>
          <button class="btn auth-submit" style="width:100%;" onclick="submitAuth()" id="authSubmitBtn">Sign In to Terminal</button>
          <p id="authErr" style="font-size:0.82rem; margin-top:0.6rem; text-align:center;"></p>
          <p class="auth-links" style="text-align:center; font-size:0.85rem; margin-top:1rem;">
            <span id="togglePrompt">New to A&amp;M Group?</span>
            <a href="#" style="font-weight:700;" onclick="toggleAuthMode(); return false;" id="toggleLink">Create Account</a>
          </p>
          <p style="text-align:center; margin-top:0.6rem;"><button type="button" class="terms-link" onclick="openTerms()">View Terms &amp; Risk Disclaimer</button></p>
        </div>

        <div id="resetView" class="hidden">
          <h2 style="justify-content:center; margin-bottom:0.4rem;">Reset Your Password</h2>
          <p style="font-size:0.82rem; color:var(--muted); margin-bottom:1rem; text-align:center;">Enter the email and WhatsApp number you registered with, then choose a new password.</p>
          <label for="resetEmail">Registered Email</label><input type="email" id="resetEmail" placeholder="you@example.com" style="margin-bottom:0.75rem;" />
          <label for="resetPhone">Registered WhatsApp Number</label><input type="text" id="resetPhone" placeholder="e.g. +254 712 345678" style="margin-bottom:0.75rem;" />
          <label for="resetPass">New Password</label>
          <div style="position:relative;">
            <input type="password" id="resetPass" placeholder="At least 8 characters" style="margin-bottom:1rem; padding-right:2.5rem;" />
            <button type="button" aria-label="Show password" title="Show password" onclick="togglePasswordVisibility('resetPass', this)" style="position:absolute; right:10px; top:50%; transform:translateY(-50%); color:var(--gold); background:transparent; border:0; padding:0; cursor:pointer;">👁</button>
          </div>
          <button class="btn auth-submit" style="width:100%;" onclick="submitReset()" id="resetBtn">Reset Password</button>
          <p id="resetErr" style="font-size:0.82rem; margin-top:0.6rem; text-align:center;"></p>
          <p id="resetOk" style="font-size:0.85rem; margin-top:0.6rem; text-align:center; font-weight:700;"></p>
          <p class="auth-links" style="text-align:center; font-size:0.85rem; margin-top:1rem;">
            <a href="#" style="font-weight:700;" onclick="hideReset(); return false;">&larr; Back to Sign In</a>
          </p>
        </div>
      </div>
    </section>

    <section class="landing-light" id="who-we-are" aria-labelledby="who-heading">
      <div class="landing-inner">
        <p class="section-kicker">A foundation for lasting impact</p>
        <h2 class="section-heading reveal" id="who-heading">Who We Are &bull; Our Vision &bull; Our Mission</h2>
        <div class="identity-layout">
          <div class="identity-cards">
            <article class="identity-card reveal">
              <h3>Who We Are</h3>
              <p>A&amp;M Group is a long-term business vision built around a simple belief: business should do more than generate profit. It should create opportunity, solve real problems, and improve the lives of the people it serves. Our ambition is to develop a responsible group of sustainable businesses that can grow over time while contributing positively to families and communities.</p>
            </article>
            <article class="identity-card reveal">
              <h3>Our Vision &mdash; Impacting Lives</h3>
              <p>We envision a future in which A&amp;M Group's businesses help people live with greater dignity, opportunity, security, and hope. We want our success to be visible not only in the strength of our companies, but also in the positive difference they make in people's everyday lives.</p>
            </article>
            <article class="identity-card reveal">
              <h3>Our Mission</h3>
              <p>To build and manage sustainable businesses that meet essential human needs, create fair employment, open doors for future generations, and reinvest responsibly in opportunities that strengthen our communities.</p>
            </article>
          </div>
          <div class="editorial-frame reveal"><img src="/static/mission-team.jpg" alt="A&amp;M Group Collaboration" onerror="this.style.display='none'" /></div>
        </div>
      </div>
    </section>

    <section class="purpose-section" id="our-purpose" aria-labelledby="purpose-heading">
      <div class="landing-inner purpose-layout">
        <div class="purpose-copy">
          <p class="section-kicker">Empathy into practical, lasting good</p>
          <h2 id="purpose-heading" class="reveal">The Story Behind Our Purpose</h2>
          <p class="reveal">The heart of A&amp;M Group comes from understanding that not every family can afford every opportunity. A childhood experience such as missing a school trip because the money was not available can stay with someone for years. It can remind us that what seems small to one person may mean a great deal to another.</p>
          <p class="reveal">That understanding inspires a desire to make life a little easier for people facing hardship: to help a child take part, to help a parent carry a little less worry, to give someone a fair chance at work, and to treat people with dignity. A&amp;M Group does not seek to erase the past; it seeks to turn empathy into practical, lasting good.</p>
        </div>
        <div class="purpose-photo reveal"><img src="/static/purpose-trip.jpg" alt="Impacting Lives" onerror="this.style.display='none'" /></div>
      </div>
    </section>

    <section class="values-section" id="our-values" aria-labelledby="values-heading">
      <div class="landing-inner">
        <p class="section-kicker">The principles that guide our work</p>
        <h2 class="section-heading reveal" id="values-heading">OUR 6 CORE VALUES</h2>
        <div class="values-grid">
          <article class="value-card reveal">
            <div class="value-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="3.2"/><path d="M5 20c.7-3.4 3.1-5.2 7-5.2s6.3 1.8 7 5.2M4 7h2m12 0h2M12 2v2"/></svg></div>
            <h3>Human Dignity</h3><p>Every person deserves to be treated with respect, whatever their circumstances.</p>
          </article>
          <article class="value-card reveal">
            <div class="value-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 19 6v5c0 4.6-2.8 7.8-7 10-4.2-2.2-7-5.4-7-10V6l7-3Z"/><path d="m9 12 2 2 4-4"/></svg></div>
            <h3>Integrity</h3><p>We aim to do business honestly, keep our commitments, and take responsibility for our decisions.</p>
          </article>
          <article class="value-card reveal">
            <div class="value-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 19h16M6 16l4-5 3 3 5-8"/><path d="M15 6h3v3"/></svg></div>
            <h3>Diligence</h3><p>We value disciplined work, learning, patience, and consistency over shortcuts.</p>
          </article>
          <article class="value-card reveal">
            <div class="value-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 4 7v5c0 4 3.2 7.2 8 9 4.8-1.8 8-5 8-9V7l-8-4Z"/><path d="M8 12h8M12 8v8"/></svg></div>
            <h3>Stewardship</h3><p>We protect capital, use resources carefully, and build businesses that can endure.</p>
          </article>
          <article class="value-card reveal">
            <div class="value-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20s-8-4.4-8-10a4.5 4.5 0 0 1 8-2.8A4.5 4.5 0 0 1 20 10c0 5.6-8 10-8 10Z"/><path d="M8 12h8m-4-4v8"/></svg></div>
            <h3>Service</h3><p>We look for real needs we can meet and practical ways to help.</p>
          </article>
          <article class="value-card reveal">
            <div class="value-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20V8l8-4 8 4v12M8 20v-6h8v6"/><path d="M9 9h.01M15 9h.01"/></svg></div>
            <h3>Opportunity</h3><p>We want our businesses to create jobs, develop skills, and open pathways for others.</p>
          </article>
        </div>
      </div>
    </section>

    <footer class="landing-footer">
      <img class="footer-crest" src="/static/crest.jpeg" alt="A&amp;M Group Crest" />
      <p class="footer-motto">A&amp;M GROUP &mdash; Impacting lives, one business, one opportunity, and one person at a time.</p>
      <nav class="landing-footer-links" aria-label="Footer navigation">
        <a href="#who-we-are">Who We Are</a>
        <a href="#our-purpose">Our Purpose</a>
        <a href="#our-values">Our Values</a>
        <button type="button" onclick="openTerms()">View Terms &amp; Risk Disclaimer</button>
      </nav>
    </footer>
  </div>

  <div id="appSection" class="hidden">
    <header>
      <div class="brand">
        <div class="crest" id="headerLogoSlot">A&amp;M</div>
        <div>
          <div class="dept-tag">A&amp;M Group — Trading &amp; Finance Department</div>
          <h1 style="font-size:1.3rem;">Institutional Red-Folder News Terminal</h1>
        </div>
      </div>
      <div class="top-actions">
        <span id="userWelcome" style="font-size:0.82rem; color:var(--muted);"></span>
        <button class="btn-outline hidden" id="adminBtn" onclick="toggleAdmin()">👑 Admin Monitor</button>
        <button class="btn-outline hidden" id="previewBtn" onclick="togglePreview()">👁️ Preview Client View</button>
        <label class="btn-outline desk-only" style="margin:0; cursor:pointer;">🖼️ Upload Logo<input type="file" accept="image/*" style="display:none;" onchange="handleLogo(event)" /></label>
        <button class="btn-outline" onclick="logout()">Logout</button>
      </div>
    </header>

    <div id="adminPanel" class="card hidden">
      <h2><span>👑 A&amp;M Group — Registered Users &amp; Activity Monitor</span> <span id="dbStatusBadge" style="font-size:0.75rem; color:var(--green);"></span></h2>
      <table>
        <thead><tr><th>Name</th><th>Email</th><th>WhatsApp</th><th>Calculations</th><th>Joined</th><th>Last Active</th></tr></thead>
        <tbody id="adminTableBody"></tbody>
      </table>
    </div>

    <div class="card desk-only" id="queueCard">
      <h2><span>📡 Active Next-Event Client Queue</span> <button class="btn-outline" onclick="loadQueue()">🔄 Refresh</button></h2>
      <p style="font-size:0.8rem; color:var(--muted); margin-bottom:0.75rem;">Clients only ever see the earliest scheduled date. An event stays visible for 2 hours after its release (the decoder window), then drops off automatically.</p>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Event</th><th>Release (local)</th><th>Release (UTC)</th><th>Status</th><th></th></tr></thead>
        <tbody id="queueBody"></tbody>
      </table></div>
    </div>

    <div id="curFilter" class="cur-filter desk-only"></div>

    <div id="tabsRow" class="desk-only" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem; margin-bottom:1.25rem;">
      <div class="tabs" id="tabsBox" style="margin:0;">
        <button class="tab active" id="tabNFP" onclick="switchTab('NFP')">🇺🇸 NFP V2 Predictor</button>
        <button class="tab" id="tabCPI" onclick="switchTab('CPI')">🔥 CPI Predictor</button>
        <button class="tab" id="tabPPI" onclick="switchTab('PPI')">🏭 PPI V3 Predictor</button>
        <button class="tab" id="tabFOMC" onclick="switchTab('FOMC')">🏛️ FOMC &amp; Fed Chair</button>
      </div>
      <div style="display:flex; gap:0.5rem; flex-wrap:wrap;">
        <button class="btn desk-only" id="autoFetchBtn" onclick="autoFetch()">⚡ Auto-Fetch Latest Fed &amp; Oil Data</button>
        <button class="btn-outline desk-only" id="loadPreviousBtn" onclick="loadPreviousMonthActuals()">⏪ Load Previous Month's Actuals</button>
      </div>
    </div>
    <p id="fetchStatus" class="desk-only" style="font-size:0.8rem; color:var(--gold); margin-bottom:1rem;"></p>
    <p id="adminDraftStatus" class="desk-only" aria-live="polite" style="font-size:0.72rem; color:var(--muted); margin:-0.7rem 0 0.8rem;"></p>
    <div id="liveWindowBanner" class="desk-only live-window-banner hidden" role="status">
      <div><strong>🔔 LIVE RELEASE WINDOW</strong><div id="liveWindowText" style="font-size:0.82rem; color:var(--muted);"></div></div>
      <button class="btn-outline" onclick="openLiveWindowDecoder()">Open quick decoder</button>
    </div>

    <div id="viewNFP" class="grid">
      <div class="card desk-only" id="nfpInputCard">
        <h2><span>1. NFP Survey-Week Proxy Inputs (V2)</span> <span style="font-size:0.75rem; color:var(--muted);">Week of 12th</span></h2>
        <div class="form-grid">
          <div><label>NFP Consensus Forecast (K)</label><input type="number" id="nfp_cons" value="110" /></div>
          <div><label>Strike / Weather Adj (K)</label><input type="number" id="nfp_strike" value="0" /></div>
          <div><label>ISM Services Emp Actual [22%]</label><input type="number" id="nfp_isms" value="51.8" step="0.1" /></div>
          <div><label>ISM Services Emp Prev</label><input type="number" id="nfp_isms_p" value="50.2" step="0.1" /></div>
          <div><label>Initial Claims 12th-Wk Δ (K) [16%]</label><input type="number" id="nfp_icsa" value="-8" step="0.1" /></div>
          <div><label>Continuing Claims 12th-Wk Δ (K) [12%]</label><input type="number" id="nfp_ccsa" value="-25" step="0.1" /></div>
          <div><label>ADP Actual (K) [14%]</label><input type="number" id="nfp_adp" value="135" /></div>
          <div><label>ADP Consensus (K)</label><input type="number" id="nfp_adp_c" value="105" /></div>
          <div><label>Homebase Hours % Δ [12%]</label><input type="number" id="nfp_hb" value="1.1" step="0.1" /></div>
          <div><label>Conf. Board Labor Diff Δ [8%]</label><input type="number" id="nfp_labor" value="1.5" step="0.1" /></div>
          <div><label>ISM Mfg Emp Actual [8%]</label><input type="number" id="nfp_ismm" value="49.5" step="0.1" /></div>
          <div><label>ISM Mfg Emp Prev</label><input type="number" id="nfp_ismm_p" value="48.8" step="0.1" /></div>
          <div><label>NFIB Hiring Plans Actual (%) [8%]</label><input type="number" id="nfp_nfib" value="18.0" step="0.5" /></div>
          <div><label>NFIB Hiring Plans Prev (%)</label><input type="number" id="nfp_nfib_p" value="17.0" step="0.5" /></div>
          <div style="grid-column: span 2;"><label>Prior-Month Govt Education Swing (K) [50% Reversion ≥ ±35K]</label><input type="number" id="nfp_edu" value="0.0" step="1" /></div>
          <div class="check-row">
            <input type="checkbox" id="nfp_summer" />
            <label for="nfp_summer" style="margin:0; color:var(--text); cursor:pointer;">Jul–Sep Back-to-School Window? (Widens No-Trade Buffer to ±40K)</label>
          </div>
        </div>
        <button class="btn" style="width:100%; margin-top:1rem;" onclick="calcNFP()">Calculate V2 NFP Outcome &amp; Gold/FX Spikes</button>

        <details class="source-guide" open>
          <summary>📖 Where to Find Manual NFP Numbers (Free Official Links)</summary>
          <ul>
            <li><strong>Consensus, ADP &amp; ISM Employment:</strong> <a href="https://www.forexfactory.com/calendar" target="_blank">Forex Factory Calendar</a> (Filter USD red/orange events during NFP week).</li>
            <li><strong>NFIB Small Business Hiring Plans (%):</strong> <a href="https://www.nfib.com/news/press-release/" target="_blank">NFIB Jobs Report</a> (Released Tuesday morning of NFP week).</li>
            <li><strong>Homebase Hours % Δ:</strong> <a href="https://www.joinhomebase.com/data" target="_blank">Homebase Main Street Health</a> (Small business hours worked for the week of the 12th).</li>
            <li><strong>Conf. Board Labor Differential Δ:</strong> <a href="https://www.conference-board.org/topics/consumer-confidence" target="_blank">Conference Board Survey</a> (Subtract "Jobs Hard to Get %" from "Jobs Plentiful %").</li>
            <li><strong>Prior Govt Education Swing &amp; Strikes:</strong> <a href="https://www.bls.gov/news.release/empsit.nr0.htm" target="_blank">BLS Employment Summary</a> &amp; <a href="https://www.bls.gov/wsp/" target="_blank">BLS Strike Report</a>.</li>
          </ul>
        </details>
      </div>

      <div>
        <div class="card client-only" id="nfpClientPanel">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-bottom:0.9rem;">
            <div class="desk-badge" id="nfpBadge">🏛️ A&amp;M Group Research Desk — Official Pre-Release Signal</div>
            <button class="btn-outline" onclick="loadSignals()">🔄 Refresh Latest Desk Signal</button>
          </div>
          <h2><span>🇺🇸 NFP — Forecast &amp; XAU/USD + FX Spike Matrix</span> <span id="nfpCTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="nfpCBias" class="big-score neut">Loading...</span>
              <span id="nfpCScore" style="font-weight:700;"></span>
            </div>
            <p id="nfpCSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="nfpCPairs"></tbody>
          </table>
        </div>

        <div class="card desk-only" id="nfpDeskCard">
          <h2><span>2. V2 NFP Forecast &amp; XAU/USD + FX Spike Matrix</span> <span id="nfpTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box" id="nfpBox">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="nfpBias" class="big-score bull">READY</span>
              <span id="nfpScore" style="font-weight:700;"></span>
            </div>
            <p id="nfpSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="nfpPairs"></tbody>
          </table>
        </div>

        <div class="card">
          <h2>⚡ 3. Post-Release NFP &amp; XAU/USD Action Decoder (After 8:30 AM Print)</h2>
          <div class="form-grid">
            <div><label>Actual NFP Print (K)</label><input type="number" id="dec_nfp_act" value="165" /></div>
            <div><label>2-Month Net Revisions (K)</label><input type="number" id="dec_nfp_rev" value="20" /></div>
            <div><label>Unemployment Forecast (%)</label><input type="number" id="dec_un_f" value="4.1" step="0.1" /></div>
            <div><label>Unemployment Actual (%)</label><input type="number" id="dec_un_a" value="4.0" step="0.1" /></div>
            <div><label>Avg Hourly Earnings Forecast (%)</label><input type="number" id="dec_ahe_f" value="0.3" step="0.1" /></div>
            <div><label>Avg Hourly Earnings Actual (%)</label><input type="number" id="dec_ahe_a" value="0.4" step="0.1" /></div>
          </div>
          <button class="btn-outline" style="width:100%; margin-top:0.85rem;" onclick="decodeNFP()">Decode Actual NFP &amp; Get Gold/FX Trade Plan</button>
          <div id="nfpDecodeOut" class="decoder-box hidden"></div>
        </div>
      </div>
    </div>

    <div id="viewCPI" class="grid hidden">
      <div class="card desk-only" id="cpiInputCard">
        <h2><span>1. CPI Leading Inflation Proxies</span> <span style="font-size:0.75rem; color:var(--muted);">8-Factor Model</span></h2>
        <div class="form-grid">
          <div><label>CPI MoM Consensus (%) [Target]</label><input type="number" id="cpi_cons" value="0.3" step="0.05" /></div>
          <div><label>Cleveland Fed Nowcast MoM (%) [25%]</label><input type="number" id="cpi_clev" value="0.38" step="0.01" /></div>
          <div><label>WTI Oil / Gas Monthly % Δ [18%]</label><input type="number" id="cpi_gas" value="4.2" step="0.1" /></div>
          <div><label>Core PPI MoM Surprise (%) [10%]</label><input type="number" id="cpi_ppi" value="0.1" step="0.05" /></div>
          <div><label>ISM Services Prices Paid [15%]</label><input type="number" id="cpi_srvp" value="58.5" step="0.1" /></div>
          <div><label>ISM Services Prices Prev</label><input type="number" id="cpi_srvp_p" value="56.2" step="0.1" /></div>
          <div><label>ISM Mfg Prices Paid [12%]</label><input type="number" id="cpi_mfgp" value="54.0" step="0.1" /></div>
          <div><label>ISM Mfg Prices Prev</label><input type="number" id="cpi_mfgp_p" value="52.1" step="0.1" /></div>
          <div><label>Manheim Used Cars % Δ [8%]</label><input type="number" id="cpi_manheim" value="1.2" step="0.1" /></div>
          <div><label>Market Rent Index MoM % [7%]</label><input type="number" id="cpi_rent" value="0.4" step="0.05" /></div>
          <div><label>NFIB Small Biz Price Plans % [5%]</label><input type="number" id="cpi_nfib" value="26" /></div>
        </div>
        <button class="btn" style="width:100%; margin-top:1rem;" onclick="calcCPI()">Calculate CPI Outcome &amp; Gold/FX Spikes</button>

        <details class="source-guide" open>
          <summary>📖 Where to Find Manual CPI Numbers (Free Official Links)</summary>
          <ul>
            <li><strong>Cleveland Fed Nowcast MoM (%):</strong> <a href="https://www.clevelandfed.org/indicators-and-data/inflation-nowcasting" target="_blank">Cleveland Fed Inflation Nowcasting</a> (Updated daily).</li>
            <li><strong>CPI Consensus &amp; Core PPI Surprise:</strong> <a href="https://www.forexfactory.com/calendar" target="_blank">Forex Factory Calendar</a>.</li>
            <li><strong>ISM Services &amp; Mfg Prices Paid:</strong> <a href="https://www.ismworld.org/supply-management-news-and-reports/reports/ism-pmi-reports/" target="_blank">ISM PMI Reports</a> (Check "Prices" sub-index).</li>
            <li><strong>Manheim Used Cars % Δ:</strong> <a href="https://site.manheim.com/en/services/consulting/used-vehicle-value-index.html" target="_blank">Manheim Used Vehicle Value Index</a>.</li>
            <li><strong>Market Rent Index &amp; NFIB Price Plans:</strong> <a href="https://www.apartmentlist.com/research/category/data-rent-estimates" target="_blank">Apartment List Rent Report</a> &amp; <a href="https://www.nfib.com/surveys/small-business-economic-trends/" target="_blank">NFIB Economic Trends</a>.</li>
          </ul>
        </details>
      </div>

      <div>
        <div class="card client-only" id="cpiClientPanel">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-bottom:0.9rem;">
            <div class="desk-badge" id="cpiBadge">🏛️ A&amp;M Group Research Desk — Official Pre-Release Signal</div>
            <button class="btn-outline" onclick="loadSignals()">🔄 Refresh Latest Desk Signal</button>
          </div>
          <h2><span>🔥 CPI — Forecast &amp; XAU/USD + FX Spike Matrix</span> <span id="cpiCTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="cpiCBias" class="big-score neut">Loading...</span>
              <span id="cpiCScore" style="font-weight:700;"></span>
            </div>
            <p id="cpiCSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="cpiCPairs"></tbody>
          </table>
        </div>

        <div class="card desk-only" id="cpiDeskCard">
          <h2><span>2. CPI Forecast &amp; XAU/USD + FX Spike Matrix</span> <span id="cpiTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box" id="cpiBox">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="cpiBias" class="big-score bull">READY</span>
              <span id="cpiScore" style="font-weight:700;"></span>
            </div>
            <p id="cpiSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="cpiPairs"></tbody>
          </table>
        </div>

        <div class="card">
          <h2>⚡ 3. Post-Release CPI &amp; XAU/USD Action Decoder (After 8:30 AM Print)</h2>
          <div class="form-grid">
            <div><label>Headline CPI MoM Forecast (%)</label><input type="number" id="dec_cpi_hf" value="0.3" step="0.1" /></div>
            <div><label>Headline CPI MoM Actual (%)</label><input type="number" id="dec_cpi_ha" value="0.4" step="0.1" /></div>
            <div><label>Core CPI MoM Forecast (%)</label><input type="number" id="dec_cpi_cf" value="0.3" step="0.1" /></div>
            <div><label>Core CPI MoM Actual (%)</label><input type="number" id="dec_cpi_ca" value="0.4" step="0.1" /></div>
          </div>
          <button class="btn-outline" style="width:100%; margin-top:0.85rem;" onclick="decodeCPI()">Decode Actual CPI &amp; Get Gold/FX Trade Plan</button>
          <div id="cpiDecodeOut" class="decoder-box hidden"></div>
        </div>
      </div>
    </div>

    <div id="viewPPI" class="grid hidden">
      <div class="card desk-only" id="ppiInputCard">
        <h2><span>1. PPI V3 Core-Anchored Producer-Price Proxies</span> <span style="font-size:0.75rem; color:var(--muted);">Core Momentum Engine + 3 Guards</span></h2>
        <div class="form-grid">
          <div><label>PPI MoM Consensus (%) [Reference]</label><input type="number" id="ppi_cons" value="0.3" step="0.05" /></div>
          <div><label>Core PPI MoM Consensus (%) [Target]</label><input type="number" id="ppi_core_cons" value="0.2" step="0.05" /></div>
          <div><label>S&amp;P 500 Prior-Month % Δ [30% Core Fee Proxy]</label><input type="number" id="ppi_sp500" value="0.0" step="0.1" /></div>
          <div><label>WTI Oil / Gas Monthly % Δ [18%]</label><input type="number" id="ppi_gas" value="-10.3" step="0.1" /></div>
          <div><label>ISM Services Prices Paid [22%]</label><input type="number" id="ppi_srvp" value="73.0" step="0.1" /></div>
          <div><label>ISM Services Prices Prev</label><input type="number" id="ppi_srvp_p" value="74.0" step="0.1" /></div>
          <div><label>ISM Mfg Prices Paid [18%]</label><input type="number" id="ppi_mfgp" value="75.2" step="0.1" /></div>
          <div><label>ISM Mfg Prices Prev</label><input type="number" id="ppi_mfgp_p" value="77.9" step="0.1" /></div>
          <div><label>Regional Fed Prices Paid (Empire/Philly) [14%]</label><input type="number" id="ppi_fed" value="28.0" step="0.1" /></div>
          <div><label>Regional Fed Prices Paid Prev</label><input type="number" id="ppi_fed_p" value="24.0" step="0.1" /></div>
          <div><label>Freight Rate % Δ [8%]</label><input type="number" id="ppi_frt" value="2.0" step="0.1" /></div>
          <div><label>Agri &amp; Metals % Δ [8%]</label><input type="number" id="ppi_met" value="1.5" step="0.1" /></div>
          <div><label>NFIB Small Biz Price Plans % [7%]</label><input type="number" id="ppi_nfib" value="37.0" step="0.5" /></div>
          <div><label>Import Price Surprise (%) [5%]</label><input type="number" id="ppi_imp" value="0.0" step="0.1" /></div>
          <div class="check-row">
            <input type="checkbox" id="ppi_jj" />
            <label for="ppi_jj" style="margin:0; color:var(--text); cursor:pointer;">Jan / Jul Seasonal-Reset Window? (Widens No-Trade Gate to ±40)</label>
          </div>
        </div>
        <button class="btn" style="width:100%; margin-top:1rem;" onclick="calcPPI()">Calculate PPI V3 Outcome &amp; Gold/FX Spikes</button>

        <details class="source-guide" open>
          <summary>📖 Where to Find Manual PPI Numbers (Free Official Links)</summary>
          <ul>
            <li><strong>PPI Consensus &amp; Import Price Surprise:</strong> <a href="https://www.forexfactory.com/calendar" target="_blank">Forex Factory Calendar</a> (USD events: PPI and Import Prices actual vs forecast).</li>
            <li><strong>ISM Services &amp; Mfg Prices Paid:</strong> <a href="https://www.ismworld.org/supply-management-news-and-reports/reports/ism-pmi-reports/" target="_blank">ISM PMI Reports</a> (Check the "Prices" sub-index in each report).</li>
            <li><strong>Regional Fed Prices Paid:</strong> <a href="https://www.newyorkfed.org/survey/empire/empiresurvey_overview" target="_blank">NY Empire State Survey</a> &amp; <a href="https://www.philadelphiafed.org/manufacturing-bos" target="_blank">Philadelphia Fed Manufacturing Survey</a> (Enter the average of the two Prices Paid readings, and last month's average).</li>
            <li><strong>Oil, Metals, Agriculture &amp; Freight % Δ:</strong> <a href="https://tradingeconomics.com/commodities" target="_blank">Trading Economics Commodities</a> (Energy, metals, agriculture and freight indexes).</li>
            <li><strong>NFIB Price Plans (%):</strong> <a href="https://www.nfib.com/surveys/small-business-economic-trends/" target="_blank">NFIB Economic Trends</a>.</li>
          </ul>
        </details>
      </div>

      <div>
        <div class="card client-only" id="ppiClientPanel">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-bottom:0.9rem;">
            <div class="desk-badge" id="ppiBadge">🏛️ A&amp;M Group Research Desk — Official Pre-Release Signal</div>
            <button class="btn-outline" onclick="loadSignals()">🔄 Refresh Latest Desk Signal</button>
          </div>
          <h2><span>🏭 PPI — Forecast &amp; XAU/USD + FX Spike Matrix</span> <span id="ppiCTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="ppiCBias" class="big-score neut">Loading...</span>
              <span id="ppiCScore" style="font-weight:700;"></span>
            </div>
            <p id="ppiCSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="ppiCPairs"></tbody>
          </table>
        </div>

        <div class="card desk-only" id="ppiDeskCard">
          <h2><span>2. PPI V3 Forecast &amp; XAU/USD + FX Spike Matrix</span> <span id="ppiTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box" id="ppiBox">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="ppiBias" class="big-score bull">READY</span>
              <span id="ppiScore" style="font-weight:700;"></span>
            </div>
            <p id="ppiSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="ppiPairs"></tbody>
          </table>
        </div>

        <div class="card">
          <h2>⚡ 3. Post-Release PPI &amp; XAU/USD Action Decoder (After 8:30 AM Print)</h2>
          <div class="form-grid">
            <div><label>Headline PPI MoM Forecast (%)</label><input type="number" id="dec_ppi_hf" value="0.3" step="0.1" /></div>
            <div><label>Headline PPI MoM Actual (%)</label><input type="number" id="dec_ppi_ha" value="0.5" step="0.1" /></div>
            <div><label>Core PPI MoM Forecast (%)</label><input type="number" id="dec_ppi_cf" value="0.3" step="0.1" /></div>
            <div><label>Core PPI MoM Actual (%)</label><input type="number" id="dec_ppi_ca" value="0.2" step="0.1" /></div>
          </div>
          <button class="btn-outline" style="width:100%; margin-top:0.85rem;" onclick="decodePPI()">Decode Actual PPI &amp; Get Gold/FX Trade Plan</button>
          <div id="ppiDecodeOut" class="decoder-box hidden"></div>
        </div>
      </div>
    </div>

    <div id="viewFOMC" class="grid hidden">
      <div class="card desk-only" id="fomcInputCard">
        <h2><span>1. FOMC Pre-Meeting Pricing &amp; Reversal Risk Gauge</span> <span style="font-size:0.75rem; color:var(--muted);">Before 2:00 PM ET</span></h2>
        <div class="form-grid">
          <div><label>CME FedWatch Probability of Expected Move (%)</label><input type="number" id="fomc_prob" value="82" step="1" /></div>
          <div><label>Expected Move (Priced In)</label>
            <select id="fomc_move">
              <option value="CUT_25">Cut 25 bp</option>
              <option value="HOLD" selected>Hold</option>
              <option value="HIKE_25">Hike 25 bp</option>
            </select>
          </div>
          <div><label>US 2-Year Yield 5-Day Change (bps)</label><input type="number" id="fomc_us2y" value="8" step="0.5" /></div>
          <div><label>Recent Core CPI Surprise (%)</label><input type="number" id="fomc_cpi" value="0.1" step="0.05" /></div>
          <div style="grid-column: span 2;"><label>Recent NFP Edge</label>
            <select id="fomc_nfp">
              <option value="STRONG" selected>Strong (beat)</option>
              <option value="INLINE">In line</option>
              <option value="WEAK">Weak (miss)</option>
            </select>
          </div>
        </div>
        <button class="btn" style="width:100%; margin-top:1rem;" onclick="calcFOMC()">Gauge FOMC Pricing &amp; Reversal Risk</button>

        <details class="source-guide" open>
          <summary>📖 Where to Find Manual FOMC Numbers (Free Official Links)</summary>
          <ul>
            <li><strong>Probability of the Expected Move:</strong> <a href="https://www.cmegroup.com/markets/interest-rates/cme-fedwatch-tool.html" target="_blank">CME FedWatch Tool</a> (Use the probability of the most likely outcome for the next meeting).</li>
            <li><strong>Meeting Dates, Statements &amp; Press Conferences:</strong> <a href="https://www.federalreserve.gov/monetarypolicy/fomccalendars.htm" target="_blank">Federal Reserve FOMC Calendar &amp; Statements</a> (Statement 2:00 PM ET, press conference 2:30 PM ET).</li>
            <li><strong>US 2-Year Treasury Yield (5-day change):</strong> <a href="https://fred.stlouisfed.org/series/DGS2" target="_blank">US 2-Year Treasury Yield (FRED)</a> (Subtract the yield 5 trading days ago, in basis points).</li>
          </ul>
        </details>
      </div>

      <div>
        <div class="card client-only" id="fomcClientPanel">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-bottom:0.9rem;">
            <div class="desk-badge" id="fomcBadge">🏛️ A&amp;M Group Research Desk — Official Pre-Release Signal</div>
            <button class="btn-outline" onclick="loadSignals()">🔄 Refresh Latest Desk Signal</button>
          </div>
          <h2><span>🏛️ FOMC — Lean &amp; XAU/USD + FX Spike Matrix</span> <span id="fomcCTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="fomcCBias" class="big-score neut">Loading...</span>
              <span id="fomcCScore" style="font-weight:700;"></span>
            </div>
            <p id="fomcCSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="fomcCPairs"></tbody>
          </table>
        </div>

        <div class="card desk-only" id="fomcDeskCard">
          <h2><span>2. FOMC Lean &amp; XAU/USD + FX Spike Matrix</span> <span id="fomcTier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box" id="fomcBox">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="fomcBias" class="big-score bull">READY</span>
              <span id="fomcScore" style="font-weight:700;"></span>
            </div>
            <p id="fomcSummary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="fomcPairs"></tbody>
          </table>
        </div>

        <div class="card">
          <h2>⚡ 3. Instant Statement &amp; Chair Warsh Presser Decoder (After 2:00 PM ET)</h2>
          <div class="form-grid">
            <div><label>Rate Decision vs Pricing</label>
              <select id="dec_fomc_rate">
                <option value="MORE_HAWKISH">More hawkish than priced</option>
                <option value="INLINE" selected>In line with pricing</option>
                <option value="MORE_DOVISH">More dovish than priced</option>
              </select>
            </div>
            <div><label>Dot Plot / Statement Tone</label>
              <select id="dec_fomc_dots">
                <option value="HAWKISH_SHIFT">Hawkish shift</option>
                <option value="UNCHANGED" selected>Unchanged</option>
                <option value="DOVISH_SHIFT">Dovish shift</option>
              </select>
            </div>
            <div><label>Vote Split</label>
              <select id="dec_fomc_vote">
                <option value="UNANIMOUS" selected>Unanimous</option>
                <option value="HAWKISH_DISSENT">Hawkish dissent</option>
                <option value="DOVISH_DISSENT">Dovish dissent</option>
              </select>
            </div>
            <div><label>Chair Presser Cue (2:30 PM ET)</label>
              <select id="dec_fomc_chair">
                <option value="PENDING" selected>Pending (presser not started)</option>
                <option value="PUSHBACK_ON_CUTS">Pushback on cuts</option>
                <option value="DATA_DEPENDENT">Data dependent</option>
                <option value="OPEN_TO_EASING">Open to easing</option>
              </select>
            </div>
          </div>
          <button class="btn-outline" style="width:100%; margin-top:0.85rem;" onclick="decodeFOMC()">Decode Statement &amp; Get Gold/FX Trade Plan</button>
          <div id="fomcDecodeOut" class="decoder-box hidden"></div>
        </div>
      </div>
    </div>

    <div id="newViews"></div>

    <div id="clientQueue" class="client-only">
      <h2 style="margin-bottom:0.75rem;"><span>⏳ Next Scheduled Release</span></h2>
      <div class="client-tools">
        <div class="referral-card">
          <strong>🎁 Refer a Trader — Get 1 Free Event</strong>
          <p style="font-size:0.78rem; color:var(--muted); margin:0.25rem 0 0.5rem;">Available credits: <strong id="referralCreditCount">0</strong></p>
          <button class="btn-outline" onclick="copyInviteLink()">Copy Invite Link</button>
        </div>
        <div class="risk-bar">
          <div><label for="clientBalance">Account Balance ($)</label><input id="clientBalance" type="number" min="1" step="100" value="10000" /></div>
          <div><label for="clientRisk">Risk (%)</label><input id="clientRisk" type="number" min="0.01" max="10" step="0.1" value="1" /></div>
          <button class="btn-outline" id="signalAlertBtn" onclick="toggleSignalAlerts()">🔔 Alert Me on Signal: Off</button>
          <small style="width:100%; color:var(--muted);">Lot sizes are estimates; verify your broker's contract size.</small>
        </div>
      </div>
      <div id="payBanner"></div>
      <div id="clientQueueBody"><div class="card"><p style="color:var(--muted);">Loading the next event...</p></div></div>
    </div>
    <footer class="terms-footer">
      <button type="button" class="btn-outline" onclick="openTerms()">View Terms &amp; Risk Disclaimer</button>
    </footer>
  </div>
  <div id="termsModal" class="terms-modal hidden" role="dialog" aria-modal="true" aria-labelledby="termsTitle" onclick="if(event.target===this) closeTerms()">
    <div class="terms-dialog">
      <div class="terms-dialog-head">
        <h2 id="termsTitle" style="margin:0;">Terms of Use, Risk Disclaimer &amp; User Agreement</h2>
        <button type="button" class="btn-outline" onclick="closeTerms()" aria-label="Close terms">Close</button>
      </div>
      <p>By creating an account or using this platform, you acknowledge and agree to the following:</p>
      <ul>
        <li><strong>Educational &amp; Informational Purposes Only.</strong> All market research, proxy scores, economic calendar tools, forecasts, and post-release decoders are strictly for educational and informational purposes only. They do not constitute personalized financial, investment, or trading advice, nor a recommendation to buy, sell, or hold any instrument.</li>
        <li><strong>Contribution Toward Website Maintenance.</strong> Any monetary transfer made through this platform is solely a voluntary contribution toward server infrastructure, third-party market data feeds, and website maintenance. It is not payment for financial advice, regulated investment advisory services, or guaranteed trading signals, and no market outcome or signal delivery is guaranteed.</li>
        <li><strong>High-Risk &amp; News Volatility Warning.</strong> Trading foreign exchange, gold (XAU/USD), and CFDs, particularly around high-impact economic releases, carries an extreme risk of loss, severe spread widening, slippage, and execution delays. You may lose some or all of your capital. Past backtest or historical results do not guarantee future outcomes.</li>
        <li><strong>No Fiduciary Duty &amp; Limitation of Liability.</strong> A&amp;M Group is not a licensed broker, asset manager, or financial advisor and owes no fiduciary duty. You assume 100% responsibility for your own trading decisions, due diligence, position sizing, and capital. To the fullest extent permitted by law, you release A&amp;M Group, its owners, and operators from liability for financial losses, technical outages, interruptions, or third-party data delays.</li>
        <li><strong>Your Responsibility.</strong> Use independent judgment, verify information with primary sources and your broker, and consult a qualified, appropriately licensed professional if you need personal financial guidance. You are responsible for ensuring your use of the service complies with applicable laws and regulations.</li>
      </ul>
      <p>These terms apply whenever you access or use the platform. If you do not agree, do not create an account, submit a contribution, or rely on the platform’s materials.</p>
    </div>
  </div>
</div>

<script>
  let isRegister = false;
  function focusAuthEmail() {
    const email = document.getElementById("authEmail");
    if (email) {
      email.focus();
      email.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }
  function setupLandingInteractions() {
    const section = document.getElementById("authSection");
    if (!section) return;
    const nav = section.querySelector(".landing-nav");
    const progress = document.getElementById("scrollProgress");
    const navLinks = Array.from(section.querySelectorAll(".landing-nav-links a[href^='#']"));
    const navSections = navLinks.map(link => document.getElementById(link.getAttribute("href").slice(1))).filter(Boolean);
    let scrollUpdatePending = false;

    function updateScrollState() {
      const sectionTop = window.scrollY + section.getBoundingClientRect().top;
      const scrollRange = Math.max(section.offsetHeight - window.innerHeight, 1);
      const percent = Math.min(100, Math.max(0, ((window.scrollY - sectionTop) / scrollRange) * 100));
      progress.style.transform = `scaleX(${percent / 100})`;
      progress.setAttribute("aria-valuenow", String(Math.round(percent)));
      nav.classList.toggle("is-scrolled", window.scrollY > sectionTop + 12);

      const activeLine = nav.offsetHeight + 80;
      let activeId = "";
      navSections.forEach(target => {
        if (target.getBoundingClientRect().top <= activeLine) activeId = target.id;
      });
      navLinks.forEach(link => {
        const isActive = link.getAttribute("href") === `#${activeId}`;
        link.classList.toggle("active", isActive);
        if (isActive) link.setAttribute("aria-current", "location");
        else link.removeAttribute("aria-current");
      });
    }

    function scheduleScrollUpdate() {
      if (scrollUpdatePending) return;
      scrollUpdatePending = true;
      window.requestAnimationFrame(() => {
        updateScrollState();
        scrollUpdatePending = false;
      });
    }

    window.addEventListener("scroll", scheduleScrollUpdate, { passive: true });
    window.addEventListener("resize", scheduleScrollUpdate);
    window.addEventListener("load", scheduleScrollUpdate, { once: true });
    updateScrollState();

    const revealElements = Array.from(section.querySelectorAll(".reveal"));
    const motionPreference = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
    if (typeof window.IntersectionObserver !== "function" || (motionPreference && motionPreference.matches)) {
      revealElements.forEach(element => element.classList.add("is-visible"));
      return;
    }

    section.classList.add("reveal-ready");
    const revealObserver = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-visible");
        revealObserver.unobserve(entry.target);
      });
    }, { threshold: 0.12 });
    revealElements.forEach(element => revealObserver.observe(element));
  }
  setupLandingInteractions();
  function safeStorageGet(key) {
    try { return localStorage.getItem(key); }
    catch (err) { console.warn("Browser storage is unavailable.", err); return null; }
  }
  function safeStorageSet(key, value) {
    try { localStorage.setItem(key, value); return true; }
    catch (err) { console.warn("Browser storage is unavailable.", err); return false; }
  }
  function safeStorageRemove(key) {
    try { localStorage.removeItem(key); return true; }
    catch (err) { console.warn("Browser storage is unavailable.", err); return false; }
  }
  let currentUser = null;
  try {
    const storedUser = safeStorageGet("am_user");
    const parsedUser = storedUser ? JSON.parse(storedUser) : null;
    if (parsedUser && typeof parsedUser === "object" && !Array.isArray(parsedUser)) currentUser = parsedUser;
  } catch (err) {
    console.warn("The saved sign-in session could not be read.", err);
  }
  const initialUrlParams = new URLSearchParams(location.search);
  const requestedEventId = initialUrlParams.get("event") || "";
  let focusedEventId = "";
  const initialReferralCode = (initialUrlParams.get("ref") || "").trim().toLowerCase();
  if (/^am[0-9a-f]{6}$/.test(initialReferralCode)) safeStorageSet("am_ref", initialReferralCode);

  function openTerms() {
    const modal = document.getElementById("termsModal");
    if (!modal) return;
    modal.classList.remove("hidden");
    document.body.style.overflow = "hidden";
    const closeButton = modal.querySelector("button");
    if (closeButton) closeButton.focus();
  }

  function closeTerms() {
    const modal = document.getElementById("termsModal");
    if (!modal) return;
    modal.classList.add("hidden");
    document.body.style.overflow = "";
  }

  document.addEventListener("keydown", event => {
    if (event.key === "Escape") closeTerms();
  });

  function renderLogo(src) {
    if (!src) return;
    document.getElementById("headerLogoSlot").innerHTML = `<img src="${src}" alt="A&M Logo" />`;
    document.getElementById("authLogoSlot").innerHTML = `<img src="${src}" alt="A&M Logo" />`;
  }

  function applySavedLogo() {
    const cached = safeStorageGet("am_logo");
    if (cached) renderLogo(cached);
    fetch("/api/logo")
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (data && data.logo) {
          safeStorageSet("am_logo", data.logo);
          renderLogo(data.logo);
        }
      })
      .catch(() => {});
  }
  applySavedLogo();

  function handleLogo(e) {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const res = await fetch("/api/logo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: currentUser ? currentUser.email : "", logo: reader.result })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) { alert(data.detail || "The logo could not be saved to the database."); return; }
        if (data.storage && !data.storage.includes("Permanent")) {
          alert("Logo saved only to temporary storage. Database status: " + data.storage);
        }
      } catch (err) {
        alert("The logo could not be saved to the database.");
        return;
      }
      safeStorageSet("am_logo", reader.result);
      renderLogo(reader.result);
    };
    reader.readAsDataURL(file);
  }

  function showReset() {
    document.getElementById("authMain").classList.add("hidden");
    document.getElementById("resetView").classList.remove("hidden");
    document.getElementById("resetEmail").value = document.getElementById("authEmail").value.trim();
    document.getElementById("resetErr").innerText = "";
    document.getElementById("resetOk").innerText = "";
  }

  function hideReset() {
    document.getElementById("resetView").classList.add("hidden");
    document.getElementById("authMain").classList.remove("hidden");
    document.getElementById("authErr").innerText = "";
  }

  function togglePasswordVisibility(inputId, button) {
    const input = document.getElementById(inputId);
    const showPassword = input.type === "password";
    input.type = showPassword ? "text" : "password";
    button.innerText = showPassword ? "🙈" : "👁";
    button.setAttribute("aria-label", showPassword ? "Hide password" : "Show password");
    button.title = showPassword ? "Hide password" : "Show password";
  }

  async function submitReset() {
    const err = document.getElementById("resetErr");
    const ok = document.getElementById("resetOk");
    const btn = document.getElementById("resetBtn");
    err.innerText = "";
    ok.innerText = "";
    const email = document.getElementById("resetEmail").value.trim();
    const whatsapp = document.getElementById("resetPhone").value.trim();
    const new_password = document.getElementById("resetPass").value.trim();
    if (!email || !whatsapp || !new_password) { err.innerText = "Please fill in all three fields."; return; }
    if (new_password.length < 8) { err.innerText = "New password must be at least 8 characters."; return; }
    btn.disabled = true;
    try {
      const res = await fetch("/api/reset-password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, whatsapp, new_password }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { err.innerText = (typeof data.detail === "string") ? data.detail : "Password reset failed."; return; }
      document.getElementById("authEmail").value = email;
      document.getElementById("authPass").value = "";
      document.getElementById("resetPass").value = "";
      ok.innerText = "Password updated. Click Back to Sign In and log in with your new password.";
    } catch (e) {
      err.innerText = "Could not reach the server. Please try again.";
    } finally {
      btn.disabled = false;
    }
  }

  function toggleAuthMode() {
    isRegister = !isRegister;
    document.getElementById("regFields").classList.toggle("hidden", !isRegister);
    document.getElementById("authSubmitBtn").innerText = isRegister ? "Create A&M Account" : "Sign In to Terminal";
    document.getElementById("authHeading").innerText = isRegister ? "Create A&M Account" : "Sign In to Trading Terminal";
    document.getElementById("togglePrompt").innerText = isRegister ? "Already have an account?" : "New to A&M Group?";
    document.getElementById("toggleLink").innerText = isRegister ? "Sign In" : "Create Account";
    document.getElementById("authErr").innerText = "";
    document.getElementById("forgotRow").classList.toggle("hidden", isRegister);
  }

  async function submitAuth() {
    const errorEl = document.getElementById("authErr");
    errorEl.innerText = "";
    const email = document.getElementById("authEmail").value.trim();
    const password = document.getElementById("authPass").value.trim();
    if (!email || !password) { errorEl.innerText = "Please enter email and password."; return; }
    if (isRegister && !document.getElementById("registerTerms").checked) {
      errorEl.innerText = "Please agree to the Terms & Conditions and Risk Disclaimer to create an account.";
      return;
    }

    const url = isRegister ? "/api/register" : "/api/login";
    const body = isRegister
      ? { full_name: document.getElementById("regName").value.trim(), whatsapp: document.getElementById("regPhone").value.trim(), email, password }
      : { email, password };
    if (isRegister) {
      body.accepted_terms = true;
      const referralCode = safeStorageGet("am_ref");
      if (referralCode && /^am[0-9a-f]{6}$/.test(referralCode)) body.referral_code = referralCode;
    }

    try {
      const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { errorEl.innerText = data.detail || "Authentication failed."; return; }
      if (!data || typeof data.email !== "string") {
        throw new Error("The server returned an invalid sign-in response.");
      }
      currentUser = data;
      safeStorageSet("am_user", JSON.stringify(data));
      try {
        await enterTerminal();
      } catch (err) {
        console.error("Sign-in succeeded, but terminal initialization failed.", err);
        errorEl.innerText = "Signed in, but the terminal could not finish loading. Refresh to retry.";
      }
    } catch (err) {
      console.error("Sign-in request failed.", err);
      errorEl.innerText = "Could not reach the sign-in service. Please try again.";
    }
  }

  const ADMIN_DRAFTS_STORAGE_KEY = "am_admin_drafts";
  let draftSyncTimer = null;

  function draftControls() {
    return Array.from(document.querySelectorAll("#appSection input, #appSection select, #appSection textarea"))
      .filter(el => el.id && !el.closest("#clientQueue") &&
        !["button", "submit", "reset", "file", "password"].includes((el.type || "").toLowerCase()));
  }

  function collectAdminDrafts() {
    const drafts = {};
    draftControls().forEach(el => {
      drafts[el.id] = (el.type === "checkbox" || el.type === "radio")
        ? { value: el.value, checked: el.checked }
        : { value: el.value };
    });
    return drafts;
  }

  function setDraftStatus(message) {
    const status = document.getElementById("adminDraftStatus");
    if (status) status.innerText = message;
  }

  async function saveAdminDraftsNow(showSaved = true) {
    clearTimeout(draftSyncTimer);
    if (!currentUser || !currentUser.is_admin) return;
    const drafts = collectAdminDrafts();
    safeStorageSet(ADMIN_DRAFTS_STORAGE_KEY, JSON.stringify(drafts));
    try {
      const res = await fetch("/api/admin/drafts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(drafts)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || "Could not save admin drafts.");
      }
      if (showSaved) {
        setDraftStatus(data.storage && !data.storage.includes("Permanent")
          ? "Saved to temporary storage; local backup kept." : "Saved to database");
      }
    } catch (err) {
      setDraftStatus("Could not save to database; local backup kept.");
      throw err;
    }
  }

  async function restoreAdminDrafts() {
    let localDrafts = {};
    try {
      const stored = JSON.parse(safeStorageGet(ADMIN_DRAFTS_STORAGE_KEY) || "{}");
      if (stored && typeof stored === "object" && !Array.isArray(stored)) localDrafts = stored;
    } catch (err) {
      console.warn("Could not read the local admin draft backup.", err);
    }
    let databaseDrafts = {};
    let databaseAvailable = false;
    try {
      const res = await fetch("/api/admin/drafts", { cache: "no-store" });
      if (!res.ok) throw new Error("Could not load admin drafts.");
      const data = await res.json();
      databaseDrafts = data.drafts && typeof data.drafts === "object" && !Array.isArray(data.drafts)
        ? data.drafts : {};
      databaseAvailable = true;
    } catch (err) {
      console.warn("Could not restore admin drafts from the database.", err);
    }
    const drafts = { ...databaseDrafts, ...localDrafts };
    draftControls().forEach(el => {
      if (!Object.prototype.hasOwnProperty.call(drafts, el.id)) return;
      const saved = drafts[el.id];
      if (saved && typeof saved === "object" && !Array.isArray(saved)) {
        if (Object.prototype.hasOwnProperty.call(saved, "value")) el.value = saved.value;
        if ((el.type === "checkbox" || el.type === "radio") &&
            Object.prototype.hasOwnProperty.call(saved, "checked")) el.checked = !!saved.checked;
      } else {
        el.value = saved;
      }
    });
    safeStorageSet(ADMIN_DRAFTS_STORAGE_KEY, JSON.stringify(drafts));
    if (Object.keys(drafts).length) {
      setDraftStatus(databaseAvailable ? "Restored saved inputs" : "Restored local backup");
      if (databaseAvailable) {
        try { await saveAdminDraftsNow(false); }
        catch (err) { console.warn("Could not sync restored admin drafts.", err); }
      }
    }
  }

  function handleAdminDraftChange(event) {
    if (!currentUser || !currentUser.is_admin) return;
    const control = event.target;
    if (!control || !control.matches("input, select, textarea") || !control.id ||
        control.closest("#clientQueue") ||
        ["button", "submit", "reset", "file", "password"].includes((control.type || "").toLowerCase())) return;
    safeStorageSet(ADMIN_DRAFTS_STORAGE_KEY, JSON.stringify(collectAdminDrafts()));
    clearTimeout(draftSyncTimer);
    draftSyncTimer = setTimeout(() => {
      saveAdminDraftsNow().catch(err => console.warn("Could not sync admin drafts.", err));
    }, 1500);
  }

  document.getElementById("appSection").addEventListener("input", handleAdminDraftChange, true);
  document.getElementById("appSection").addEventListener("change", handleAdminDraftChange, true);

  async function enterTerminal() {
    if (!currentUser) return;
    document.getElementById("authSection").classList.add("hidden");
    document.getElementById("appSection").classList.remove("hidden");
    document.getElementById("userWelcome").innerText = `Welcome, ${currentUser.full_name}`;
    if (currentUser.is_admin) {
      document.getElementById("adminBtn").classList.remove("hidden");
      document.getElementById("previewBtn").classList.remove("hidden");
      setupV2Desk();
      setMode("desk");
      try {
        await restoreAdminDrafts();
      } catch (err) {
        console.warn("Admin draft restoration failed; continuing sign-in.", err);
        setDraftStatus("Saved inputs could not be restored.");
      }
      calcNFP();
      calcCPI();
    } else {
      setMode("client");
    }
  }

  async function logout() {
    try { await fetch("/api/logout", { method: "POST" }); } catch (e) {}
    safeStorageRemove("am_user");
    location.reload();
  }

  function esc(v) {
    return String(v === null || v === undefined ? "" : v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[c]));
  }

  async function toggleAdmin() {
    const panel = document.getElementById("adminPanel");
    panel.classList.toggle("hidden");
    if (!panel.classList.contains("hidden")) {
      const res = await fetch(`/api/admin/users?email=${encodeURIComponent(currentUser.email)}`);
      if (!res.ok) { document.getElementById("dbStatusBadge").innerText = "Admin access denied or session expired. Please log in again."; return; }
      const data = await res.json();
      document.getElementById("dbStatusBadge").innerText = data.db_mode;
      document.getElementById("adminTableBody").innerHTML = data.users.map(u =>
        `<tr><td><strong>${esc(u.full_name)}</strong></td><td>${esc(u.email)}</td><td>${esc(u.whatsapp)}</td><td>${esc(u.calc_count)}</td><td>${esc(u.created_at)}</td><td>${esc(u.last_login)}</td></tr>`
      ).join("");
    }
  }

  let ppiLoaded = false;
  let fomcLoaded = false;

  async function loadPreviousMonthActuals() {
    const btn = document.getElementById("loadPreviousBtn");
    const status = document.getElementById("fetchStatus");
    if (btn) { btn.disabled = true; btn.innerText = "⏳ Loading history..."; }
    try {
      const res = await fetch("/api/admin/macro-history", { cache: "no-store" });
      if (!res.ok) throw new Error("Could not load macro history.");
      const data = await res.json();
      const history = data.macro_history || {};
      const mappings = [
        ["USD_NFP", "ism_services_emp", "nfp_isms_p"],
        ["USD_NFP", "ism_mfg_emp", "nfp_ismm_p"],
        ["USD_NFP", "nfib_hiring_actual", "nfp_nfib_p"],
        ["USD_CPI", "ism_srv_prices", "cpi_srvp_p"],
        ["USD_CPI", "ism_mfg_prices", "cpi_mfgp_p"],
        ["USD_PPI", "ism_srv_prices", "ppi_srvp_p"],
        ["USD_PPI", "ism_mfg_prices", "ppi_mfgp_p"],
        ["USD_PPI", "regional_fed_prices", "ppi_fed_p"],
        ["GBP_CPI", "uk_srv_pmi_prices", "gbpcpi_uk_srv_pmi_prices_prev"],
        ["EUR_CPI", "hcob_srv_prices", "eurcpi_hcob_srv_prices_prev"]
      ];
      let filled = 0;
      mappings.forEach(([eventId, sourceKey, targetId]) => {
        const entries = history[eventId];
        const last = Array.isArray(entries) && entries.length ? entries[entries.length - 1] : null;
        const value = last && last.inputs ? last.inputs[sourceKey] : null;
        const input = document.getElementById(targetId);
        if (input && value !== null && value !== undefined && Number.isFinite(Number(value))) {
          input.value = value;
          filled++;
        }
      });
      status.innerText = filled
        ? `✅ Loaded ${filled} previous-month value${filled === 1 ? "" : "s"} from published macro history.`
        : "No matching published macro history was found yet.";
    } catch (err) {
      status.innerText = `⚠️ Could not load previous actuals: ${err.message || "unknown error"}.`;
    } finally {
      if (btn) { btn.disabled = false; btn.innerText = "⏪ Load Previous Month's Actuals"; }
    }
  }

  async function autoFetch() {
    const btn = document.getElementById("autoFetchBtn");
    const status = document.getElementById("fetchStatus");
    btn.disabled = true;
    btn.innerText = "⏳ Fetching...";
    status.innerText = "Fetching available market, calendar, Federal Reserve, WTI and energy data...";

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);

    try {
      const activeKey = TAB_ORDER.find(k => {
        const tab = document.getElementById("tab" + tabIdFor(k));
        return tab && tab.classList.contains("active");
      });
      const activeMod = activeKey && MODS[activeKey];
      let primaryPair = "EUR/USD";
      if (activeKey === "GBP_CPI" || activeKey === "GBP_JOBS_V3") primaryPair = "GBP/USD";
      if (NEW_CATALYST_KEYS.includes(activeKey)) {
        if (activeMod.cur === "USD") primaryPair = "USD/JPY";
        if (activeMod.cur === "EUR") primaryPair = "EUR/AUD";
        if (activeMod.cur === "CAD") primaryPair = "USD/CAD";
        if (activeMod.cur === "AUD") primaryPair = "EUR/AUD";
      }
      if (activeMod && activeMod.selects) {
        const pairSelect = activeMod.selects.find(s => s[0] === "primary_pair");
        if (pairSelect) primaryPair = document.getElementById(`${activeMod.prefix}_primary_pair`).value;
      }
      if (activeMod && activeMod.checks && activeMod.checks.some(c => c[0] === "competing_usd_news") &&
          document.getElementById(`${activeMod.prefix}_competing_usd_news`).checked) primaryPair = "EUR/JPY";
      if (activeMod && activeMod.checks && activeMod.checks.some(c => c[0] === "co_release_us_news") &&
          document.getElementById(`${activeMod.prefix}_co_release_us_news`).checked) primaryPair = "CAD/JPY";
      if (activeMod && activeMod.checks && activeMod.checks.some(c => c[0] === "co_release_us_nfp") &&
          document.getElementById(`${activeMod.prefix}_co_release_us_nfp`).checked) primaryPair = "CAD/JPY";
      const res = await fetch(`/api/autofetch?primary_pair=${encodeURIComponent(primaryPair)}`, { signal: controller.signal });
      if (!res.ok) throw new Error("Server error");
      const data = await res.json();
      const upcomingEvents = Object.values(data.upcoming_events || {});
      upcomingEvents.forEach(event => {
        if (!event || !event.event_id) return;
        const release = new Date(event.release_utc);
        const releaseInput = document.getElementById(`rel_${event.event_id}`);
        if (releaseInput && !Number.isNaN(release.getTime())) {
          releaseInput.value = new Date(release.getTime() - release.getTimezoneOffset() * 60000)
            .toISOString().slice(0, 16);
        }
      });
      if (data.nfp.icsa_change_k !== null && data.nfp.icsa_change_k !== undefined)
        document.getElementById("nfp_icsa").value = data.nfp.icsa_change_k;
      if (data.nfp.ccsa_change_k !== null && data.nfp.ccsa_change_k !== undefined)
        document.getElementById("nfp_ccsa").value = data.nfp.ccsa_change_k;
      if (data.cpi.gas_oil_pct_change !== null && data.cpi.gas_oil_pct_change !== undefined) {
        document.getElementById("cpi_gas").value = data.cpi.gas_oil_pct_change;
        document.getElementById("ppi_gas").value = data.cpi.gas_oil_pct_change;
      }
      if (data.cpi.cpi_clev !== null && data.cpi.cpi_clev !== undefined)
        document.getElementById("cpi_clev").value = data.cpi.cpi_clev;
      if (data.ppi && data.ppi.sp500_prev_mom_pct !== null && data.ppi.sp500_prev_mom_pct !== undefined)
        document.getElementById("ppi_sp500").value = data.ppi.sp500_prev_mom_pct;
      if (data.gbp) {
        const g = document.getElementById("gbpcpi_uk_gas_petrol_pct");
        if (g && data.gbp.uk_gas_petrol_pct !== null && data.gbp.uk_gas_petrol_pct !== undefined)
          g.value = data.gbp.uk_gas_petrol_pct;
      }
      if (data.eur) {
        const e = document.getElementById("eurcpi_ttf_gas_brent_pct");
        if (e && data.eur.ttf_gas_brent_pct !== null && data.eur.ttf_gas_brent_pct !== undefined)
          e.value = data.eur.ttf_gas_brent_pct;
      }
      const autoInputs = data.auto_inputs || {};
      [
        ["nfp_adp", "nfp_adp"], ["nfp_adp_c", "nfp_adp_c"], ["nfp_cons", "nfp_cons"],
        ["cpi_cons", "cpi_cons"], ["ppi_cons", "ppi_cons"], ["fomc_cpi", "fomc_cpi"],
        ["gbpcpi_uk_cpi_consensus", "gbpcpi_uk_cpi_consensus"],
        ["eurcpi_eur_cpi_consensus", "eurcpi_eur_cpi_consensus"],
        ["eurpmi_eur_comp_pmi_consensus", "eurpmi_eur_comp_pmi_consensus"]
      ].forEach(([field, inputId]) => {
        const input = document.getElementById(inputId);
        const value = autoInputs[field];
        if (input && value !== null && value !== undefined && Number.isFinite(Number(value)))
          input.value = value;
      });
      const us2y = data.fomc && data.fomc.us2y_change_bps;
      if (us2y !== null && us2y !== undefined && Number.isFinite(Number(us2y)))
        document.getElementById("fomc_us2y").value = us2y;
      NEW_CATALYST_KEYS.forEach(key => {
        const mod = MODS[key];
        mod.fields.forEach(field => {
          if (!AUTO_FETCH_FIELD_KEYS.has(field[0])) return;
          const input = document.getElementById(`${mod.prefix}_${field[0]}`);
          const badge = document.getElementById(`autoBadge_${mod.prefix}_${field[0]}`);
          if (Object.prototype.hasOwnProperty.call(autoInputs, field[0]) &&
              autoInputs[field[0]] !== null && autoInputs[field[0]] !== undefined && input) {
            input.value = autoInputs[field[0]];
            if (badge) badge.innerText = "Auto-fetched";
          } else if (badge) badge.innerText = "Manual";
        });
      });
      const consensusInputIds = {
        USD_NFP: "nfp_cons",
        USD_CPI: "cpi_cons",
        USD_PPI: "ppi_cons",
        USD_PCE: "pce_cons",
        GBP_CPI: "gbpcpi_uk_cpi_consensus",
        EUR_CPI: "eurcpi_eur_cpi_consensus",
        EUR_PMI: "eurpmi_eur_comp_pmi_consensus"
      };
      upcomingEvents.forEach(event => {
        if (!event || event.forecast === null || event.forecast === undefined ||
            !Number.isFinite(Number(event.forecast))) return;
        const targets = [];
        if (consensusInputIds[event.event_id]) targets.push(consensusInputIds[event.event_id]);
        const mod = MODS[event.event_id];
        if (mod && Array.isArray(mod.fields)) {
          mod.fields.forEach(field => {
            if (/consensus/i.test(field[0])) targets.push(`${mod.prefix}_${field[0]}`);
          });
        }
        targets.forEach(id => {
          const input = document.getElementById(id);
          if (input) input.value = event.forecast;
        });
      });
      const market = data.market_data && data.market_data.primary_pair;
      if (market && activeMod) {
        for (const [fieldKey, value] of [["atr_14", market.atr_14_pips], ["pre_drift_2h", market.pre_drift_2h_pips]]) {
          const input = document.getElementById(`${activeMod.prefix}_${fieldKey}`);
          const badge = document.getElementById(`autoBadge_${activeMod.prefix}_${fieldKey}`);
          if (input && value !== null && value !== undefined && Number.isFinite(Number(value))) {
            input.value = value;
            if (badge) badge.innerText = "Auto-fetched";
          }
        }
      }
      let scheduleData;
      try {
        const scheduleRes = await fetch("/api/admin/auto-schedule-upcoming", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ events: upcomingEvents })
        });
        if (!scheduleRes.ok) {
          const errorData = await scheduleRes.json().catch(() => ({}));
          throw new Error(errText(errorData));
        }
        scheduleData = await scheduleRes.json();
      } catch (scheduleError) {
        await loadQueue();
        await saveAdminDraftsNow();
        throw new Error(`Data fetched, but countdown scheduling failed: ${scheduleError.message || "unknown error"}`);
      }
      await loadQueue();
      await saveAdminDraftsNow();
      const providerSummary = Object.entries(data.provider_status || {})
        .map(([provider, result]) => `${provider}: ${result}`).join(" | ");
      status.innerText = `✅ Updated data & auto-scheduled ${scheduleData.scheduled_count || 0} upcoming countdown(s)` +
        `${providerSummary ? ` | ${providerSummary}` : ""}`;
      if (loadedTab[activeKey]) {
        if (activeKey === "USD_NFP") await calcNFP();
        else if (activeKey === "USD_CPI") await calcCPI();
        else if (activeKey === "USD_PPI") { ppiLoaded = true; await calcPPI(); }
        else if (activeKey === "USD_FOMC") await calcFOMC();
        else if (activeMod) await calcGeneric(activeKey);
      }
    } catch (err) {
      status.innerText = `⚠️ Auto-Fetch did not complete: ${err.message || "unknown error"}. Check the saved inputs and try again.`;
    } finally {
      clearTimeout(timer);
      btn.disabled = false;
      btn.innerText = "⚡ Auto-Fetch Latest Fed & Oil Data";
    }
  }

  async function calcNFP() {
    const payload = {
      user_email: currentUser ? currentUser.email : "",
      consensus_nfp: Number(document.getElementById("nfp_cons").value),
      net_strike_weather_adj: Number(document.getElementById("nfp_strike").value),
      icsa_change_k: Number(document.getElementById("nfp_icsa").value),
      ccsa_change_k: Number(document.getElementById("nfp_ccsa").value),
      ism_services_emp: Number(document.getElementById("nfp_isms").value),
      ism_services_prev: Number(document.getElementById("nfp_isms_p").value),
      adp_actual: Number(document.getElementById("nfp_adp").value),
      adp_consensus: Number(document.getElementById("nfp_adp_c").value),
      homebase_hours_pct: Number(document.getElementById("nfp_hb").value),
      labor_diff_change: Number(document.getElementById("nfp_labor").value),
      ism_mfg_emp: Number(document.getElementById("nfp_ismm").value),
      ism_mfg_prev: Number(document.getElementById("nfp_ismm_p").value),
      nfib_hiring_actual: Number(document.getElementById("nfp_nfib").value),
      nfib_hiring_prev: Number(document.getElementById("nfp_nfib_p").value),
      prev_govt_edu_swing: Number(document.getElementById("nfp_edu").value),
      is_summer_school_month: document.getElementById("nfp_summer").checked
    };
    const res = await fetch("/api/predict-nfp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const data = await res.json();
    rememberDeskResult("NFP", data, payload);
    renderForecast("nfp", data, true);
  }

  async function calcCPI() {
    const payload = {
      user_email: currentUser ? currentUser.email : "",
      cpi_mom_consensus: Number(document.getElementById("cpi_cons").value),
      cleveland_nowcast_mom: Number(document.getElementById("cpi_clev").value),
      gas_oil_pct_change: Number(document.getElementById("cpi_gas").value),
      ppi_surprise_mom: Number(document.getElementById("cpi_ppi").value),
      ism_srv_prices: Number(document.getElementById("cpi_srvp").value),
      ism_srv_prices_prev: Number(document.getElementById("cpi_srvp_p").value),
      ism_mfg_prices: Number(document.getElementById("cpi_mfgp").value),
      ism_mfg_prices_prev: Number(document.getElementById("cpi_mfgp_p").value),
      manheim_used_car_pct: Number(document.getElementById("cpi_manheim").value),
      rent_index_pct: Number(document.getElementById("cpi_rent").value),
      nfib_price_plans: Number(document.getElementById("cpi_nfib").value)
    };
    const res = await fetch("/api/predict-cpi", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const data = await res.json();
    rememberDeskResult("CPI", data, payload);
    renderForecast("cpi", data, false);
  }

  function renderForecast(prefix, d, isEdge) {
    const biasEl = document.getElementById(`${prefix}Bias`);
    if (d.bias === "HOTTER") {
      biasEl.innerText = "USD BULLISH (BEAT / HOTTER)";
      biasEl.className = "big-score bull";
    } else if (d.bias === "COOLER") {
      biasEl.innerText = "USD BEARISH (MISS / COOLER)";
      biasEl.className = "big-score bear";
    } else {
      biasEl.innerText = "NO-TRADE / LOW EDGE";
      biasEl.className = "big-score neut";
    }
    document.getElementById(`${prefix}Tier`).innerText = d.tier;
    const metricLabel = isEdge ? `Edge: ${d.score > 0 ? "+" : ""}${d.score}K` : `Score: ${d.score > 0 ? "+" : ""}${d.score}`;
    document.getElementById(`${prefix}Score`).innerText = `${metricLabel} | Conf: ${d.confidence}%`;
    document.getElementById(`${prefix}Summary`).innerText = d.summary;
    const key = prefix === "nfp" ? "NFP" : "CPI";
    latestDeskResults[key] = d;
    document.getElementById(`${prefix}Pairs`).innerHTML = pairRows(d.pairs, false, key);
  }

  async function decodeNFP() {
    const payload = {
      consensus_nfp: Number(document.getElementById("nfp_cons").value),
      actual_nfp: Number(document.getElementById("dec_nfp_act").value),
      revisions_k: Number(document.getElementById("dec_nfp_rev").value),
      unemp_forecast: Number(document.getElementById("dec_un_f").value),
      unemp_actual: Number(document.getElementById("dec_un_a").value),
      ahe_forecast: Number(document.getElementById("dec_ahe_f").value),
      ahe_actual: Number(document.getElementById("dec_ahe_a").value)
    };
    const res = await fetch("/api/decode-nfp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const d = await res.json();
    const out = document.getElementById("nfpDecodeOut");
    out.classList.remove("hidden");
    out.innerHTML = `<div style="color:var(--gold-bright); font-weight:800; margin-bottom:0.3rem;">${d.verdict}</div><p style="font-size:0.86rem;">${d.plan}</p>`;
  }

  async function decodeCPI() {
    const payload = {
      headline_forecast: Number(document.getElementById("dec_cpi_hf").value),
      headline_actual: Number(document.getElementById("dec_cpi_ha").value),
      core_forecast: Number(document.getElementById("dec_cpi_cf").value),
      core_actual: Number(document.getElementById("dec_cpi_ca").value)
    };
    const res = await fetch("/api/decode-cpi", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const d = await res.json();
    const out = document.getElementById("cpiDecodeOut");
    out.classList.remove("hidden");
    out.innerHTML = `<div style="color:var(--gold-bright); font-weight:800; margin-bottom:0.3rem;">${d.verdict}</div><p style="font-size:0.86rem;">${d.plan}</p>`;
  }

  async function apiPost(url, payload) {
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, data };
  }

  function errText(data) {
    return (data && typeof data.detail === "string") ? data.detail : "Please check the inputs and try again.";
  }

  let clientRisk = { balance: 10000, risk: 1 };
  let referralProfile = { referral_link: "" };
  let signalAudioContext = null;

  function initializeClientPreferences() {
    try {
      const saved = JSON.parse(safeStorageGet("am_risk_settings") || "{}");
      if (Number.isFinite(Number(saved.balance)) && Number(saved.balance) > 0) clientRisk.balance = Number(saved.balance);
      if (Number.isFinite(Number(saved.risk)) && Number(saved.risk) > 0 && Number(saved.risk) <= 10)
        clientRisk.risk = Number(saved.risk);
    } catch (err) {
      console.warn("Could not read saved account risk settings.", err);
    }
    document.getElementById("clientBalance").value = clientRisk.balance;
    document.getElementById("clientRisk").value = clientRisk.risk;
    ["clientBalance", "clientRisk"].forEach(id => document.getElementById(id).addEventListener("input", () => {
      const balance = Number(document.getElementById("clientBalance").value);
      const risk = Number(document.getElementById("clientRisk").value);
      if (Number.isFinite(balance) && balance > 0 && Number.isFinite(risk) && risk > 0 && risk <= 10) {
        clientRisk = { balance, risk };
        safeStorageSet("am_risk_settings", JSON.stringify(clientRisk));
        refreshClientLots();
      }
    }));
    updateSignalAlertButton();
  }

  function estimateLot(pair, stopPips) {
    const stop = Number(stopPips);
    if (!Number.isFinite(stop) || stop <= 0) return null;
    const pipValueUsd = String(pair).indexOf("XAU") >= 0 ? 1 :
      String(pair).endsWith("/JPY") ? 6.7 : 10;
    return clientRisk.balance * (clientRisk.risk / 100) / (stop * pipValueUsd);
  }

  function refreshClientLots() {
    document.querySelectorAll(".lot-estimate").forEach(el => {
      const lot = estimateLot(el.dataset.pair, el.dataset.stop);
      el.innerText = `Est. Lot: ${lot === null ? "—" : lot.toFixed(2)}`;
    });
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        const copied = document.execCommand("copy");
        area.remove();
        if (!copied) throw new Error("Clipboard access was denied.");
      }
    } catch (err) {
      console.warn("Could not copy to clipboard.", err);
      alert("Copy failed. Please select and copy the text manually.");
    }
  }

  function copyMt5Value(button) {
    const kind = button.dataset.copyKind;
    const pair = button.dataset.pair || "";
    if (kind === "LOT") {
      const lot = estimateLot(pair, button.dataset.stop);
      return copyText(lot === null ? "Estimated lot size unavailable" : `${pair} estimated lot: ${lot.toFixed(2)}`);
    }
    const value = Number(button.dataset.copyValue);
    const prefix = kind === "TP" ? "+" : "-";
    return copyText(`${pair} ${kind}: ${prefix}${Math.abs(value)} pips`);
  }

  function pairRows(pairs, clientActions = false, deskKey = null) {
    return pairs.map((p, pairIndex) => {
      const cls = p.direction.includes("BULLISH") ? "bull" : p.direction.includes("BEARISH") ? "bear" : "neut";
      const hasTpSl = p.tp_pips !== null && p.tp_pips !== undefined &&
        p.sl_pips !== null && p.sl_pips !== undefined &&
        Number.isFinite(Number(p.tp_pips)) && Number.isFinite(Number(p.sl_pips));
      const tradePlan = hasTpSl
        ? `TP: +${esc(p.tp_pips)}p | SL: -${esc(p.sl_pips)}p${Number.isFinite(Number(p.rr_ratio)) ? ` (1:${Number(p.rr_ratio).toFixed(1)} R:R)` : ""}`
        : p.range;
      const actions = clientActions && p.tp_pips !== null && p.tp_pips !== undefined &&
        p.sl_pips !== null && p.sl_pips !== undefined &&
        Number.isFinite(Number(p.tp_pips)) && Number.isFinite(Number(p.sl_pips))
        ? `<div class="mt5-actions"><span class="lot-estimate" data-pair="${esc(p.pair)}" data-stop="${esc(p.sl_pips)}">Est. Lot: ${(() => { const lot = estimateLot(p.pair, p.sl_pips); return lot === null ? "—" : lot.toFixed(2); })()}</span>
          <button class="mini-copy" data-copy-kind="TP" data-copy-value="${esc(p.tp_pips)}" data-pair="${esc(p.pair)}" onclick="copyMt5Value(this)">Copy TP</button>
          <button class="mini-copy" data-copy-kind="SL" data-copy-value="${esc(p.sl_pips)}" data-pair="${esc(p.pair)}" onclick="copyMt5Value(this)">Copy SL</button>
          <button class="mini-copy" data-copy-kind="LOT" data-stop="${esc(p.sl_pips)}" data-pair="${esc(p.pair)}" onclick="copyMt5Value(this)">Copy Lot</button></div>`
        : "";
      const editable = deskKey && currentUser && currentUser.is_admin && viewMode === "desk";
      const rangeCell = editable
        ? `<input type="text" class="desk-edit-range" aria-label="Estimated 15 minute range for ${esc(p.pair)}" value="${esc(p.range)}" data-desk-key="${esc(deskKey)}" data-pair-index="${pairIndex}" />`
        : esc(p.range || "");
      const noteCell = editable
        ? `<input type="text" class="desk-edit-note" aria-label="Execution note for ${esc(p.pair)}" value="${esc(p.note)}" data-desk-key="${esc(deskKey)}" data-pair-index="${pairIndex}" />`
        : esc(p.note || "");
      return `<tr><td><strong>${esc(p.pair)}</strong></td><td class="${cls}">${esc(p.direction)}</td><td>${editable ? rangeCell : tradePlan}${actions}</td><td style="color:var(--muted)">${noteCell}</td></tr>`;
    }).join("");
  }
  initializeClientPreferences();

  function setVerdict(prefix, d, labels) {
    const el = document.getElementById(prefix + "Bias");
    const up = d.bias === "HOTTER" || d.bias === "HAWKISH";
    const down = d.bias === "COOLER" || d.bias === "DOVISH";
    el.innerText = up ? labels.up : down ? labels.down : labels.flat;
    el.className = "big-score " + (up ? "bull" : down ? "bear" : "neut");
  }

  function showDecode(id, d) {
    const out = document.getElementById(id);
    out.classList.remove("hidden");
    out.innerHTML = `<div style="color:var(--gold-bright); font-weight:800; margin-bottom:0.3rem;">${esc(d.verdict)}</div><p style="font-size:0.86rem;">${esc(d.plan)}</p>`;
  }

  function ppiPayload() {
    const val = id => Number(document.getElementById(id).value);
    return {
      ppi_mom_consensus: val("ppi_cons"),
      core_ppi_mom_consensus: val("ppi_core_cons"),
      sp500_prev_mom_pct: val("ppi_sp500"),
      ism_srv_prices: val("ppi_srvp"),
      ism_srv_prices_prev: val("ppi_srvp_p"),
      ism_mfg_prices: val("ppi_mfgp"),
      ism_mfg_prices_prev: val("ppi_mfgp_p"),
      gas_oil_pct_change: val("ppi_gas"),
      regional_fed_prices: val("ppi_fed"),
      regional_fed_prices_prev: val("ppi_fed_p"),
      freight_rate_pct: val("ppi_frt"),
      agri_metals_pct: val("ppi_met"),
      nfib_price_plans: val("ppi_nfib"),
      import_price_surprise: val("ppi_imp"),
      is_jan_or_jul: document.getElementById("ppi_jj").checked
    };
  }

  function renderPPI(data) {
    latestDeskResults.PPI = data;
    setVerdict("ppi", data, { up: "HOTTER (USD BULLISH / GOLD BEARISH)", down: "COOLER (USD BEARISH / GOLD BULLISH)", flat: "NO-TRADE / LOW EDGE" });
    document.getElementById("ppiTier").innerText = data.tier;
    document.getElementById("ppiScore").innerText = `Core Score: ${data.core_score > 0 ? "+" : ""}${data.core_score} | Headline Score: ${data.headline_score > 0 ? "+" : ""}${data.headline_score} | Gate: ±${data.buffer}`;
    document.getElementById("ppiSummary").innerText = data.summary;
    document.getElementById("ppiPairs").innerHTML = pairRows(data.pairs, false, "PPI");
  }

  async function calcPPI() {
    const inputs = ppiPayload();
    const { ok, data } = await apiPost("/api/predict-ppi", { user_email: currentUser ? currentUser.email : "", ...inputs });
    if (!ok) { document.getElementById("ppiSummary").innerText = errText(data); return; }
    rememberDeskResult("PPI", data, inputs);
    renderPPI(data);
  }

  async function decodePPI() {
    const val = id => Number(document.getElementById(id).value);
    const { ok, data } = await apiPost("/api/decode-ppi", {
      headline_forecast: val("dec_ppi_hf"), headline_actual: val("dec_ppi_ha"),
      core_forecast: val("dec_ppi_cf"), core_actual: val("dec_ppi_ca")
    });
    showDecode("ppiDecodeOut", ok ? data : { verdict: "Could not decode", plan: errText(data) });
  }

  function fomcPayload() {
    const val = id => Number(document.getElementById(id).value);
    return {
      fedwatch_prob_pct: val("fomc_prob"),
      expected_move: document.getElementById("fomc_move").value,
      us2y_yield_5d_bps: val("fomc_us2y"),
      recent_core_cpi_surprise: val("fomc_cpi"),
      nfp_recent_edge: document.getElementById("fomc_nfp").value
    };
  }

  function renderFOMC(data) {
    latestDeskResults.FOMC = data;
    setVerdict("fomc", data, { up: "HAWKISH LEAN (USD BULLISH / GOLD BEARISH)", down: "DOVISH LEAN (USD BEARISH / GOLD BULLISH)", flat: "NO-TRADE / INLINE HOLD" });
    document.getElementById("fomcTier").innerText = data.crowded ? "CROWDED CONSENSUS (BUY RUMOR / SELL FACT RISK)" : "";
    document.getElementById("fomcScore").innerText = `Hawkish score: ${data.score > 0 ? "+" : ""}${data.score} | Gate: ±${data.gate} | Reversal risk: ${data.reversal_risk}`;
    document.getElementById("fomcSummary").innerText = data.summary;
    document.getElementById("fomcPairs").innerHTML = pairRows(data.pairs, false, "FOMC");
  }

  async function calcFOMC() {
    const inputs = fomcPayload();
    const { ok, data } = await apiPost("/api/predict-fomc", { user_email: currentUser ? currentUser.email : "", ...inputs });
    if (!ok) { document.getElementById("fomcSummary").innerText = errText(data); return; }
    rememberDeskResult("FOMC", data, inputs);
    renderFOMC(data);
  }

  async function decodeFOMC() {
    const { ok, data } = await apiPost("/api/decode-fomc", {
      rate_surprise: document.getElementById("dec_fomc_rate").value,
      dot_plot_tone: document.getElementById("dec_fomc_dots").value,
      vote_split: document.getElementById("dec_fomc_vote").value,
      chair_presser_cue: document.getElementById("dec_fomc_chair").value
    });
    showDecode("fomcDecodeOut", ok ? data : { verdict: "Could not decode", plan: errText(data) });
  }

  let viewMode = "desk";
  let signals = {};
  const latestDeskResults = Object.create(null);
  const latestDeskInputSnapshots = Object.create(null);

  function normalizeDeskKey(key) {
    return ({
      USD_NFP: "NFP", USD_CPI: "CPI", USD_PPI: "PPI", USD_FOMC: "FOMC",
      GBP_JOBS: "GBP_JOBS_V3"
    })[key] || key;
  }

  function deskPairsTableId(key) {
    key = normalizeDeskKey(key);
    if (key === "NFP" || key === "CPI" || key === "PPI" || key === "FOMC")
      return key.toLowerCase() + "Pairs";
    const mod = MODS[key];
    return mod ? mod.prefix + "Pairs" : "";
  }

  function rememberDeskResult(key, result, inputs) {
    key = normalizeDeskKey(key);
    latestDeskResults[key] = result;
    if (inputs) {
      const snapshot = { ...inputs };
      delete snapshot.user_email;
      latestDeskInputSnapshots[key] = JSON.stringify(snapshot);
    }
  }

  function deskInputsMatch(key, inputs) {
    key = normalizeDeskKey(key);
    const snapshot = { ...inputs };
    delete snapshot.user_email;
    return latestDeskInputSnapshots[key] === JSON.stringify(snapshot);
  }

  function syncDeskPairEdits(key) {
    key = normalizeDeskKey(key);
    const result = latestDeskResults[key];
    const table = document.getElementById(deskPairsTableId(key));
    if (!result || !Array.isArray(result.pairs) || !table) return result;
    Array.from(table.rows).forEach((row, index) => {
      const pair = result.pairs[index];
      if (!pair) return;
      const range = row.querySelector(".desk-edit-range");
      const note = row.querySelector(".desk-edit-note");
      if (range) pair.range = range.value;
      if (note) pair.note = note.value;
    });
    return result;
  }

  document.getElementById("appSection").addEventListener("input", event => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) ||
        (!input.classList.contains("desk-edit-range") && !input.classList.contains("desk-edit-note"))) return;
    const key = normalizeDeskKey(input.dataset.deskKey);
    const index = Number(input.dataset.pairIndex);
    const pair = latestDeskResults[key] && latestDeskResults[key].pairs && latestDeskResults[key].pairs[index];
    if (pair) pair[input.classList.contains("desk-edit-range") ? "range" : "note"] = input.value;
  });

  const MODULE_LABELS = {
    NFP:  { up: "USD BULLISH (BEAT / HOTTER)", down: "USD BEARISH (MISS / COOLER)", flat: "NO-TRADE / LOW EDGE" },
    CPI:  { up: "USD BULLISH (BEAT / HOTTER)", down: "USD BEARISH (MISS / COOLER)", flat: "NO-TRADE / LOW EDGE" },
    PPI:  { up: "HOTTER (USD BULLISH / GOLD BEARISH)", down: "COOLER (USD BEARISH / GOLD BULLISH)", flat: "NO-TRADE / LOW EDGE" },
    FOMC: { up: "HAWKISH LEAN (USD BULLISH / GOLD BEARISH)", down: "DOVISH LEAN (USD BEARISH / GOLD BULLISH)", flat: "NO-TRADE / INLINE HOLD" }
  };
  const MODULE_API = { NFP: "/api/predict-nfp", CPI: "/api/predict-cpi", PPI: "/api/predict-ppi", FOMC: "/api/predict-fomc" };

  function togglePreview() {
    setMode(viewMode === "client" ? "desk" : "client");
  }

  function fmtTime(iso) {
    const t = new Date(iso);
    return isNaN(t.getTime()) ? String(iso || "unknown")
      : new Intl.DateTimeFormat("en-KE", {
        timeZone: "Africa/Nairobi", year: "numeric", month: "short", day: "numeric",
        hour: "2-digit", minute: "2-digit", hour12: false
      }).format(t) + " EAT";
  }

  function spreadWarningHtml(ev) {
    return `<p class="spread-warning hidden" data-release="${esc(ev.release_utc)}">⚠️ Spreads widening — wait for T+1m candle close</p>`;
  }

  function updateSpreadWarnings() {
    const now = Date.now() + serverOffset;
    document.querySelectorAll(".spread-warning[data-release]").forEach(el => {
      const release = Date.parse(el.dataset.release);
      el.classList.toggle("hidden", !Number.isFinite(release) || Math.abs(release - now) > 5 * 60 * 1000);
    });
  }

  function renderClientPanel(mod, failed) {
    const p = mod.toLowerCase();
    const badge = document.getElementById(p + "Badge");
    const bias = document.getElementById(p + "CBias");
    const sig = signals[mod];
    if (failed || !sig || !sig.result) {
      badge.innerText = "🏛️ A&M Group Research Desk — Official Pre-Release Signal";
      bias.innerText = failed ? "COULD NOT LOAD" : "AWAITING DESK SIGNAL";
      bias.className = "big-score neut";
      document.getElementById(p + "CTier").innerText = "";
      document.getElementById(p + "CScore").innerText = "";
      document.getElementById(p + "CSummary").innerText = failed
        ? "The latest desk signal could not be loaded. Tap Refresh Latest Desk Signal to try again."
        : "The research desk has not published a forecast for this release yet. Tap Refresh Latest Desk Signal to check again.";
      document.getElementById(p + "CPairs").innerHTML = "";
      return;
    }
    const d = sig.result;
    const sign = d.score > 0 ? "+" : "";
    let metric = `Score: ${sign}${d.score}`;
    if (mod === "NFP") metric = `Edge: ${sign}${d.score}K`;
    if (mod === "PPI" && d.buffer !== undefined) metric += ` | Gate: ±${d.buffer}`;
    if (mod === "FOMC") metric = `Hawkish score: ${sign}${d.score} | Gate: ±${d.gate} | Reversal risk: ${d.reversal_risk}`;
    const L = MODULE_LABELS[mod];
    const up = d.bias === "HOTTER" || d.bias === "HAWKISH";
    const down = d.bias === "COOLER" || d.bias === "DOVISH";
    badge.innerText = `🏛️ A&M Group Research Desk — Official Pre-Release Signal (Updated: ${fmtTime(sig.updated_at)})`;
    bias.innerText = up ? L.up : down ? L.down : L.flat;
    bias.className = "big-score " + (up ? "bull" : down ? "bear" : "neut");
    document.getElementById(p + "CTier").innerText = d.tier || "";
    document.getElementById(p + "CScore").innerText = metric;
    document.getElementById(p + "CSummary").innerText = d.summary || "";
    document.getElementById(p + "CPairs").innerHTML = Array.isArray(d.pairs) ? pairRows(d.pairs) : "";
  }

  async function loadSignals() {
    let failed = false;
    try {
      const res = await fetch("/api/signals");
      if (!res.ok) throw new Error("bad response");
      const data = await res.json();
      signals = data.signals || {};
    } catch (e) {
      failed = true;
    }
    ["NFP", "CPI", "PPI", "FOMC"].forEach(m => renderClientPanel(m, failed));
    // The post-release NFP decoder needs the official consensus that the hidden input card normally supplies.
    const nfp = signals.NFP;
    if (!failed && currentUser && !currentUser.is_admin && nfp && nfp.inputs && nfp.inputs.consensus_nfp !== undefined) {
      document.getElementById("nfp_cons").value = nfp.inputs.consensus_nfp;
    }
  }

  function nfpPayload() {
    const val = id => Number(document.getElementById(id).value);
    return {
      consensus_nfp: val("nfp_cons"),
      net_strike_weather_adj: val("nfp_strike"),
      icsa_change_k: val("nfp_icsa"),
      ccsa_change_k: val("nfp_ccsa"),
      ism_services_emp: val("nfp_isms"),
      ism_services_prev: val("nfp_isms_p"),
      adp_actual: val("nfp_adp"),
      adp_consensus: val("nfp_adp_c"),
      homebase_hours_pct: val("nfp_hb"),
      labor_diff_change: val("nfp_labor"),
      ism_mfg_emp: val("nfp_ismm"),
      ism_mfg_prev: val("nfp_ismm_p"),
      nfib_hiring_actual: val("nfp_nfib"),
      nfib_hiring_prev: val("nfp_nfib_p"),
      prev_govt_edu_swing: val("nfp_edu"),
      is_summer_school_month: document.getElementById("nfp_summer").checked
    };
  }

  function cpiPayload() {
    const val = id => Number(document.getElementById(id).value);
    return {
      cpi_mom_consensus: val("cpi_cons"),
      cleveland_nowcast_mom: val("cpi_clev"),
      gas_oil_pct_change: val("cpi_gas"),
      ppi_surprise_mom: val("cpi_ppi"),
      ism_srv_prices: val("cpi_srvp"),
      ism_srv_prices_prev: val("cpi_srvp_p"),
      ism_mfg_prices: val("cpi_mfgp"),
      ism_mfg_prices_prev: val("cpi_mfgp_p"),
      manheim_used_car_pct: val("cpi_manheim"),
      rent_index_pct: val("cpi_rent"),
      nfib_price_plans: val("cpi_nfib")
    };
  }

  function payloadFor(mod) {
    return { NFP: nfpPayload, CPI: cpiPayload, PPI: ppiPayload, FOMC: fomcPayload }[mod]();
  }

  async function publishSignal(mod) {
    const status = document.getElementById(mod.toLowerCase() + "PubStatus");
    if (!confirm(`Publish this ${mod} forecast to all clients? It replaces the current official ${mod} signal.`)) return;
    status.innerText = "Calculating and publishing...";
    try {
      await saveAdminDraftsNow();
      const inputs = payloadFor(mod);
      let result = latestDeskResults[mod];
      if (!result || !deskInputsMatch(mod, inputs)) {
        const calc = await apiPost(MODULE_API[mod], { user_email: currentUser.email, ...inputs });
        if (!calc.ok) { status.innerText = "Could not calculate: " + errText(calc.data); return; }
        result = calc.data;
        rememberDeskResult(mod, result, inputs);
        if (mod === "NFP") renderForecast("nfp", result, true);
        if (mod === "CPI") renderForecast("cpi", result, false);
        if (mod === "PPI") renderPPI(result);
        if (mod === "FOMC") renderFOMC(result);
      }
      result = syncDeskPairEdits(mod) || result;
      const pub = await apiPost("/api/admin/publish-signal", { module: mod, inputs, result, updated_at: new Date().toISOString() });
      if (!pub.ok) { status.innerText = "Publish failed: " + errText(pub.data); return; }
      const where = pub.data.storage && !pub.data.storage.includes("Permanent") ? " WARNING: saved only to temporary storage (" + pub.data.storage + ")." : "";
      status.innerText = `✅ Published to clients (${fmtTime(pub.data.updated_at)}).${where}`;
    } catch (e) {
      status.innerText = "Publish failed. Check your connection and try again.";
    }
  }


  // ==========================================================================
  // Macro modules, release scheduling, admin queue, and next-event client view
  // ==========================================================================
  const FLAG = { USD: "🇺🇸", GBP: "🇬🇧", EUR: "🇪🇺", CAD: "🇨🇦", AUD: "🇦🇺" };
  const FILTER_LABEL = { ALL: "All", USD: "🇺🇸 USD", GBP: "🇬🇧 GBP", EUR: "🇪🇺 EUR", CAD: "🇨🇦 CAD", AUD: "🇦🇺 AUD" };

  // prefix = element-id prefix, api = predictor endpoint
  const MODS = {
    USD_NFP:  { cur: "USD", prefix: "nfp",  api: "/api/predict-nfp",  title: "NFP — US Non-Farm Payrolls" },
    USD_CPI:  { cur: "USD", prefix: "cpi",  api: "/api/predict-cpi",  title: "CPI — US Consumer Prices" },
    USD_PPI:  { cur: "USD", prefix: "ppi",  api: "/api/predict-ppi",  title: "PPI — US Producer Prices" },
    USD_FOMC: { cur: "USD", prefix: "fomc", api: "/api/predict-fomc", title: "FOMC — Rate Decision & Chair Presser" },
    GBP_CPI: {
      cur: "GBP", prefix: "gbpcpi", api: "/api/predict-gbp-cpi", title: "UK CPI — BoE Services Focus",
      heading: "UK CPI V2 Leading Proxies", tabLabel: "🇬🇧 UK CPI V2",
      fields: [
        ["uk_cpi_consensus", "UK CPI YoY Consensus (%) [Reference]", 2.4, 0.1],
        ["uk_srv_pmi_prices", "UK Services PMI Prices Charged [30%]", 57.5, 0.1],
        ["uk_srv_pmi_prices_prev", "UK Services PMI Prices Prev", 56.0, 0.1],
        ["brc_shop_price_yoy", "BRC Shop Price Index YoY (%) [25%]", 1.8, 0.1],
        ["brc_shop_price_prev", "BRC Shop Price Index Prev (%)", 1.5, 0.1],
        ["uk_input_ppi_mom", "UK Input PPI MoM (%) [20%]", 0.3, 0.1],
        ["kantar_grocery_yoy", "Kantar Grocery Inflation YoY (%) [10%]", 2.6, 0.1],
        ["kantar_grocery_prev", "Kantar Grocery Inflation Prev (%)", 2.3, 0.1],
        ["uk_gas_petrol_pct", "UK Gas / Petrol Monthly % Δ [8%]", 3.5, 0.1],
        ["rec_starting_salaries", "REC Starting Salaries Index [7%]", 53.0, 0.1]
      ],
      checks: [["is_ofgem_reset_month", "Ofgem Energy-Cap Reset Month? April / October (Widens No-Trade Gate to ±40)"]],
      labels: { up: "HOTTER UK CPI (GBP BULLISH)", down: "COOLER UK CPI (GBP BEARISH)", flat: "NO-TRADE / LOW EDGE" }
    },
    GBP_JOBS: {
      cur: "GBP", prefix: "gbpjobs", api: "/api/predict-gbp-jobs", title: "UK Jobs & Wages — BoE Wage-First",
      heading: "UK Jobs V2 Leading Proxies", tabLabel: "🇬🇧 UK Jobs V2",
      fields: [
        ["boe_dmp_wage_exp", "BoE DMP Wage Expectations (%) [20%]", 4.2, 0.1],
        ["rec_starting_salaries", "REC Starting Salaries Index [15%]", 53.5, 0.1],
        ["rec_starting_salaries_prev", "REC Starting Salaries Prev", 52.0, 0.1],
        ["rec_placements_idx", "REC Permanent Placements Index [25%]", 48.5, 0.1],
        ["rec_placements_prev", "REC Permanent Placements Prev", 47.0, 0.1],
        ["uk_pmi_emp", "UK PMI Employment Index [20%]", 50.8, 0.1],
        ["uk_pmi_emp_prev", "UK PMI Employment Prev", 49.9, 0.1],
        ["hmrc_paye_change_k", "HMRC PAYE Payrolls Change (K) [12%]", 15.0, 1],
        ["adzuna_job_ads_pct", "Adzuna Job Ads % Δ [8%]", 1.2, 0.1]
      ],
      checks: [],
      note: "LFS divergence filter is automatic: if HMRC PAYE and REC placements point in opposite directions, the gate widens from ±25 to ±32.",
      labels: { up: "UPSIDE SPIKE", down: "DOWNSIDE SPIKE", flat: "NO TRADE" }
    },
    GBP_JOBS_V3: {
      cur: "GBP", prefix: "gbpjobs", api: "/api/predict-gbp-jobs-v3", title: "UK Jobs v3",
      heading: "UK Jobs v3 Leading Proxies", tabLabel: "🇬🇧 UK Jobs v3",
      fields: [
        ["dmp_curr", "BoE DMP Wage Expectations (%) [20%]", 4.2, 0.1],
        ["dmp_prev", "BoE DMP Wage Expectations Prev", 4.2, 0.1],
        ["rec_sal_curr", "REC Starting Salaries Index [15%]", 53.5, 0.1],
        ["rec_sal_prev", "REC Starting Salaries Prev", 52.0, 0.1],
        ["rec_perm_curr", "REC Permanent Placements [25%]", 48.5, 0.1],
        ["rec_perm_prev", "REC Permanent Placements Prev", 47.0, 0.1],
        ["pmi_curr", "UK PMI Employment Index [20%]", 50.8, 0.1],
        ["pmi_prev", "UK PMI Employment Prev", 49.9, 0.1],
        ["paye_k", "HMRC PAYE Payrolls Change (K) [12%]", 15.0, 1],
        ["adzuna_pct", "Adzuna Job Ads % Δ [8%]", 1.2, 0.1]
      ],
      checks: [],
      note: "Gate rules, first match wins: Wage Override ±22, LFS Divergence ±32, Confirmed Breadth/Volume ±20, otherwise ±25.",
      labels: { up: "UPSIDE SPIKE", down: "DOWNSIDE SPIKE", flat: "NO TRADE" }
    },
    EUR_CPI: {
      cur: "EUR", prefix: "eurcpi", api: "/api/predict-eur-cpi", title: "EUROZONE FLASH CPI PROXY v3",
      heading: "Eurozone Flash CPI Proxy v3 Inputs", tabLabel: "🇪🇺 EUR Flash CPI v3",
      selects: [["eur_cpi_mode", "Mode", [["YoY", "YoY (Year-over-Year)"], ["MoM", "MoM (Month-over-Month)"]], "YoY"]],
      fields: [
        ["eur_cpi_consensus", "Market Consensus Forecast (%) *", 2.1, 0.01],
        ["germany_hicp", "Germany HICP (%) * [27.8%]", 2.3, 0.01],
        ["france_hicp", "France HICP (%) * [20.3%]", 2.1, 0.01],
        ["italy_hicp", "Italy HICP (%) * [16.8%]", 1.9, 0.01],
        ["spain_hicp", "Spain HICP (%) * [11.1%]", 2.5, 0.01],
        ["netherlands_hicp", "Netherlands HICP (%) [5.7%] — optional, leave blank if not released", "", 0.01, true],
        ["belgium_hicp", "Belgium HICP (%) [3.8%] — optional, leave blank if not released", "", 0.01, true],
        ["hcob_srv_prices", "Lead: HCOB Flash Services Output Prices (this month)", 55.2, 0.1],
        ["hcob_srv_prices_prev", "Lead: HCOB Services Output Prices (previous month)", 54.0, 0.1],
        ["ttf_gas_brent_pct", "Lead: TTF Gas / Brent Monthly % Δ (⚡ Auto-Fetch fills this)", 4.0, 0.1]
      ],
      note: "Lead adjustment is automatic: services prices and gas both up = +0.05%, both down = -0.05%, mixed = 0.00%.",
      checks: [],
      extraHtml: `<div style="margin-top:0.9rem; padding:0.75rem; border:1px solid var(--border); border-radius:8px; background:#04140f;">
        <label style="color:var(--gold-bright);">Germany HICP — 4-State Calculator</label>
        <div class="form-grid">
          <div><label>NRW (41%)</label><input type="number" id="eurcpi_st_nrw" step="0.01" /></div>
          <div><label>Bavaria (28%)</label><input type="number" id="eurcpi_st_bay" step="0.01" /></div>
          <div><label>Baden-Württemberg (21%)</label><input type="number" id="eurcpi_st_bw" step="0.01" /></div>
          <div><label>Hesse (10%)</label><input type="number" id="eurcpi_st_hes" step="0.01" /></div>
        </div>
        <button class="btn-outline" style="width:100%; margin-top:0.6rem;" onclick="calcGermany()">Calculate Germany HICP &amp; fill the box above</button>
        <p id="eurcpi_st_msg" style="font-size:0.78rem; color:var(--muted); margin-top:0.4rem;">(0.41 × NRW) + (0.28 × Bavaria) + (0.21 × Baden-Württemberg) + (0.10 × Hesse)</p>
      </div>`,
      labels: { up: "STRONG BUY EUR", down: "STRONG SELL EUR", flat: "DO NOT TRADE (UNSURE)" }
    },
    EUR_PMI: {
      cur: "EUR", prefix: "eurpmi", api: "/api/predict-eur-pmi", title: "Eurozone Flash PMI",
      heading: "Eurozone Flash PMI V2 Leading Proxies", tabLabel: "🇪🇺 EUR Flash PMI V2",
      fields: [
        ["eur_comp_pmi_consensus", "Eurozone Composite PMI Consensus [Reference]", 50.5, 0.1],
        ["german_flash_pmi", "German Flash PMI [40%]", 51.4, 0.1],
        ["french_flash_pmi", "French Flash PMI [25%]", 50.8, 0.1],
        ["zew_sentix_change", "ZEW / Sentix Change [20%]", 3.5, 0.1],
        ["eur_new_orders_subidx", "Eurozone New Orders Sub-Index [15%]", 51.0, 0.1]
      ],
      checks: [],
      note: "Franco-German divergence gate is automatic: if the two PMIs are 2.5+ points apart and on opposite sides of 50, the gate widens from ±25 to ±36.",
      labels: { up: "STRONGER EZ PMI (EUR BULLISH)", down: "WEAKER EZ PMI (EUR BEARISH)", flat: "NO-TRADE / LOW EDGE" }
    }
  };
  const CATALYST_MOD_SPECS = {
    USD_PCE: ["USD", "pce", "US Core PCE Price Index", [
      ["cleveland_fed_pce", "Cleveland Fed PCE nowcast", 0], ["pce_cons", "PCE consensus", 0],
      ["cpi_supercore_delta", "CPI Supercore surprise", 0], ["ppi_services_surp", "PPI Services surprise", 0]
    ]],
    USD_ISM_SRV: ["USD", "ismsrv", "US ISM Services PMI", [
      ["sp_flash_services_surp", "S&P Flash Services surprise", 0], ["adp_surp", "ADP surprise (K)", 0],
      ["ism_mfg_neworders_surp", "ISM Manufacturing New Orders surprise", 0]
    ]],
    EUR_ECB: ["EUR", "eurecb", "ECB Rate Decision & Press Conf", [
      ["ois_unpriced_bps", "OIS unpriced rate move (normalized)", 0], ["ez_headline_hicp_surp", "Eurozone headline HICP surprise", 0],
      ["ez_core_cpi_surp", "Eurozone core CPI surprise", 0], ["ez_composite_pmi_surp", "Eurozone composite PMI surprise", 0]
    ]],
    EUR_DE_CPI: ["EUR", "eurdecpi", "German CPI Preliminary", [
      ["nrw_surp", "NRW CPI surprise", 0], ["bavaria_surp", "Bavaria CPI surprise", 0],
      ["bw_surp", "Baden-Württemberg CPI surprise", 0], ["hesse_saxony_surp", "Hesse / Saxony CPI surprise", 0]
    ]],
    EUR_ZEW: ["EUR", "eurzew", "German ZEW Economic Sentiment", [
      ["dax40_3wk_pct", "DAX 40 15-trading-day change (%)", 0], ["sentix_mom_delta", "Sentix MoM change", 0],
      ["eurusd_30d_pct", "EUR/USD 22-trading-day change (%)", 0]
    ]],
    CAD_BOC: ["CAD", "cadboc", "BoC Rate Decision", [
      ["ois_unpriced_bps", "OIS unpriced rate move (normalized)", 0], ["cad_trim_median_surp", "CAD Trim / Median CPI surprise", 0],
      ["cad_unemp_surp", "Canadian unemployment surprise", 0]
    ]],
    CAD_CPI: ["CAD", "cadcpi", "Canadian CPI Median & Trim", [
      ["ivey_prices_norm", "Ivey Prices normalized surprise", 0], ["cfib_price_plans_norm", "CFIB Price Plans normalized (manual)", 0],
      ["us_core_cpi_spillover", "US Core CPI spillover", 0]
    ]],
    CAD_JOBS: ["CAD", "cadjobs", "Canadian Employment Change", [
      ["ivey_emp_norm", "Ivey Employment normalized surprise", 0], ["cfib_hiring_norm", "CFIB Hiring normalized (manual)", 0],
      ["us_claims_norm", "US Claims normalized surprise", 0]
    ]],
    CAD_RETAIL: ["CAD", "cadretail", "Canadian Monthly Retail Sales", [
      ["statcan_flash_vs_cons", "StatCan flash vs consensus (manual)", 0], ["card_spending_mom", "Card Spending MoM (manual)", 0],
      ["cad_wage_growth_surp", "CAD wage-growth surprise", 0]
    ]],
    CAD_OIL: ["CAD", "cadoil", "Crude Oil / OPEC+ Supply Shocks", [
      ["api_surp_norm", "API inventory normalized surprise", 0], ["opec_bias_score", "OPEC+ bias score (manual)", 0],
      ["wti_5d_momentum_norm", "WTI 5-day change / 3%", 0]
    ]],
    AUD_RBA: ["AUD", "audrba", "RBA Rate Decision", [
      ["asx_unpriced_bps", "ASX unpriced rate move (manual)", 0], ["aud_trimmed_cpi_surp", "AUD trimmed CPI surprise", 0],
      ["aud_unemp_surp", "Australian unemployment surprise", 0]
    ]],
    AUD_CPI: ["AUD", "audcpi", "Australian CPI Trimmed Mean", [
      ["mi_inflation_gauge_surp", "Melbourne Institute Inflation Gauge (manual)", 0],
      ["nab_purchase_costs_norm", "NAB Purchase Costs normalized (manual)", 0]
    ]],
    AUD_JOBS: ["AUD", "audjobs", "Australian Employment Change", [
      ["nab_emp_norm", "NAB Employment normalized (manual)", 0], ["anz_job_ads_norm", "ANZ Job Ads normalized (manual)", 0],
      ["judo_pmi_jobs_norm", "Judo PMI Jobs normalized surprise", 0]
    ]],
    AUD_RETAIL: ["AUD", "audretail", "Australian Monthly Retail Sales", [
      ["cba_spending_norm", "CBA Spending normalized (manual)", 0], ["nab_retail_norm", "NAB Retail normalized (manual)", 0],
      ["westpac_sent_norm", "Westpac Sentiment normalized surprise", 0]
    ]],
    AUD_CHINA_PMI: ["AUD", "audchina", "China Stimulus / Caixin PMI", [
      ["nbs_pmi_surp_norm", "NBS PMI normalized surprise", 0], ["iron_ore_5d_pct_norm", "Iron Ore 5-day change / 3%", 0],
      ["pboc_fix_bias", "PBoC fixing bias", 0]
    ]]
  };
  Object.entries(CATALYST_MOD_SPECS).forEach(([key, spec]) => {
    const [cur, prefix, title, sourceFields] = spec;
    MODS[key] = {
      cur, prefix, api: `/api/predict-catalyst/${key}`, title,
      heading: `${title} Leading Proxies`, tabLabel: `${FLAG[cur]} ${title}`,
      selects: key.startsWith("USD_")
        ? [["primary_pair", "Primary pair", [["USD/JPY", "USD/JPY"], ["XAU/USD", "XAU/USD"]], "USD/JPY"]]
        : key.startsWith("AUD_")
          ? [["primary_pair", "Primary pair", [["EUR/AUD", "EUR/AUD"], ["GBP/AUD", "GBP/AUD"]], "EUR/AUD"]]
          : [],
      checks: [
        ...(key.startsWith("EUR_") ? [["competing_usd_news", "Competing USD news is active — route primary to EUR/JPY"]] : []),
        ...(key.startsWith("CAD_") ? [["co_release_us_news", "Co-Release US News — route to CAD/JPY"]] : []),
        ...(key === "CAD_JOBS" ? [["co_release_us_nfp", "Co-Release US NFP — route to CAD/JPY"]] : []),
        ...(key === "AUD_CPI" ? [["energy_rebate_active", "Energy rebate active — ignore headline CPI in decoder"]] : [])
      ],
      fields: sourceFields.map(([name, label]) => [name, label, 0, 0.01]).concat([
        ["spread_pips", "Current spread (pips)", 0, 0.1],
        ["pre_drift_2h", "Primary-pair 2-hour drift (pips; Auto-Fetch)", 0, 0.1],
        ["atr_14", "Primary-pair ATR-14 (pips; Auto-Fetch)", 0, 0.1]
      ]),
      note: `Calibrated v3 composite. Execution buffer: ±${({USD_PCE:0.04,USD_ISM_SRV:0.35,EUR_ECB:0.25,EUR_DE_CPI:0.10,EUR_ZEW:0.35,CAD_BOC:0.25,CAD_CPI:0.30,CAD_JOBS:0.35,CAD_RETAIL:0.25,CAD_OIL:0.35,AUD_RBA:0.25,AUD_CPI:0.25,AUD_JOBS:0.35,AUD_RETAIL:0.30,AUD_CHINA_PMI:0.35})[key]}.`,
      labels: { up: `${cur} BULLISH`, down: `${cur} BEARISH`, flat: "NO-TRADE / LOW EDGE" }
    };
  });
  MODS.USD_NFP.labels  = MODULE_LABELS.NFP;
  MODS.USD_CPI.labels  = MODULE_LABELS.CPI;
  MODS.USD_PPI.labels  = MODULE_LABELS.PPI;
  MODS.USD_FOMC.labels = MODULE_LABELS.FOMC;
  const USD_PAYLOAD = { USD_NFP: nfpPayload, USD_CPI: cpiPayload, USD_PPI: ppiPayload, USD_FOMC: fomcPayload };
  const NEW_CATALYST_KEYS = Object.keys(CATALYST_MOD_SPECS);
  const AUTO_FETCH_FIELD_KEYS = new Set([
    "dax40_3wk_pct", "eurusd_30d_pct", "wti_5d_momentum_norm", "iron_ore_5d_pct_norm",
    "cleveland_fed_pce", "pce_cons", "cpi_supercore_delta", "ppi_services_surp", "sp_flash_services_surp", "adp_surp",
    "ism_mfg_neworders_surp", "ez_headline_hicp_surp", "ez_core_cpi_surp", "ez_composite_pmi_surp",
    "nrw_surp", "bavaria_surp", "bw_surp", "hesse_saxony_surp", "sentix_mom_delta",
    "cad_trim_median_surp", "cad_unemp_surp", "ivey_prices_norm", "ivey_emp_norm",
    "us_core_cpi_spillover", "us_claims_norm", "cad_wage_growth_surp", "api_surp_norm",
    "aud_trimmed_cpi_surp", "aud_unemp_surp", "judo_pmi_jobs_norm", "westpac_sent_norm",
    "nbs_pmi_surp_norm", "pboc_fix_bias", "pre_drift_2h", "atr_14"
  ]);
  const TAB_ORDER = ["USD_NFP", "USD_CPI", "USD_PPI", "USD_FOMC", "GBP_CPI", "GBP_JOBS_V3", "EUR_CPI", "EUR_PMI", ...NEW_CATALYST_KEYS];
  const MOD_NAME = { USD_NFP: "NFP", USD_CPI: "CPI", USD_PPI: "PPI", USD_FOMC: "FOMC" };
  const TAB_ID = { USD_NFP: "NFP", USD_CPI: "CPI", USD_PPI: "PPI", USD_FOMC: "FOMC" };
  const tabIdFor = key => TAB_ID[key] || key.replace("_", "");

  // ---- post-release decoder definitions (shared by the desk tabs and the client cards) ----
  const SEL_RATE = [["MORE_HAWKISH", "More hawkish than priced"], ["INLINE", "In line with pricing"], ["MORE_DOVISH", "More dovish than priced"]];
  const SEL_DOTS = [["HAWKISH_SHIFT", "Hawkish shift"], ["UNCHANGED", "Unchanged"], ["DOVISH_SHIFT", "Dovish shift"]];
  const SEL_VOTE = [["UNANIMOUS", "Unanimous"], ["HAWKISH_DISSENT", "Hawkish dissent"], ["DOVISH_DISSENT", "Dovish dissent"]];
  const SEL_CHAIR = [["PENDING", "Pending (presser not started)"], ["PUSHBACK_ON_CUTS", "Pushback on cuts"], ["DATA_DEPENDENT", "Data dependent"], ["OPEN_TO_EASING", "Open to easing"]];
  const DEC = {
    USD_NFP: { url: "/api/decode-nfp", fields: [
      ["consensus_nfp", "NFP Consensus (K)", 110, 1, "consensus_nfp"], ["actual_nfp", "Actual NFP Print (K)", 165, 1],
      ["revisions_k", "2-Month Net Revisions (K)", 20, 1], ["unemp_forecast", "Unemployment Forecast (%)", 4.1, 0.1],
      ["unemp_actual", "Unemployment Actual (%)", 4.0, 0.1], ["ahe_forecast", "Avg Hourly Earnings Forecast (%)", 0.3, 0.1],
      ["ahe_actual", "Avg Hourly Earnings Actual (%)", 0.4, 0.1]] },
    USD_CPI: { url: "/api/decode-cpi", fields: [
      ["headline_forecast", "Headline CPI MoM Forecast (%)", 0.3, 0.1, "cpi_mom_consensus"], ["headline_actual", "Headline CPI MoM Actual (%)", 0.4, 0.1],
      ["core_forecast", "Core CPI MoM Forecast (%)", 0.3, 0.1], ["core_actual", "Core CPI MoM Actual (%)", 0.4, 0.1]] },
    USD_PPI: { url: "/api/decode-ppi", fields: [
      ["headline_forecast", "Headline PPI MoM Forecast (%)", 0.3, 0.1, "ppi_mom_consensus"], ["headline_actual", "Headline PPI MoM Actual (%)", 0.5, 0.1],
      ["core_forecast", "Core PPI MoM Forecast (%)", 0.3, 0.1], ["core_actual", "Core PPI MoM Actual (%)", 0.2, 0.1]] },
    USD_FOMC: { url: "/api/decode-fomc", fields: [], selects: [
      ["rate_surprise", "Rate Decision vs Pricing", SEL_RATE, "INLINE"], ["dot_plot_tone", "Dot Plot / Statement Tone", SEL_DOTS, "UNCHANGED"],
      ["vote_split", "Vote Split", SEL_VOTE, "UNANIMOUS"], ["chair_presser_cue", "Chair Presser Cue (2:30 PM ET)", SEL_CHAIR, "PENDING"]] },
    GBP_CPI: { url: "/api/decode-gbp", extra: { event_type: "UK_CPI" }, fields: [
      ["headline_forecast", "Headline CPI YoY Forecast (%)", 2.4, 0.1, "uk_cpi_consensus"], ["headline_actual", "Headline CPI YoY Actual (%)", 2.3, 0.1],
      ["core_or_wages_forecast", "Services CPI YoY Forecast (%)", 4.8, 0.1], ["core_or_wages_actual", "Services CPI YoY Actual (%)", 5.0, 0.1]] },
    GBP_JOBS: { url: "/api/decode-gbp", extra: { event_type: "UK_JOBS" }, fields: [
      ["headline_forecast", "Unemployment Rate (3M) Forecast (%)", 4.4, 0.1], ["headline_actual", "Unemployment Rate (3M) Actual (%)", 4.5, 0.1],
      ["core_or_wages_forecast", "Avg Weekly Earnings 3M YoY Forecast (%)", 4.6, 0.1], ["core_or_wages_actual", "Avg Weekly Earnings 3M YoY Actual (%)", 4.8, 0.1]] },
    EUR_CPI: { url: "/api/decode-eur", extra: { event_type: "EUR_CPI" }, fields: [
      ["headline_forecast", "Flash CPI YoY Forecast (%)", 2.1, 0.1, "eur_cpi_consensus"], ["headline_actual", "Flash CPI YoY Actual (%)", 2.0, 0.1],
      ["core_or_services_forecast", "Core CPI YoY Forecast (%)", 2.3, 0.1], ["core_or_services_actual", "Core CPI YoY Actual (%)", 2.5, 0.1]] },
    EUR_PMI: { url: "/api/decode-eur", extra: { event_type: "EUR_PMI" }, fields: [
      ["headline_forecast", "Composite Flash PMI Forecast", 50.5, 0.1, "eur_comp_pmi_consensus"], ["headline_actual", "Composite Flash PMI Actual", 50.1, 0.1],
      ["core_or_services_forecast", "Services Flash PMI Forecast", 51.0, 0.1], ["core_or_services_actual", "Services Flash PMI Actual", 51.8, 0.1]] }
  };

  Object.assign(DEC, {
    USD_PCE: { url: "/api/decode-catalyst/USD_PCE", fields: [
      ["core_mom", "Core MoM surprise score (-1 to +1)", 0, 0.1],
      ["core_yoy", "Core YoY surprise score (-1 to +1)", 0, 0.1],
      ["personal_spending", "Personal Spending surprise score (-1 to +1)", 0, 0.1],
      ["core_mom_diff", "Raw Core MoM difference (%) — trap check", 0, 0.01],
      ["spending_diff", "Raw Personal Spending difference (%) — trap check", 0, 0.1]
    ] },
    USD_ISM_SRV: { url: "/api/decode-catalyst/USD_ISM_SRV", fields: [
      ["headline", "Headline surprise score (-1 to +1)", 0, 0.1],
      ["prices_paid", "Prices Paid surprise score (-1 to +1)", 0, 0.1],
      ["employment", "Employment surprise score (-1 to +1)", 0, 0.1],
      ["new_orders", "New Orders surprise score (-1 to +1) — trap check", 0, 0.1]
    ] },
    EUR_ECB: { url: "/api/decode-catalyst/EUR_ECB", fields: [
      ["rate_bps", "Rate decision difference (bps; hike positive, cut negative)", 0, 1],
      ["statement_tone", "Statement tone score (-1 to +1)", 0, 0.1],
      ["inflation_forecast", "Inflation forecast score (-1 to +1)", 0, 0.1]
    ] },
    EUR_DE_CPI: { url: "/api/decode-catalyst/EUR_DE_CPI", fields: [
      ["hicp_yoy", "HICP YoY surprise score (-1 to +1)", 0, 0.1],
      ["cpi_mom", "CPI MoM surprise score (-1 to +1)", 0, 0.1],
      ["net_diff", "Raw net surprise difference (%) — priced-in trap check", 0, 0.01]
    ] },
    EUR_ZEW: { url: "/api/decode-catalyst/EUR_ZEW", fields: [
      ["expectations", "Expectations surprise score (-1 to +1)", 0, 0.1],
      ["current_conditions", "Current Conditions surprise score (-1 to +1)", 0, 0.1]
    ] },
    CAD_BOC: { url: "/api/decode-catalyst/CAD_BOC", fields: [
      ["rate_bps", "Rate decision difference (bps; hike positive, cut negative)", 0, 1],
      ["guidance", "Guidance score (-1 to +1)", 0, 0.1]
    ] },
    CAD_CPI: { url: "/api/decode-catalyst/CAD_CPI", fields: [
      ["trim", "Trim surprise score (-1 to +1)", 0, 0.1],
      ["median", "Median surprise score (-1 to +1)", 0, 0.1],
      ["headline", "Headline surprise score (-1 to +1)", 0, 0.1]
    ], selects: [
      ["gasoline_driven_headline", "Was the headline beat driven by gasoline?", [["YES", "Yes"], ["NO", "No"]], "NO"]
    ] },
    CAD_JOBS: { url: "/api/decode-catalyst/CAD_JOBS", fields: [
      ["fulltime_jobs", "Full-Time Jobs surprise score (-1 to +1)", 0, 0.1],
      ["total_jobs", "Total Jobs surprise score (-1 to +1)", 0, 0.1],
      ["unemployment_rate", "Unemployment Rate surprise score (falling = +)", 0, 0.1]
    ] },
    CAD_RETAIL: { url: "/api/decode-catalyst/CAD_RETAIL", fields: [
      ["ex_autos_core", "Ex-Autos Core surprise score (-1 to +1)", 0, 0.1],
      ["next_month_flash", "Next-Month Flash surprise score (-1 to +1)", 0, 0.1],
      ["headline", "Headline surprise score (-1 to +1) — trap check", 0, 0.1]
    ] },
    CAD_OIL: { url: "/api/decode-catalyst/CAD_OIL", fields: [], selects: [
      ["oil_surprise", "Oil Inventory / Supply Surprise", [["1", "Bullish oil / tighter supply"], ["-1", "Bearish oil / looser supply"]], "1"],
      ["wti_breakout_held", "WTI T+5m breakout held?", [["YES", "Yes"], ["NO", "No"]], "NO"]
    ] },
    AUD_RBA: { url: "/api/decode-catalyst/AUD_RBA", fields: [
      ["rate_bps", "Rate decision difference (bps; hike positive, cut negative)", 0, 1],
      ["statement_tone", "Statement tone score (-1 to +1)", 0, 0.1]
    ] },
    AUD_CPI: { url: "/api/decode-catalyst/AUD_CPI", fields: [
      ["trimmed_mean", "Trimmed Mean surprise score (-1 to +1)", 0, 0.1],
      ["headline", "Headline surprise score (-1 to +1)", 0, 0.1]
    ], selects: [
      ["energy_rebate_distortion", "Electricity subsidy distortion?", [["YES", "Yes"], ["NO", "No"]], "NO"]
    ] },
    AUD_JOBS: { url: "/api/decode-catalyst/AUD_JOBS", fields: [
      ["unemployment_rate", "Unemployment Rate surprise score (falling = +)", 0, 0.1],
      ["employment_change", "Employment Change surprise score (-1 to +1)", 0, 0.1],
      ["unemployment_rise_pct", "Raw unemployment rate rise (%) — trap check", 0, 0.1]
    ], selects: [
      ["jobs_beat", "Employment change beat consensus?", [["YES", "Yes"], ["NO", "No"]], "NO"]
    ] },
    AUD_RETAIL: { url: "/api/decode-catalyst/AUD_RETAIL", fields: [
      ["volume_discretionary", "Discretionary Volume surprise score (-1 to +1)", 0, 0.1],
      ["nominal_headline", "Nominal Headline surprise score (-1 to +1)", 0, 0.1],
      ["food_inflation", "Food inflation surprise score (-1 to +1) — trap check", 0, 0.1]
    ] },
    AUD_CHINA_PMI: { url: "/api/decode-catalyst/AUD_CHINA_PMI", fields: [
      ["caixin_pmi", "Caixin PMI surprise score (-1 to +1)", 0, 0.1],
      ["usdcnh_reaction", "USD/CNH reaction score (-1 to +1; AUD confirmation = +)", 0, 0.1],
      ["iron_ore_reaction", "Iron Ore reaction score (-1 to +1)", 0, 0.1]
    ] }
  });
  DEC.GBP_JOBS_V3 = DEC.GBP_JOBS;

  function decoderFormHtml(key, idp, inputs) {
    const cfg = DEC[key];
    const inp = inputs || {};
    const nums = cfg.fields.map(f => {
      const v = (f[4] && inp[f[4]] !== undefined) ? inp[f[4]] : f[2];
      return `<div><label>${esc(f[1])}</label><input type="number" id="${idp}_${f[0]}" value="${esc(v)}" step="${f[3]}" /></div>`;
    }).join("");
    const sels = (cfg.selects || []).map(s =>
      `<div><label>${esc(s[1])}</label><select id="${idp}_${s[0]}">${s[2].map(o => `<option value="${o[0]}"${o[0] === s[3] ? " selected" : ""}>${esc(o[1])}</option>`).join("")}</select></div>`
    ).join("");
    return `<div class="form-grid">${nums}${sels}</div>
      <button class="btn-outline" style="width:100%; margin-top:0.85rem;" onclick="runDecoder('${key}', '${idp}')">Decode Actual Print &amp; Get Trade Plan</button>
      <div id="${idp}_out" class="decoder-box hidden"></div>`;
  }

  async function runDecoder(key, idp) {
    const cfg = DEC[key];
    const payload = { ...(cfg.extra || {}) };
    cfg.fields.forEach(f => { payload[f[0]] = Number(document.getElementById(`${idp}_${f[0]}`).value); });
    (cfg.selects || []).forEach(s => { payload[s[0]] = document.getElementById(`${idp}_${s[0]}`).value; });
    const { ok, data } = await apiPost(cfg.url, payload);
    showDecode(`${idp}_out`, ok ? data : { verdict: "Could not decode", plan: errText(data) });
  }

  // ---- generic desk views built from module definitions above ----
  function buildDeskView(key) {
    const m = MODS[key];
    const p = m.prefix;
    const fields = m.fields.map(f => {
      const badge = NEW_CATALYST_KEYS.includes(key)
        ? `<span id="autoBadge_${p}_${f[0]}" style="font-size:0.65rem; color:var(--muted); border:1px solid var(--border); border-radius:9px; padding:0.08rem 0.35rem; margin-left:0.25rem;">Manual</span>` : "";
      return `<div><label>${esc(f[1])}${badge}</label><input type="number" id="${p}_${f[0]}" value="${f[2]}" step="${f[3]}" /></div>`;
    }).join("");
    const selHtml = list => (list || []).map(sl =>
      `<div><label>${esc(sl[1])}</label><select id="${p}_${sl[0]}">${sl[2].map(o => `<option value="${o[0]}"${o[0] === sl[3] ? " selected" : ""}>${esc(o[1])}</option>`).join("")}</select></div>`).join("");
    const checks = m.checks.map(c =>
      `<div class="check-row"><input type="checkbox" id="${p}_${c[0]}" /><label for="${p}_${c[0]}" style="margin:0; color:var(--text); cursor:pointer;">${esc(c[1])}</label></div>`).join("");
    const note = m.note ? `<p style="font-size:0.8rem; color:var(--muted); margin-top:0.75rem;">${esc(m.note)}</p>` : "";
    return `<div id="view${tabIdFor(key)}" class="grid hidden">
      <div class="card desk-only">
        <h2><span>1. ${esc(m.heading)}</span> <span style="font-size:0.75rem; color:var(--muted);">${FLAG[m.cur]} ${m.cur} ${(key === "GBP_JOBS_V3" || key === "EUR_CPI" || NEW_CATALYST_KEYS.includes(key)) ? "v3" : "V2"}</span></h2>
        <div class="form-grid">${selHtml(m.selects)}${fields}${selHtml(m.selectsAfter)}${checks}</div>${m.extraHtml || ""}${note}
        <button class="btn" style="width:100%; margin-top:1rem;" onclick="calcGeneric('${key}')">Calculate ${esc(m.heading.replace(' Leading Proxies', ''))} Outcome &amp; FX Spikes</button>
      </div>
      <div>
        <div class="card desk-only" id="${p}DeskCard">
          <h2><span>2. ${esc(m.title)} — FX Spike Matrix</span> <span id="${p}Tier" style="font-size:0.75rem; color:var(--gold);"></span></h2>
          <div class="verdict-box">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
              <span id="${p}Bias" class="big-score neut">READY</span>
              <span id="${p}Score" style="font-weight:700;"></span>
            </div>
            <p id="${p}Summary" style="font-size:0.88rem; color:#d1d5db;"></p>
          </div>
          <table>
            <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
            <tbody id="${p}Pairs"></tbody>
          </table>
        </div>
        <div class="card">
          <h2>⚡ 3. Post-Release Action Decoder</h2>
          ${key === "EUR_CPI" ? cpiDecoderV2Html() : decoderFormHtml(key, "dec_" + p, null)}
        </div>
      </div>
    </div>`;
  }

  function genericPayload(key) {
    const m = MODS[key];
    const out = {};
    m.fields.forEach(f => {
      const raw = document.getElementById(`${m.prefix}_${f[0]}`).value;
      out[f[0]] = (f[4] && String(raw).trim() === "") ? null : Number(raw);
    });
    (m.selects || []).concat(m.selectsAfter || []).forEach(sl => { out[sl[0]] = document.getElementById(`${m.prefix}_${sl[0]}`).value; });
    m.checks.forEach(c => { out[c[0]] = document.getElementById(`${m.prefix}_${c[0]}`).checked; });
    return out;
  }

  function calcGermany() {
    const ids = ["nrw", "bay", "bw", "hes"];
    const w = [0.41, 0.28, 0.21, 0.10];
    const vals = ids.map(i => document.getElementById("eurcpi_st_" + i).value);
    const msg = document.getElementById("eurcpi_st_msg");
    if (vals.some(v => String(v).trim() === "" || isNaN(Number(v)))) { msg.innerText = "Enter all four state prints first."; return; }
    const de = vals.reduce((a, v, i) => a + Number(v) * w[i], 0);
    document.getElementById("eurcpi_germany_hicp").value = (Math.round(de * 100) / 100).toFixed(2);
    msg.innerText = "Germany HICP set to " + (Math.round(de * 100) / 100).toFixed(2) + "%.";
  }

  function eurCpiLines(d) {
    if (d.proxy_rounded === undefined || !d.inputs) return `<p style="font-size:0.88rem; color:#d1d5db;">${esc(d.summary || "")}</p>`;
    const sgn = d.surprise_delta >= 0 ? "+" : "";
    let inp = `DE: ${d.inputs.DE}% | FR: ${d.inputs.FR}% | IT: ${d.inputs.IT}% | ES: ${d.inputs.ES}%`;
    if (d.inputs.NL !== null && d.inputs.NL !== undefined) inp += ` | NL: ${d.inputs.NL}%`;
    if (d.inputs.BE !== null && d.inputs.BE !== undefined) inp += ` | BE: ${d.inputs.BE}%`;
    const tags = (d.reasons || []).map(r => `<span class="pill up" style="margin-right:0.35rem;">${esc(r)}</span>`).join("");
    return `<div style="font-weight:700; margin-bottom:0.35rem;">Proxy: ${d.proxy_rounded.toFixed(1)}% (${d.predicted_cpi.toFixed(2)}%) vs. Consensus: ${esc(d.consensus)}% | Edge: ${sgn}${d.surprise_delta.toFixed(2)}%</div>
      <div style="font-size:0.85rem; color:#d1d5db; margin-bottom:0.35rem;">${esc(inp)}${d.lead_label ? esc("  |  Lead: " + d.lead_label) : ""}</div>
      ${tags ? `<div style="margin-bottom:0.35rem;">${tags}</div>` : ""}
      <div style="font-size:0.88rem; color:#d1d5db;">${esc(d.note || d.summary || "")}</div>`;
  }

  function renderGeneric(key, d) {
    const m = MODS[key];
    const p = m.prefix;
    if (!document.getElementById(p + "Bias")) return;
    latestDeskResults[normalizeDeskKey(key)] = d;
    if (key === "EUR_CPI" && d.proxy_rounded !== undefined) {
      const up = d.bias === "HOTTER", down = d.bias === "COOLER";
      const el = document.getElementById(p + "Bias");
      el.innerText = d.signal;
      el.className = "big-score " + (up ? "bull" : down ? "bear" : "neut");
      document.getElementById(p + "Tier").innerText = d.tier || "";
      document.getElementById(p + "Score").innerText = `Edge: ${d.surprise_delta >= 0 ? "+" : ""}${d.surprise_delta.toFixed(2)}%`;
      document.getElementById(p + "Summary").innerHTML = eurCpiLines(d);
      document.getElementById(p + "Pairs").innerHTML = pairRows(d.pairs, false, key);
      const px = document.getElementById("cd2_proxy");
      if (px) px.value = d.signal.indexOf("DO NOT TRADE") === 0 ? "DO NOT TRADE" : d.signal;
      return;
    }
    if (key === "GBP_JOBS_V3" && d.composite !== undefined && d.breakdown) {
      const upJ = d.bias === "HOTTER", downJ = d.bias === "COOLER";
      const badge = document.getElementById(p + "Bias");
      badge.innerText = d.verdict;
      badge.className = "big-score " + (upJ ? "bull" : downJ ? "bear" : "neut");
      document.getElementById(p + "Tier").innerText = d.tier || "";
      document.getElementById(p + "Score").innerText = `Composite: ${d.composite >= 0 ? "+" : ""}${d.composite.toFixed(2)} | Gate: ±${d.gate}`;
      const sg = v => (v >= 0 ? "+" : "") + v.toFixed(2);
      const rowsJ = d.breakdown.map(b => `<tr><td>${esc(b.label)}</td><td>${sg(b.score)}</td><td>${Math.round(b.weight * 100)}%</td><td>${sg(b.contribution)}</td></tr>`).join("");
      document.getElementById(p + "Summary").innerHTML = esc(d.summary) +
        `<details style="margin-top:0.7rem;"><summary style="cursor:pointer; color:var(--gold); font-size:0.82rem;">Show score breakdown</summary><div style="overflow-x:auto;"><table style="margin-top:0.5rem;"><thead><tr><th>Indicator</th><th>Score</th><th>Weight</th><th>Contribution</th></tr></thead><tbody>${rowsJ}</tbody></table></div></details>`;
      document.getElementById(p + "Pairs").innerHTML = pairRows(d.pairs, false, key);
      return;
    }
    const up = d.bias === "HOTTER", down = d.bias === "COOLER";
    const el = document.getElementById(p + "Bias");
    el.innerText = up ? m.labels.up : down ? m.labels.down : m.labels.flat;
    el.className = "big-score " + (up ? "bull" : down ? "bear" : "neut");
    document.getElementById(p + "Tier").innerText = d.tier || "";
    document.getElementById(p + "Score").innerText = `Score: ${d.score > 0 ? "+" : ""}${d.score} | Gate: ±${d.buffer} | Conf: ${d.confidence}%`;
    document.getElementById(p + "Summary").innerText = d.summary;
    document.getElementById(p + "Pairs").innerHTML = pairRows(d.pairs, false, key);
  }

  async function calcGeneric(key) {
    const m = MODS[key];
    const inputs = genericPayload(key);
    const { ok, data } = await apiPost(m.api, { user_email: currentUser ? currentUser.email : "", ...inputs });
    if (!ok) { document.getElementById(m.prefix + "Summary").innerText = errText(data); return; }
    rememberDeskResult(key, data, inputs);
    renderGeneric(key, data);
  }

  // ---- tabs + currency filter (admin) ----
  const loadedTab = { USD_NFP: true, USD_CPI: true };
  let curFilter = "ALL";

  function switchTab(tab) {
    TAB_ORDER.forEach(k => {
      const id = tabIdFor(k);
      const active = (k === tab) || (id === tab);
      document.getElementById("tab" + id).classList.toggle("active", active);
      document.getElementById("view" + id).classList.toggle("hidden", !active);
      if (active && viewMode === "desk" && !loadedTab[k]) {
        loadedTab[k] = true;
        if (k === "USD_PPI") { ppiLoaded = true; calcPPI(); }
        else if (k === "USD_FOMC") { fomcLoaded = true; calcFOMC(); }
        else if (MODS[k].fields) { calcGeneric(k); }
      }
    });
  }

  function setCurFilter(cur) {
    curFilter = cur;
    document.querySelectorAll(".cur-chip").forEach(c => c.classList.toggle("active", c.dataset.cur === cur));
    let first = null;
    TAB_ORDER.forEach(k => {
      const show = cur === "ALL" || MODS[k].cur === cur;
      document.getElementById("tab" + tabIdFor(k)).classList.toggle("hidden", !show);
      if (show && !first) first = k;
    });
    const activeNow = TAB_ORDER.find(k => document.getElementById("tab" + tabIdFor(k)).classList.contains("active"));
    if (!activeNow || !(cur === "ALL" || MODS[activeNow].cur === cur)) switchTab(first);
  }

  // ---- scheduling + publishing (admin) ----
  function schedulePanelHtml(key) {
    const m = MODS[key];
    return `<div class="card desk-only sched-box" id="sched_${key}">
      <h2><span>📅 Schedule &amp; Publish — ${FLAG[m.cur]} ${esc(m.title)}</span></h2>
      <label>Release Date &amp; Time (your local time — saved as UTC)</label>
      <div style="display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap; margin-bottom:0.85rem;">
        <input type="datetime-local" id="rel_${key}" style="flex:1; min-width:15rem; margin:0;" />
        <button class="btn-outline" onclick="autoFillNextReleaseDate('${key}')">📅 Auto-Fill Next Release Date</button>
      </div>
      <button class="btn-outline" style="width:100%; margin-bottom:0.6rem;" onclick="publishEvent('${key}', false)">⏳ Step 1: Schedule Countdown (no projection shown)</button>
      <button class="btn btn-publish" onclick="publishEvent('${key}', true)">📡 Step 2: Release Projection to Clients</button>
      <button class="btn-outline" style="width:100%; margin-top:0.6rem; border-color:var(--gold-bright); color:var(--gold-bright);" onclick="publishDecode('${key}')">📣 Step 3: Send Decoded Result to Clients (decode below first)</button>
      <button class="btn-outline" style="width:100%; margin-top:0.6rem;" onclick="togglePreview()">👁️ Preview Client View</button>
      <button class="btn-outline wa-copy" style="width:100%; margin-top:0.6rem;" onclick="copyWhatsAppAlert('${key}')">📋 Copy WhatsApp Alert</button>
      <p id="pubst_${key}" style="font-size:0.8rem; margin-top:0.5rem; color:var(--gold);"></p>
    </div>`;
  }

  async function autoFillNextReleaseDate(key) {
    const status = document.getElementById("pubst_" + key);
    try {
      const res = await fetch("/api/admin/upcoming-calendar", { cache: "no-store" });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(errText(data));
      }
      const data = await res.json();
      const eventId = key === "GBP_JOBS_V3" ? "GBP_JOBS" : key;
      const upcoming = (data.events || []).find(event => event.event_id === eventId);
      if (!upcoming) {
        if (status) status.innerText = `No upcoming Forex Factory release found for ${eventId} in the next two weeks.`;
        return;
      }
      const release = new Date(upcoming.release_utc);
      if (Number.isNaN(release.getTime())) throw new Error("Forex Factory returned an invalid release time.");
      const localValue = new Date(release.getTime() - release.getTimezoneOffset() * 60000)
        .toISOString().slice(0, 16);
      const input = document.getElementById("rel_" + key);
      if (!input) throw new Error("The release date field is not available.");
      input.value = localValue;
      if (status) status.innerText = `✅ Filled from Forex Factory: ${upcoming.title} (${release.toLocaleString()}).`;
    } catch (err) {
      if (status) status.innerText = `⚠️ Could not auto-fill release date: ${err.message || "unknown error"}.`;
    }
  }

  async function copyWhatsAppAlert(eventId) {
    const key = eventId === "GBP_JOBS" ? "GBP_JOBS_V3" : eventId;
    const mod = MODS[key];
    if (!mod) { alert("This event does not have a forecast card."); return; }
    const bias = document.getElementById(mod.prefix + "Bias");
    const table = document.getElementById(mod.prefix + "Pairs");
    const lines = [];
    if (table) Array.from(table.rows).forEach(row => {
      const cells = Array.from(row.cells).map(cell => cell.innerText.trim());
      const range = row.querySelector(".desk-edit-range");
      const displayedRange = range ? range.value.trim() : cells[2];
      if (cells.length >= 3 && (cells[0].includes("/") || cells[0].includes("XAU")))
        lines.push(`${cells[0]} — ${cells[1]} | ${displayedRange}`);
    });
    const base = location.origin;
    const message = [
      `🏛️ A&M Group — ${mod.title}`,
      `Bias: ${bias ? bias.innerText.trim() : "Run the forecast first"}`,
      ...(lines.length ? lines : ["XAU/USD & FX TP/SL: Run the forecast for current levels."]),
      `Open: ${base}/?event=${encodeURIComponent(eventId)}`,
      base
    ].join("\n");
    await copyText(message);
  }

  function payloadForKey(key) {
    if (key === "GBP_JOBS") return genericPayload("GBP_JOBS_V3");   // the desk publishes the v3 read
    return USD_PAYLOAD[key] ? USD_PAYLOAD[key]() : genericPayload(key);
  }

  async function publishEvent(key, released) {
    const m = MODS[key];
    const status = document.getElementById("pubst_" + key);
    const local = document.getElementById("rel_" + key).value;
    if (!local) { status.innerText = "Pick a release date & time first."; return; }
    const when = new Date(local);
    if (isNaN(when.getTime())) { status.innerText = "That release date & time is not valid."; return; }
    const releaseUtc = when.toISOString().slice(0, 19) + "Z";
    const releaseTimeEAT = fmtTime(when.toISOString());
    if (!confirm(released ? `Release the ${m.title} projection to clients now? Release time: ${releaseTimeEAT}.` : `Schedule the ${m.title} countdown for ${releaseTimeEAT}? Clients will see the countdown only, no projection.`)) return;
    status.innerText = "Calculating and publishing...";
    try {
      await saveAdminDraftsNow();
      let inputs = {};
      let result = {};
      if (released) {
        inputs = payloadForKey(key);
        const deskKey = normalizeDeskKey(key);
        result = latestDeskResults[deskKey];
        if (!result || !deskInputsMatch(deskKey, inputs)) {
          const calcApi = (key === "GBP_JOBS") ? MODS.GBP_JOBS_V3.api : m.api;
          const calc = await apiPost(calcApi, { user_email: currentUser.email, ...inputs });
          if (!calc.ok) { status.innerText = "Could not calculate: " + errText(calc.data); return; }
          result = calc.data;
          rememberDeskResult(deskKey, result, inputs);
          if (key === "USD_NFP") renderForecast("nfp", result, true);
          else if (key === "USD_CPI") renderForecast("cpi", result, false);
          else if (key === "USD_PPI") renderPPI(result);
          else if (key === "USD_FOMC") renderFOMC(result);
          else renderGeneric(deskKey, result);
        }
        result = syncDeskPairEdits(deskKey) || result;
      }
      const pub = await apiPost("/api/admin/publish-event", {
        event_id: key, currency: m.cur, title: m.title, release_utc: releaseUtc,
        inputs: inputs, result: result, active: true, released: !!released
      });
      if (!pub.ok) { status.innerText = "Publish failed: " + errText(pub.data); return; }
      const warn = pub.data.storage && !pub.data.storage.includes("Permanent") ? " WARNING: saved only to temporary storage (" + pub.data.storage + ")." : "";
      status.innerText = (released ? `✅ Projection released to clients and added to the release ledger.` : `✅ Countdown scheduled for ${releaseTimeEAT}.`) + warn;
      loadRelLedger();
      loadQueue();
    } catch (e) {
      status.innerText = "Publish failed. Check your connection and try again.";
    }
  }

  const DECODE_OUT_ID = { USD_NFP: "nfpDecodeOut", USD_CPI: "cpiDecodeOut", USD_PPI: "ppiDecodeOut", USD_FOMC: "fomcDecodeOut" };

  async function publishDecode(key) {
    if (key === "EUR_CPI") { publishCpiDecode(); return; }
    const status = document.getElementById("pubst_" + key);
    const out = document.getElementById(DECODE_OUT_ID[key] || ("dec_" + MODS[key].prefix + "_out"));
    const verdict = out && out.children[0] ? out.children[0].innerText.trim() : "";
    const plan = out && out.children[1] ? out.children[1].innerText.trim() : "";
    if (!verdict || out.classList.contains("hidden")) { status.innerText = "Run the decoder for this module first (Step 3 box below), then send it."; return; }
    if (!confirm(`Send this decoded result to clients?\n\n${verdict}`)) return;
    const pub = await apiPost("/api/admin/publish-decode", { event_id: key, verdict: verdict, plan: plan });
    status.innerText = pub.ok ? "✅ Decoded result sent to clients and the release ledger updated." : "Could not send: " + errText(pub.data);
    if (pub.ok) loadRelLedger();
  }

  // ---- admin queue manager ----
  function eventState(ev, nowMs) {
    const rel = Date.parse(ev.release_utc);
    if (!ev.active) return { cls: "done", label: "INACTIVE" };
    if (nowMs < rel) return { cls: "up", label: "UPCOMING" };
    if (nowMs <= rel + 2 * 3600 * 1000) return { cls: "live", label: "LIVE WINDOW" };
    return { cls: "done", label: "EXPIRED" };
  }

  let liveWindowEvent = null;
  function updateLiveWindowBanner(events) {
    const banner = document.getElementById("liveWindowBanner");
    const text = document.getElementById("liveWindowText");
    if (!banner || !text) return;
    const now = Date.now() + serverOffset;
    liveWindowEvent = (events || []).filter(ev => ev.active).find(ev => {
      const release = Date.parse(ev.release_utc);
      return Number.isFinite(release) && now >= release - 5 * 60 * 1000 && now <= release + 2 * 60 * 60 * 1000;
    }) || null;
    banner.classList.toggle("hidden", !liveWindowEvent);
    if (liveWindowEvent) text.innerText =
      `${liveWindowEvent.title} — ${fmtTime(liveWindowEvent.release_utc)}. Confirm the print, then open the event tab's decoder.`;
  }

  function openLiveWindowDecoder() {
    if (!liveWindowEvent) return;
    let key = `${liveWindowEvent.currency}_${liveWindowEvent.module}`;
    if (key === "GBP_JOBS") key = "GBP_JOBS_V3";
    if (!MODS[key]) return;
    switchTab(key);
    const view = document.getElementById("view" + tabIdFor(key));
    if (view) view.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function loadQueue() {
    const body = document.getElementById("queueBody");
    if (!body) return;
    try {
      const res = await fetch("/api/next-events?all=1", { cache: "no-store" });
      if (!res.ok) throw new Error("bad response");
      const data = await res.json();
      serverOffset = Date.parse(data.server_time) - Date.now();
      const now = Date.now() + serverOffset;
      updateLiveWindowBanner(data.events || []);
      if (!data.events.length) {
        body.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">Nothing queued. Clients will see "no upcoming event" until you publish one.</td></tr>`;
        return;
      }
      body.innerHTML = data.events.map(ev => {
        const st = eventState(ev, now);
        return `<tr><td><strong>${esc(FLAG[ev.currency] || "")} ${esc(ev.title)}</strong><br><span style="color:var(--muted); font-size:0.75rem;">${esc(ev.event_id)}</span></td>
          <td>${esc(fmtTime(ev.release_utc))}</td><td>${esc(ev.release_utc)}</td>
          <td><span class="pill ${st.cls}">${st.label}</span> <span class="pill ${ev.released ? "live" : "up"}">${ev.released ? "PROJECTION LIVE" : "COUNTDOWN ONLY"}</span></td>
          <td><button class="btn-outline" onclick="removeEvent('${esc(ev.event_id)}')">Remove</button></td></tr>`;
      }).join("");
    } catch (e) {
      body.innerHTML = `<tr><td colspan="5" style="color:var(--red);">Could not load the queue. Tap Refresh to try again.</td></tr>`;
    }
  }

  async function removeEvent(id) {
    if (!confirm(`Remove ${id} from the client queue?`)) return;
    try {
      const res = await fetch("/api/admin/publish-event/" + encodeURIComponent(id), { method: "DELETE" });
      if (!res.ok) { const d = await res.json().catch(() => ({})); alert(errText(d)); return; }
    } catch (e) { alert("Could not remove the event. Check your connection."); return; }
    loadQueue();
  }

  // ---- client view: next upcoming event(s) only ----
  let serverOffset = 0;
  let lastQueueSig = "";
  let clientQueueLoaded = false;
  let clientTimer = null;
  let queueTimer = null;
  let tickTimer = null;
  let refetching = false;
  let lastRefetch = 0;

  function fmtCountdown(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    const p = n => String(n).padStart(2, "0");
    return `${p(Math.floor(s / 86400))}d ${p(Math.floor((s % 86400) / 3600))}h ${p(Math.floor((s % 3600) / 60))}m ${p(s % 60)}s`;
  }

  function tickCountdowns() {
    const now = Date.now() + serverOffset;
    document.querySelectorAll(".countdown").forEach(el => {
      const rel = Date.parse(el.dataset.release);
      if (isNaN(rel)) return;
      if (now < rel) {
        el.innerText = "⏳ Releases in: " + fmtCountdown(rel - now);
        el.classList.remove("live");
      } else if (now <= rel + 2 * 3600 * 1000) {
        el.innerText = "🔴 LIVE RELEASE WINDOW — USE DECODER BELOW";
        el.classList.add("live");
      } else if (!refetching && Date.now() - lastRefetch > 15000) {
        refetching = true;
        lastRefetch = Date.now();
        loadClientQueue(true).finally(() => { refetching = false; });
      }
    });
    updateSpreadWarnings();
  }

  function updateReferralProfile(data) {
    referralProfile = {
      referral_code: data.referral_code || "",
      referral_link: data.referral_link || "",
      referral_credits: Number(data.referral_credits) || 0
    };
    document.getElementById("referralCreditCount").innerText = referralProfile.referral_credits;
  }

  function copyInviteLink() {
    if (!referralProfile.referral_link) {
      alert("Your invite link is still loading. Please try again in a moment.");
      return;
    }
    copyText(referralProfile.referral_link);
  }

  function updateSignalAlertButton() {
    const button = document.getElementById("signalAlertBtn");
    if (!button) return;
    const enabled = safeStorageGet("am_signal_alerts") === "1";
    button.innerText = enabled ? "🔔 Alert Me on Signal: On" : "🔔 Alert Me on Signal: Off";
    button.classList.toggle("active", enabled);
  }

  function playSignalChime() {
    try {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;
      if (!AudioContextClass) return;
      if (!signalAudioContext) signalAudioContext = new AudioContextClass();
      const context = signalAudioContext;
      const play = () => {
        const oscillator = context.createOscillator();
        const gain = context.createGain();
        oscillator.type = "sine";
        oscillator.frequency.setValueAtTime(880, context.currentTime);
        oscillator.frequency.setValueAtTime(1174.66, context.currentTime + 0.12);
        gain.gain.setValueAtTime(0.0001, context.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.12, context.currentTime + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, context.currentTime + 0.35);
        oscillator.connect(gain); gain.connect(context.destination);
        oscillator.start(); oscillator.stop(context.currentTime + 0.36);
      };
      if (context.state === "suspended") context.resume().then(play).catch(() => {});
      else play();
    } catch (err) {
      console.warn("Signal chime could not play.", err);
    }
  }

  function toggleSignalAlerts() {
    const enabled = safeStorageGet("am_signal_alerts") !== "1";
    safeStorageSet("am_signal_alerts", enabled ? "1" : "0");
    updateSignalAlertButton();
    if (enabled) playSignalChime();
  }

  function focusRequestedEvent() {
    if (!requestedEventId || focusedEventId === requestedEventId) return;
    const card = document.getElementById("event_" + requestedEventId);
    if (!card) return;
    card.classList.add("event-focus");
    card.scrollIntoView({ behavior: "smooth", block: "center" });
    focusedEventId = requestedEventId;
  }

  function metricFor(key, d) {
    const sign = d.score > 0 ? "+" : "";
    if (key === "USD_NFP") return `Edge: ${sign}${d.score}K`;
    if (key === "EUR_CPI" && d.surprise_delta !== undefined) return `Edge: ${d.surprise_delta >= 0 ? "+" : ""}${d.surprise_delta.toFixed(2)}%`;
    if (key === "USD_FOMC") return `Hawkish score: ${sign}${d.score} | Gate: ±${d.gate} | Reversal risk: ${d.reversal_risk}`;
    if (d.buffer !== undefined) return `Score: ${sign}${d.score} | Gate: ±${d.buffer}`;
    return `Score: ${sign}${d.score}`;
  }

  function decodedHtml(ev) {
    const d = ev.decoded;
    if (!d) return "";
    if (d.details) {
      return `<div class="decoder-box" style="margin-top:1.1rem; border-width:2px; text-align:left;">
        <div class="desk-badge" style="margin-bottom:0.2rem;">⚡ A&amp;M Research Desk — Post-Release Decode (Updated: ${esc(fmtTime(d.updated_at))})</div>
        ${cpiPlanHtml(d.details, false, ev.event_id)}</div>`;
    }
    return `<div class="decoder-box" style="margin-top:1.1rem; border-width:2px; text-align:left;">
      <div class="desk-badge" style="margin-bottom:0.6rem;">⚡ A&amp;M Research Desk — Post-Release Decode (Updated: ${esc(fmtTime(d.updated_at))})</div>
      <div style="color:var(--gold-bright); font-weight:800; margin-bottom:0.3rem;">${esc(d.verdict)}</div>
      <p style="font-size:0.88rem;">${esc(d.plan)}</p></div>`;
  }

  function teaserCardHtml(ev) {
    return `<div class="card event-card" id="event_${esc(ev.event_id)}" style="border-color:var(--gold); text-align:center;">
      <div class="dept-tag" style="margin-bottom:0.4rem;">Next Event</div>
      <h2 style="justify-content:center; font-size:1.25rem;">${esc(FLAG[ev.currency] || "")} ${esc(ev.title)} — Prediction</h2>
      <div class="countdown" data-release="${esc(ev.release_utc)}">⏳ Releases in: --d --h --m --s</div>
      ${spreadWarningHtml(ev)}
      <p style="font-size:0.88rem; color:var(--muted);">The A&amp;M Group Research Desk will publish its projection here before the release. This page updates automatically.</p>
      ${decodedHtml(ev)}
    </div>`;
  }

  function eventCardHtml(ev) {
    if (ev.locked) return lockedCardHtml(ev);
    if (!ev.released || !ev.result) return teaserCardHtml(ev);
    const key = `${ev.currency}_${ev.module}`;
    const m = MODS[key];
    const d = ev.result || {};
    const L = m ? m.labels : { up: "BULLISH", down: "BEARISH", flat: "NO-TRADE / LOW EDGE" };
    const up = d.bias === "HOTTER" || d.bias === "HAWKISH";
    const down = d.bias === "COOLER" || d.bias === "DOVISH";
    const tier = d.tier || (d.crowded ? "CROWDED CONSENSUS (BUY RUMOR / SELL FACT RISK)" : "");
    const idp = "cdec_" + ev.event_id;
    const decoder = decodedHtml(ev);
    const isV3 = key === "EUR_CPI" && d.proxy_rounded !== undefined;
    const bodyHtml = isV3 ? eurCpiLines(d) : `<p style="font-size:0.88rem; color:#d1d5db;">${esc(d.summary || "")}</p>`;
    return `<div class="card event-card" id="event_${esc(ev.event_id)}" style="border-color:var(--gold);">
      <div class="desk-badge" style="margin-bottom:0.9rem;">🏛️ A&amp;M Group Research Desk — Official Signal (Updated: ${esc(fmtTime(ev.updated_at))})</div>
      ${spreadWarningHtml(ev)}
      <h2><span>${esc(FLAG[ev.currency] || "")} ${esc(ev.title)} — Asset &amp; FX Spike Matrix</span> <span style="font-size:0.75rem; color:var(--gold);">${esc(tier)}</span></h2>
      <div class="verdict-box">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.4rem; margin-bottom:0.4rem;">
          <span class="signal-pill ${up ? "bull" : down ? "bear" : "neut"}">${esc(isV3 ? d.signal : (up ? L.up : down ? L.down : L.flat))}</span>
          <span style="font-weight:700;">${esc(metricFor(key, d))}</span>
        </div>
        <div class="conviction-track"><div class="conviction-fill" style="width:${Math.max(0, Math.min(100, Number(d.confidence) || Math.round(Math.abs(Number(d.score) || 0) * 25)))}%"></div></div>
        ${bodyHtml}
      </div>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Pair / Asset</th><th>Direction</th><th>Est. 15m Range</th><th>Execution Note</th></tr></thead>
        <tbody>${Array.isArray(d.pairs) ? pairRows(d.pairs, true) : ""}</tbody>
      </table></div>
      <p style="font-size:0.78rem; color:var(--muted); margin-top:0.55rem;"><em>MT5 Broker Audit (40 Mos): +139.5p won / -27.2p lost per month (+112.3 net pips/mo on #1 pair). Enter at T+1m candle close.</em></p>
      ${decoder}
    </div>`;
  }

  async function loadClientQueue(force) {
    const box = document.getElementById("clientQueueBody");
    try {
      const res = await fetch("/api/next-events", { cache: "no-store" });
      if (!res.ok) throw new Error("bad response");
      const data = await res.json();
      if (data.payments) payInfo = data.payments;
      updateReferralProfile(data);
      serverOffset = Date.parse(data.server_time) - Date.now();
      const sig = (data.events || []).map(e => e.event_id + "|" + e.updated_at + "|" + e.release_utc + "|" + e.released + "|" + (e.locked ? "L" : "U") + "|" + (e.decoded ? e.decoded.updated_at : "")).join(",");
      if (!force && sig === lastQueueSig) { tickCountdowns(); return; }
      if (clientQueueLoaded && sig !== lastQueueSig && safeStorageGet("am_signal_alerts") === "1") playSignalChime();
      lastQueueSig = sig;
      clientQueueLoaded = true;
      if (!data.events.length) {
        box.innerHTML = `<div class="card"><h2>No upcoming event scheduled</h2><p style="color:var(--muted); font-size:0.9rem;">The research desk has not scheduled the next release yet. This page checks again every minute.</p></div>`;
      } else {
        box.innerHTML = data.events.map(eventCardHtml).join("");
      }
      tickCountdowns();
      focusRequestedEvent();
    } catch (e) {
      lastQueueSig = "";
      box.innerHTML = `<div class="card"><h2>Could not load the next event</h2><p style="color:var(--muted); font-size:0.9rem; margin-bottom:0.75rem;">Check your connection and try again.</p><button class="btn-outline" onclick="loadClientQueue(true)">🔄 Retry</button></div>`;
    }
  }

  function setMode(mode) {
    viewMode = mode;
    document.body.classList.toggle("client-mode", mode === "client");
    const btn = document.getElementById("previewBtn");
    if (btn) btn.innerText = mode === "client" ? "🛠️ Back to Desk Mode" : "👁️ Preview Client View";
    clearInterval(clientTimer); clearInterval(queueTimer); clearInterval(tickTimer);
    if (mode === "client") {
      lastQueueSig = "";
      loadClientQueue(true);
      tickTimer = setInterval(tickCountdowns, 1000);
      clientTimer = setInterval(() => loadClientQueue(false), 60000);
    } else if (currentUser && currentUser.is_admin) {
      loadQueue();
      queueTimer = setInterval(loadQueue, 60000);
    }
  }

  // ---- Admin cheat sheet: release & data-entry schedule (EAT). Built only for the admin; never rendered for clients ----
  const SHEET_LINKS = {
    FF: ["Forex Factory", "https://www.forexfactory.com/calendar"],
    CLEV: ["Cleveland Fed", "https://www.clevelandfed.org/indicators-and-data/inflation-nowcasting"],
    ISM: ["ISM", "https://www.ismworld.org/supply-management-news-and-reports/reports/ism-report-on-business/"],
    NFIB: ["NFIB", "https://www.nfib.com/surveys/small-business-economic-trends/"],
    HB: ["Homebase", "https://joinhomebase.com/data/"],
    CME: ["CME FedWatch", "https://www.cmegroup.com/markets/interest-rates/cme-fedwatch-tool.html"],
    ONS: ["ONS", "https://www.ons.gov.uk/releasecalendar"],
    BRC: ["BRC", "https://brc.org.uk/"],
    REC: ["REC", "https://www.rec.uk.com/"],
    PMI: ["S&P Global PMI", "https://www.pmi.spglobal.com/"],
    ECB_RATE: ["Investing.com ECB Rate Monitor", "https://www.investing.com/central-banks/european-central-bank"],
    BOC_RATE: ["Investing.com BoC Rate Monitor", "https://www.investing.com/central-banks/bank-of-canada"],
    TV_DAX: ["TradingView DAX", "https://www.tradingview.com/symbols/XETR-DAX/"],
    TV_EURUSD: ["TradingView EUR/USD", "https://www.tradingview.com/symbols/EURUSD/"],
    CFIB: ["CFIB Business Barometer", "https://www.cfib-fcei.ca/en/research-economic-analysis/business-barometer"],
    STATCAN: ["Statistics Canada Retail Trade", "https://www150.statcan.gc.ca/n1/en/subjects/retail_and_wholesale_trade/retail_trade"],
    TV_WTI: ["TradingView WTI", "https://www.tradingview.com/symbols/NYMEX-CL1!/"],
    FINANCIALJUICE: ["FinancialJuice OPEC+ / PBoC", "https://www.financialjuice.com/"],
    ASX_RBA: ["ASX RBA Rate Tracker", "https://www.asx.com.au/markets/trade-our-derivatives-market/futures-market/rba-rate-tracker"],
    MI: ["Melbourne Institute Inflation Gauge", "https://melbourneinstitute.unimelb.edu.au/publications/macroeconomics/inflation-gauge"],
    ANZ_JOBS: ["ANZ-Indeed Job Ads", "https://www.anz.com.au/markets-research/economics/economic-indicators/anz-indeed-job-ads/"],
    CBA_SPENDING: ["CBA Household Spending", "https://www.commbank.com.au/articles/newsroom.html"],
    TV_IRON: ["TradingView Iron Ore", "https://www.tradingview.com/symbols/SGX-FEF1!/"]
  };
  const SHEET = [
    { key: "USD_NFP", cur: "USD", main: "First Friday of the month, 16:30 EAT", rows: [
      ["ISM Services Employment [22%]", "3rd business day, 18:00", "ISM"],
      ["Initial Claims 12th-week Δ [16%]", "Every Thursday, 16:30", "FF"],
      ["Continuing Claims 12th-week Δ [12%]", "Every Thursday, 16:30", "FF"],
      ["ADP Employment [14%]", "Wednesday before NFP, 16:15", "FF"],
      ["Homebase Hours % Δ [12%]", "Live data page, check the day before NFP", "HB"],
      ["Conf. Board Labor Differential [8%]", "Last Tuesday of the month, 18:00", "FF"],
      ["ISM Manufacturing Employment [8%]", "1st business day, 18:00", "ISM"],
      ["NFIB Hiring Plans [8%]", "2nd Tuesday of the month, 14:00", "NFIB"],
      ["Prior-month Govt Education Swing", "From the previous NFP report", "FF"]
    ] },
    { key: "USD_CPI", cur: "USD", main: "Mid-month (~10th–15th), 16:30 EAT", rows: [
      ["Cleveland Fed Nowcast MoM [25%]", "Updated daily", "CLEV"],
      ["WTI Oil / Gas Monthly % Δ [18%]", "Daily, use ⚡ Auto-Fetch", null],
      ["ISM Services Prices Paid [15%]", "3rd business day, 18:00", "ISM"],
      ["ISM Manufacturing Prices Paid [12%]", "1st business day, 18:00", "ISM"],
      ["Core PPI MoM Surprise [10%]", "PPI day (around CPI), 16:30", "FF"],
      ["Manheim Used Cars % Δ [8%]", "Monthly, early and mid-month", "FF"],
      ["Market Rent Index MoM [7%]", "Monthly, first week", null],
      ["NFIB Small Biz Price Plans [5%]", "2nd Tuesday of the month, 14:00", "NFIB"]
    ] },
    { key: "USD_PPI", cur: "USD", main: "Around CPI week, 16:30 EAT", rows: [
      ["ISM Services Prices Paid [22%]", "3rd business day, 18:00", "ISM"],
      ["ISM Manufacturing Prices Paid [18%]", "1st business day, 18:00", "ISM"],
      ["WTI Oil / Gas Monthly % Δ [18%]", "Daily, use ⚡ Auto-Fetch", null],
      ["Regional Fed Prices Paid, Empire / Philly [14%]", "Empire ~15th, Philly 3rd Thursday, 16:30", "FF"],
      ["Freight Rate % Δ [8%]", "Weekly", null],
      ["Agri & Metals % Δ [8%]", "Daily market data", null],
      ["NFIB Small Biz Price Plans [7%]", "2nd Tuesday of the month, 14:00", "NFIB"],
      ["Import Price Surprise [5%]", "Around CPI week, 16:30", "FF"]
    ] },
    { key: "USD_FOMC", cur: "USD", main: "Decision 22:00 EAT, Chair presser 22:30 EAT", rows: [
      ["US 2-Year Yield 5-day change [40%]", "Live market data", null],
      ["Recent Core CPI Surprise [35%]", "CPI day, 16:30", "FF"],
      ["Recent NFP Edge [25%]", "First Friday, 16:30", "FF"],
      ["FedWatch probability of expected move (priced-in check)", "Live, check before the statement", "CME"]
    ] },
    { key: "GBP_CPI", cur: "GBP", main: "Wednesday, 10:00 EAT (ONS)", rows: [
      ["UK Services PMI Prices Charged [30%]", "Flash ~3rd/4th week 12:30; final 3rd business day 12:30", "PMI"],
      ["BRC Shop Price Index [25%]", "First Tuesday of the month, 03:01", "BRC"],
      ["UK Input PPI MoM [20%]", "ONS PPI release, around CPI day", "ONS"],
      ["Kantar Grocery Inflation [10%]", "Every ~4 weeks, Tuesday morning", null],
      ["UK Gas / Petrol % Δ [8%]", "Daily, use ⚡ Auto-Fetch", null],
      ["REC Starting Salaries [7%]", "~8th–10th of the month, 03:01", "REC"],
      ["Ofgem cap reset (April / October) checkbox", "Check the Ofgem date", "ONS"]
    ] },
    { key: "GBP_JOBS", cur: "GBP", main: "Tuesday, 10:00 EAT (ONS Labour Market)", rows: [
      ["BoE DMP Wage Expectations [20%]", "Early month (around the first Thursday)", "FF"],
      ["REC Permanent Placements [25%]", "~8th–10th of the month, 03:01", "REC"],
      ["UK PMI Employment [20%]", "Flash ~3rd/4th week 12:30; final 3rd business day 12:30", "PMI"],
      ["REC Starting Salaries [15%]", "~8th–10th of the month, 03:01", "REC"],
      ["HMRC PAYE Payrolls Change [12%]", "Released with ONS Labour Market, Tuesday 10:00", "ONS"],
      ["Adzuna Job Ads % Δ [8%]", "Monthly, first week", null]
    ] },
    { key: "EUR_CPI", cur: "EUR", main: "Eurostat flash, around month-end, 13:00 EAT", rows: [
      ["Germany HICP: NRW, Bavaria, Baden-Württemberg, Hesse [27.8%]", "Morning of the Eurostat flash (state offices, then Destatis)", "FF"],
      ["France HICP flash [20.3%]", "Same morning, about 10:45", "FF"],
      ["Italy HICP flash [16.8%]", "Same morning, check the calendar for the time", "FF"],
      ["Spain HICP flash [11.1%]", "Same morning, about 11:00", "FF"],
      ["Netherlands HICP [5.7%], optional", "Same morning if published, else leave blank", "FF"],
      ["Belgium HICP [3.8%], optional", "Same morning if published, else leave blank", "FF"],
      ["HCOB Flash Services Output Prices, this and previous month (lead ±0.05%)", "Flash PMI ~3rd/4th week 12:00", "PMI"],
      ["TTF Gas / Brent monthly % Δ (lead ±0.05%)", "Daily, use ⚡ Auto-Fetch", null]
    ] },
    { key: "EUR_PMI", cur: "EUR", main: "HCOB Flash, 12:00 EAT (Germany 11:30, France 11:15)", rows: [
      ["German Flash PMI [40%]", "Flash day ~3rd/4th week, 11:30", "PMI"],
      ["French Flash PMI [25%]", "Flash day, 11:15", "PMI"],
      ["ZEW Economic Sentiment / Sentix change [20%]", "ZEW 2nd/3rd Tuesday 13:00; Sentix first Monday 12:30", "FF"],
      ["Eurozone New Orders Sub-Index [15%]", "With the full HCOB release, 12:00", "PMI"]
    ] },
    { key: "USD_PCE", cur: "USD", main: "BEA PCE release, usually last week of month, 16:30 EAT (winter)", rows: [
      ["Cleveland Fed PCE nowcast [50%]", "Updated daily before PCE", "CLEV"],
      ["PCE consensus", "BEA release calendar, 16:30", "FF"],
      ["CPI Supercore delta [30%]", "CPI day, 16:30", "FF"],
      ["PPI Services surprise [20%]", "PPI day, 16:30", "FF"]
    ] },
    { key: "USD_ISM_SRV", cur: "USD", main: "ISM Services, usually 3rd business day, 18:00 EAT (winter)", rows: [
      ["S&P Flash Services surprise [50%]", "Flash release, usually mid-month, ~16:45 EAT (winter)", "PMI"],
      ["ADP surprise [30%]", "Wednesday before NFP, ~16:15 EAT (winter)", "FF"],
      ["ISM Manufacturing New Orders surprise [20%]", "ISM Manufacturing release, ~18:00 EAT (winter)", "ISM"]
    ] },
    { key: "EUR_ECB", cur: "EUR", main: "ECB scheduled dates: decision 16:15, press conference 16:45 EAT (CET)", rows: [
      ["OIS unpriced rate move [35%]", "Check live before decision", "ECB_RATE"],
      ["Eurozone headline HICP surprise [30%]", "Eurostat flash, usually 13:00 EAT", "FF"],
      ["Eurozone core CPI surprise [20%]", "Eurostat flash, usually 13:00 EAT", "FF"],
      ["Eurozone composite PMI surprise [15%]", "HCOB flash, usually 12:00 EAT", "PMI"]
    ] },
    { key: "EUR_DE_CPI", cur: "EUR", main: "German state CPI release morning, typically 11:00–13:00 EAT (CET)", rows: [
      ["NRW CPI surprise [40%]", "State release morning, before Destatis preliminary CPI", "FF"],
      ["Bavaria CPI surprise [25%]", "State release morning, before Destatis preliminary CPI", "FF"],
      ["Baden-Württemberg CPI surprise [20%]", "State release morning, before Destatis preliminary CPI", "FF"],
      ["Hesse / Saxony CPI surprise [15%]", "State release morning, before Destatis preliminary CPI", "FF"]
    ] },
    { key: "EUR_ZEW", cur: "EUR", main: "Second / third Tuesday, 13:00 EAT", rows: [
      ["DAX 40 15-trading-day change [45%]", "Auto-Fetch daily; release 13:00 EAT", "TV_DAX"],
      ["Sentix MoM change [35%]", "First Monday, usually 12:30 EAT", "FF"],
      ["EUR/USD 22-trading-day change [20%]", "Auto-Fetch daily before 13:00 EAT", "TV_EURUSD"]
    ] },
    { key: "CAD_BOC", cur: "CAD", main: "BoC scheduled policy dates: decision typically 17:45 EAT (winter)", rows: [
      ["OIS unpriced rate move [45%]", "Check live before 17:45 EAT decision", "BOC_RATE"],
      ["CAD Trim / Median CPI surprise [30%]", "Monthly CPI, typically 16:30 EAT (winter)", "FF"],
      ["Canadian unemployment surprise [25%]", "Monthly Labour Force Survey, typically 16:30 EAT (winter)", "FF"]
    ] },
    { key: "CAD_CPI", cur: "CAD", main: "Statistics Canada CPI, typically 16:30 EAT (winter; 15:30 during US daylight time)", rows: [
      ["Ivey Prices normalized surprise [40%]", "Ivey PMI release, usually first business week", "FF"],
      ["CFIB Price Plans [35%]", "Monthly Business Barometer", "CFIB"],
      ["US Core CPI spillover [25%]", "US CPI release, typically 16:30 EAT (winter)", "FF"]
    ] },
    { key: "CAD_JOBS", cur: "CAD", main: "Statistics Canada Labour Force Survey, typically 16:30 EAT (winter)", rows: [
      ["Ivey Employment normalized surprise [40%]", "Ivey PMI release, usually first business week", "FF"],
      ["CFIB Hiring [35%]", "Monthly Business Barometer", "CFIB"],
      ["US Claims normalized surprise [25%]", "Initial claims, Thursdays 16:30 EAT (winter)", "FF"]
    ] },
    { key: "CAD_RETAIL", cur: "CAD", main: "Statistics Canada Retail Trade, typically 16:30 EAT (winter)", rows: [
      ["StatCan flash vs consensus [45%]", "Advance estimate / flash release", "STATCAN"],
      ["Card Spending MoM [40%]", "Update with advance estimates", "STATCAN"],
      ["CAD wage-growth surprise [15%]", "Monthly Labour Force Survey, typically 16:30 EAT (winter)", "FF"]
    ] },
    { key: "CAD_OIL", cur: "CAD", main: "Weekly inventory / scheduled OPEC+ headlines", rows: [
      ["API inventory normalized surprise [45%]", "Tuesday, ~00:30 EAT Wednesday (winter)", "FINANCIALJUICE"],
      ["OPEC+ bias [35%]", "Monitor verified delegate headlines; no fixed release time", "FINANCIALJUICE"],
      ["WTI 5-day change / 3% [20%]", "Auto-Fetch daily", "TV_WTI"]
    ] },
    { key: "AUD_RBA", cur: "AUD", main: "RBA scheduled dates: decision usually 06:30–07:30 EAT", rows: [
      ["ASX unpriced rate move [45%]", "Check RBA Rate Tracker before decision", "ASX_RBA"],
      ["AUD trimmed CPI surprise [35%]", "Quarterly CPI, usually 03:30–04:30 EAT", "FF"],
      ["Australian unemployment surprise [20%]", "Monthly Labour Force Survey, usually 03:30–04:30 EAT", "FF"]
    ] },
    { key: "AUD_CPI", cur: "AUD", main: "Monthly CPI indicator / quarterly CPI release, usually 03:30–04:30 EAT", rows: [
      ["Melbourne Institute Inflation Gauge [55%]", "Monthly publication, check release calendar", "MI"],
      ["NAB Purchase Costs [45%]", "Monthly business survey", "FF"]
    ] },
    { key: "AUD_JOBS", cur: "AUD", main: "ABS Labour Force release, typically 03:30–04:30 EAT", rows: [
      ["NAB Employment [40%]", "Monthly business survey", "FF"],
      ["ANZ-Indeed Job Ads [35%]", "Monthly publication", "ANZ_JOBS"],
      ["Judo PMI Jobs [25%]", "Flash release, usually mid-month", "PMI"]
    ] },
    { key: "AUD_RETAIL", cur: "AUD", main: "ABS Retail Trade, typically 03:30–04:30 EAT", rows: [
      ["CBA Household Spending [55%]", "Monthly Household Spending Insights", "CBA_SPENDING"],
      ["NAB Retail [25%]", "Monthly business survey", "FF"],
      ["Westpac Sentiment [20%]", "Monthly survey release", "FF"]
    ] },
    { key: "AUD_CHINA_PMI", cur: "AUD", main: "China NBS PMI: monthly near month-end / first day, ~04:30–05:00 EAT", rows: [
      ["NBS PMI normalized surprise [45%]", "Monthly release; confirm exact date/time", "FF"],
      ["Iron Ore 5-day change / 3% [35%]", "Auto-Fetch daily", "TV_IRON"],
      ["PBoC Fixing bias [20%]", "Daily fixing, around 04:15 EAT", "FINANCIALJUICE"]
    ] }
  ];

  function sheetFilter(cur) {
    document.querySelectorAll(".sheet-chip").forEach(c => c.classList.toggle("active", c.dataset.cur === cur));
    document.querySelectorAll(".sh-row").forEach(r => r.classList.toggle("hidden", cur !== "ALL" && r.dataset.cur !== cur));
  }

  function sheetHtml() {
    const link = k => k ? `<a href="${SHEET_LINKS[k][1]}" target="_blank" rel="noopener noreferrer" style="color:var(--gold-bright);">${esc(SHEET_LINKS[k][0])} ↗</a>` : `<span style="color:var(--muted);">—</span>`;
    const body = SHEET.map(s => {
      const head = `<tr class="sh-row" data-cur="${s.cur}"><td colspan="3" style="background:#04140f; color:var(--gold-bright); font-weight:800;">${FLAG[s.cur]} ${s.key} <span style="color:var(--muted); font-weight:600;">— ${esc(s.main)}</span></td></tr>`;
      const rows = s.rows.map(r => `<tr class="sh-row" data-cur="${s.cur}"><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td>${link(r[2])}</td></tr>`).join("");
      return head + rows;
    }).join("");
    const chips = ["ALL", "USD", "GBP", "EUR", "CAD", "AUD"].map(c =>
      `<button class="cur-chip sheet-chip${c === "ALL" ? " active" : ""}" data-cur="${c}" onclick="sheetFilter('${c}')">${FILTER_LABEL[c]}</button>`).join("");
    return `<details class="card desk-only" id="sheetCard" style="border-color: var(--gold);">
      <summary style="cursor:pointer; font-weight:800; color:var(--gold-bright);">📅 Master Red-Folder Release &amp; Data-Entry Schedule (EAT)</summary>
      <div class="cur-filter" style="margin-top:0.9rem;">${chips}</div>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Proxy Input [weight]</th><th>Release (EAT)</th><th>Link</th></tr></thead>
        <tbody>${body}</tbody>
      </table></div>
      <p style="font-size:0.78rem; color:var(--muted); margin-top:0.75rem;">Typical timings, shown on winter clocks (US EST, UK GMT, EU CET). Subtract 1 hour while that region is on daylight time. Always confirm exact dates on Forex Factory.</p>
    </details>`;
  }


  // ==========================================================================
  // EUR CPI Post-Release Decoder v2 (admin form + client plan card) and the admin ledger / calibration panel
  // ==========================================================================
  const UNVERIFIED_BADGE = "⚠️ Unverified Edge — Log live trades to validate thresholds before scaling size.";
  const PAIR_LIST = ["EUR/USD", "EUR/GBP", "EUR/JPY"];
  const PAIR_CODE = { "EUR/USD": "EURUSD", "EUR/GBP": "EURGBP", "EUR/JPY": "EURJPY" };
  const fmtS = v => (v === null || v === undefined) ? "n/a" : ((v >= 0 ? "+" : "") + Number(v).toFixed(2));

  function cpiDecoderV2Html() {
    const chk = (id, label) => `<div class="check-row"><input type="checkbox" id="cd2_${id}" /><label for="cd2_${id}" style="margin:0; color:var(--text); cursor:pointer;">${label}</label></div>`;
    const num = (id, label, val, step) => `<div><label>${label}</label><input type="number" id="cd2_${id}" value="${val}" step="${step}" /></div>`;
    return `<div class="form-grid">
        <div><label>Pre-Release Proxy v3 Signal (auto-filled from the calculator above)</label>
          <select id="cd2_proxy"><option value="STRONG BUY EUR">STRONG BUY EUR</option><option value="STRONG SELL EUR">STRONG SELL EUR</option><option value="DO NOT TRADE" selected>DO NOT TRADE</option></select></div>
        ${num("balance", "Account Balance ($) — for your lot sizes only, never shown to clients", 10000, 100)}
        ${num("hf", "Headline Forecast (%)", 2.1, 0.1)}${num("ha", "Headline Actual (%)", 2.2, 0.1)}
        ${num("cf", "Core Forecast (%)", 2.3, 0.1)}${num("ca", "Core Actual (%)", 2.5, 0.1)}
        <div><label>Services HICP Benchmark Type</label>
          <select id="cd2_sbasis"><option value="FORECAST">Actual vs Forecast</option><option value="PRIOR">Actual vs Prior</option><option value="NONE">Not available (ignore services)</option></select></div>
        ${num("sb", "Services Benchmark (%)", 3.9, 0.1)}${num("sa", "Services Actual (%)", 4.1, 0.1)}
        ${num("spike", "EUR/USD 1-min check: 11:01 close minus 10:59 close (pips)", 0, 0.1)}
        ${chk("reclaim", "11:01 candle has reclaimed (or broken back through) the 10:59 CET price")}
        ${chk("uk", "UK High-Impact News Today (skips EUR/GBP)")}
        ${chk("risk", "Risk-Off Equity Drop (DAX below -0.5%) (skips EUR/JPY buys)")}
      </div>
      <button class="btn-outline" style="width:100%; margin-top:0.85rem;" onclick="runCpiDecode()">Decode Actual Print &amp; Get Trade Plan (Decoder v2)</button>
      <div id="cd2_out" class="hidden"></div>`;
  }

  function gatherCpiInputs() {
    const v = id => Number(document.getElementById("cd2_" + id).value);
    return {
      proxy_signal: document.getElementById("cd2_proxy").value,
      account_balance: v("balance"),
      headline_forecast: v("hf"), headline_actual: v("ha"),
      core_forecast: v("cf"), core_actual: v("ca"),
      services_basis: document.getElementById("cd2_sbasis").value,
      services_benchmark: v("sb"), services_actual: v("sa"),
      spike_1m_pips: v("spike"),
      reclaimed: document.getElementById("cd2_reclaim").checked,
      uk_news: document.getElementById("cd2_uk").checked,
      risk_off: document.getElementById("cd2_risk").checked
    };
  }

  function cpiPlanHtml(d, admin, eid) {
    const cls = d.direction === "BUY" ? "bull" : d.direction === "SELL" ? "bear" : "neut";
    const surp = `Surprises: Headline ${fmtS(d.h_surp)}% | Core ${fmtS(d.c_surp)}% | Services ${fmtS(d.s_surp)}%`;
    const tradable = PAIR_LIST.filter(p => d.pairs && d.pairs[p] && d.pairs[p].status === "TRADE");
    const calc = (!admin && tradable.length) ? `<div style="margin:0.7rem 0;"><label>Your account balance ($) — lot sizes at ${esc(d.risk_pct)}% risk (calculated on your device, never stored)</label>
        <input type="number" id="cc_bal_${eid}" placeholder="e.g. 5000" oninput="clientLots('${eid}')" /></div>` : "";
    const rows = PAIR_LIST.filter(p => d.pairs && d.pairs[p]).map(p => {
      const pl = d.pairs[p];
      const lot = admin ? (pl.lot !== undefined ? `<div style="color:var(--gold-bright); font-weight:700; margin-top:0.25rem;">Your lot size at ${esc(d.risk_pct)}% risk: ${Number(pl.lot).toFixed(2)}</div>` : "")
        : (pl.status === "TRADE" ? `<div class="cpi-lot" id="lot_${eid}_${PAIR_CODE[p]}" data-stop="${pl.stop}" data-pip="${pl.pip_value}" style="color:var(--gold-bright); font-weight:700; margin-top:0.25rem;"></div>` : "");
      return `<div style="border-top:1px solid var(--border); padding:0.6rem 0;"><span class="pill ${pl.status === "TRADE" ? "up" : "done"}">${pl.status}</span> <span style="font-size:0.88rem;">${esc(pl.text)}</span>${lot}</div>`;
    }).join("");
    return `<div data-risk="${esc(d.risk_pct)}" id="cpiplan_${eid}">
      <div class="verdict-box" style="margin-top:0.9rem;">
        <span class="big-score ${cls}">${esc(d.label)}</span>
        <p style="font-size:0.88rem; color:#d1d5db; margin-top:0.5rem;">${esc(d.summary)}</p>
        ${d.close_note ? `<p style="font-size:0.88rem; color:var(--red); font-weight:700; margin-top:0.4rem;">${esc(d.close_note)}</p>` : ""}
        <p style="font-size:0.78rem; color:var(--muted); margin-top:0.4rem;">${esc(surp)}${admin ? esc(` | ECB score: ${fmtS(d.ecb_score)} (min ${d.min_threshold})`) : ""}</p>
      </div>
      ${calc}${rows}
      <p style="font-size:0.75rem; color:var(--muted); margin-top:0.6rem;">${UNVERIFIED_BADGE}</p>
    </div>`;
  }

  function clientLots(eid) {
    const bal = Number(document.getElementById("cc_bal_" + eid).value);
    const risk = Number(document.getElementById("cpiplan_" + eid).dataset.risk);
    document.querySelectorAll("#cpiplan_" + eid + " .cpi-lot").forEach(el => {
      if (!(bal > 0)) { el.innerText = ""; return; }
      const lot = Math.floor(((bal * risk / 100) / (Number(el.dataset.stop) * Number(el.dataset.pip))) * 100) / 100;
      el.innerText = `Lot size at ${risk}% risk: ${lot.toFixed(2)}`;
    });
  }

  let cpiOutcome = null;
  async function runCpiDecode() {
    if (!(currentUser && currentUser.is_admin)) return;
    const out = document.getElementById("cd2_out");
    out.classList.remove("hidden");
    out.innerHTML = `<p style="color:var(--muted); margin-top:0.8rem;">Decoding...</p>`;
    const { ok, data } = await apiPost("/api/admin/cpi-decode", gatherCpiInputs());
    if (!ok) { out.innerHTML = `<p style="color:var(--red); margin-top:0.8rem;">${esc(errText(data))}</p>`; return; }
    cpiOutcome = null;
    out.innerHTML = cpiPlanHtml(data, true, "admin") + cpiLogBarHtml(data);
  }

  // ---- admin-only quick-log bar (only ever built inside the admin decoder) ----
  function cpiLogBarHtml(d) {
    if (!(currentUser && currentUser.is_admin)) return "";
    const btn = (o, label) => `<button class="btn-outline cpi-out-btn" data-out="${o}" onclick="pickCpiOutcome('${o}')">${label}</button>`;
    return `<div class="desk-only" id="cd2_log" style="margin-top:1rem; padding:0.8rem; border:1px dashed var(--gold); border-radius:8px;">
      <label style="color:var(--gold-bright);">📒 Admin Quick-Log (saved to the ledger)</label>
      <div class="form-grid" style="margin-bottom:0.6rem;">
        <div><label>Pair</label><select id="cd2_lpair">${PAIR_LIST.map(p => `<option>${p}</option>`).join("")}</select></div>
        <div><label>Actual Net Pips (e.g. +21.6 or -12.0; leave blank to use the planned result)</label><input type="number" id="cd2_lpips" step="0.1" /></div>
      </div>
      <div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-bottom:0.6rem;">
        ${btn("WIN", "✅ WIN (+1.8R)")}${btn("LOSS", "❌ LOSS (-1.0R)")}${btn("TIME_EXIT", "⏱️ TIME EXIT (Flat/Partial)")}${btn("SKIPPED", "⏭️ SKIPPED")}
      </div>
      <button class="btn" style="width:100%;" onclick="saveCpiLog()">💾 Save to Database</button>
      <p id="cd2_logmsg" style="font-size:0.8rem; margin-top:0.4rem; color:var(--gold);"></p>
    </div>`;
  }

  function pickCpiOutcome(o) {
    cpiOutcome = o;
    document.querySelectorAll(".cpi-out-btn").forEach(b => { b.style.borderColor = b.dataset.out === o ? "var(--gold-bright)" : ""; b.style.color = b.dataset.out === o ? "var(--gold-bright)" : ""; });
  }

  async function saveCpiLog() {
    if (!(currentUser && currentUser.is_admin)) return;
    const msg = document.getElementById("cd2_logmsg");
    if (!cpiOutcome) { msg.innerText = "Pick an outcome first."; return; }
    const pipsRaw = document.getElementById("cd2_lpips").value;
    const rel = document.getElementById("rel_EUR_CPI") ? document.getElementById("rel_EUR_CPI").value : "";
    const body = { pair: document.getElementById("cd2_lpair").value, outcome: cpiOutcome, inputs: gatherCpiInputs() };
    if (String(pipsRaw).trim() !== "") body.net_pips = Number(pipsRaw);
    if (rel && !isNaN(new Date(rel).getTime())) body.release_utc = new Date(rel).toISOString().slice(0, 19) + "Z";
    const { ok, data } = await apiPost("/api/admin/cpi-ledger/log", body);
    msg.innerText = ok ? `✅ Saved ${body.pair}: ${data.outcome}${data.r_multiple !== null ? " (" + data.r_multiple + "R)" : ""}` : "Could not save: " + errText(data);
    if (ok) loadCalibration();
  }

  async function publishCpiDecode() {
    const status = document.getElementById("pubst_EUR_CPI");
    if (!confirm("Send the Decoder v2 result to clients and add this release to the ledger?")) return;
    const { ok, data } = await apiPost("/api/admin/publish-cpi-decode", { event_id: "EUR_CPI", inputs: gatherCpiInputs() });
    status.innerText = ok ? `✅ Sent to clients: ${data.label}. Release added to the ledgers.` : "Could not send: " + errText(data);
    if (ok) { loadCalibration(); loadRelLedger(); }
  }

  // ---- admin calibration & reality-check dashboard ----
  function calibrationHtml() {
    const cfgIn = (id, label, step) => `<div><label>${label}</label><input type="number" id="cfg_${id}" step="${step}" /></div>`;
    return `<details class="card desk-only" id="calCard" style="border-color: var(--gold);" ontoggle="if (this.open) loadCalibration()">
      <summary style="cursor:pointer; font-weight:800; color:var(--gold-bright);">📊 CPI Decoder Empirical Validation (Admin Only)</summary>
      <div style="overflow-x:auto; margin-top:0.9rem;"><table>
        <thead><tr><th>Signal Type</th><th>Sample (N)</th><th>Win Rate</th><th>Net Pips</th><th>Avg R</th></tr></thead>
        <tbody id="calStats"><tr><td colspan="5" style="color:var(--muted);">Loading...</td></tr></tbody>
      </table></div>
      <div id="calWarn"></div>
      <p id="calTotals" style="font-size:0.8rem; color:var(--muted); margin:0.6rem 0;"></p>
      <h2 style="margin-top:1rem;"><span>🎚️ Live Threshold Sandbox</span></h2>
      <div class="form-grid">
        ${cfgIn("deadzoneThreshold", "Deadzone Threshold", 0.01)}${cfgIn("standardThreshold", "Standard Threshold", 0.01)}${cfgIn("coldEntryThreshold", "Cold-Entry Threshold", 0.01)}
        ${cfgIn("w_services", "Weight: Services", 0.05)}${cfgIn("w_core", "Weight: Core", 0.05)}${cfgIn("w_headline", "Weight: Headline", 0.05)}
        ${cfgIn("pip_EURUSD", "Pip value per lot: EUR/USD ($)", 0.1)}${cfgIn("pip_EURGBP", "Pip value per lot: EUR/GBP ($)", 0.1)}${cfgIn("pip_EURJPY", "Pip value per lot: EUR/JPY ($)", 0.1)}
      </div>
      <p style="font-size:0.78rem; color:var(--muted); margin-top:0.5rem;">Weights must add up to 1.00. Saved values apply to every future decode and are stamped on each ledger row. Pip values only hold near current exchange rates.</p>
      <div style="display:flex; gap:0.6rem; flex-wrap:wrap; margin-top:0.6rem;">
        <button class="btn" onclick="saveCpiConfig()">💾 Save Calibration</button>
        <a class="btn-outline" href="/api/admin/cpi-ledger.csv" style="text-decoration:none; display:inline-block; padding:0.55rem 1rem; border-radius:6px;">⬇️ Export CSV</a>
        <button class="btn-outline" onclick="loadCalibration()">🔄 Refresh</button>
      </div>
      <p id="cfgMsg" style="font-size:0.8rem; margin-top:0.4rem; color:var(--gold);"></p>
      <h2 style="margin-top:1rem;"><span>📒 Release Ledger (every decoded release)</span></h2>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Date</th><th>Pair</th><th>Signal</th><th>Outcome</th><th>Net Pips</th><th>R</th><th>Update</th></tr></thead>
        <tbody id="calLedger"></tbody>
      </table></div>
    </details>`;
  }

  async function loadCalibration() {
    const statsBody = document.getElementById("calStats");
    if (!statsBody) return;
    try {
      const [lres, cres] = await Promise.all([fetch("/api/admin/cpi-ledger", { cache: "no-store" }), fetch("/api/admin/cpi-config", { cache: "no-store" })]);
      if (!lres.ok || !cres.ok) throw new Error("bad response");
      const led = await lres.json();
      const cfg = (await cres.json()).config;
      const bc = led.stats.by_class;
      statsBody.innerHTML = ["CLEAN BEAT", "CLEAN MISS", "CONFIRMED TRAP"].map(k => {
        const r = bc[k];
        return `<tr style="${r.warning ? "background:#3b0d0d;" : ""}"><td><strong>${k}</strong></td><td>${r.n}</td><td>${r.win_rate === null ? "—" : r.win_rate + "%"}</td><td>${r.net_pips}</td><td>${r.avg_r === null ? "—" : r.avg_r}</td></tr>`;
      }).join("");
      document.getElementById("calWarn").innerHTML = bc["CONFIRMED TRAP"].warning
        ? `<p style="color:#fff; background:#7f1d1d; border:1px solid var(--red); border-radius:6px; padding:0.6rem; margin-top:0.6rem; font-weight:700;">⚠️ Trap assumption failing — consider switching divergence rule to STAND ASIDE.</p>` : "";
      const st = led.stats;
      document.getElementById("calTotals").innerText = `Releases decoded: ${st.releases} | Awaiting your outcome: ${st.pending} | Skipped: ${st.skipped} | No signal: ${st.no_signal} | Rows stored: ${led.total_rows}`;
      document.getElementById("cfg_deadzoneThreshold").value = cfg.deadzoneThreshold;
      document.getElementById("cfg_standardThreshold").value = cfg.standardThreshold;
      document.getElementById("cfg_coldEntryThreshold").value = cfg.coldEntryThreshold;
      document.getElementById("cfg_w_services").value = cfg.weights.services;
      document.getElementById("cfg_w_core").value = cfg.weights.core;
      document.getElementById("cfg_w_headline").value = cfg.weights.headline;
      Object.keys(cfg.pairs).forEach(c => { document.getElementById("cfg_pip_" + c).value = cfg.pairs[c].pipValuePerLot; });
      document.getElementById("calLedger").innerHTML = led.rows.length ? led.rows.map(r => {
        const rid = r.release_date + "_" + PAIR_CODE[r.pair];
        const sel = ["WIN", "LOSS", "TIME_EXIT", "SKIPPED"].map(o => `<option value="${o}"${r.outcome === o ? " selected" : ""}>${o}</option>`).join("");
        const editable = r.classification !== "STAND ASIDE";
        return `<tr><td>${esc(r.release_date)}</td><td>${esc(r.pair)}</td><td>${esc(r.classification)}</td><td><span class="pill ${r.outcome === "PENDING" ? "up" : "done"}">${esc(r.outcome)}</span></td>
          <td>${r.net_pips === null ? "—" : r.net_pips}</td><td>${r.r_multiple === null ? "—" : r.r_multiple}</td>
          <td>${editable ? `<select id="lr_o_${rid}">${sel}</select> <input type="number" id="lr_p_${rid}" step="0.1" placeholder="pips" style="width:5rem;" /> <button class="btn-outline" onclick="logRow('${r.release_date}', '${PAIR_CODE[r.pair]}')">Save</button>` : "—"}</td></tr>`;
      }).join("") : `<tr><td colspan="7" style="color:var(--muted);">No releases decoded yet. Press "Send Decoded Result to Clients" on the EUR CPI tab and each release is added here automatically.</td></tr>`;
    } catch (e) {
      statsBody.innerHTML = `<tr><td colspan="5" style="color:var(--red);">Could not load the ledger. Tap Refresh to try again.</td></tr>`;
    }
  }

  async function logRow(date, code) {
    const pair = Object.keys(PAIR_CODE).find(p => PAIR_CODE[p] === code);
    const rid = date + "_" + code;
    const body = { pair: pair, outcome: document.getElementById("lr_o_" + rid).value, release_date: date };
    const pips = document.getElementById("lr_p_" + rid).value;
    if (String(pips).trim() !== "") body.net_pips = Number(pips);
    const { ok, data } = await apiPost("/api/admin/cpi-ledger/log", body);
    if (!ok) { alert(errText(data)); return; }
    loadCalibration();
  }

  async function saveCpiConfig() {
    const v = id => Number(document.getElementById("cfg_" + id).value);
    const cfg = {
      deadzoneThreshold: v("deadzoneThreshold"), standardThreshold: v("standardThreshold"), coldEntryThreshold: v("coldEntryThreshold"),
      weights: { services: v("w_services"), core: v("w_core"), headline: v("w_headline") },
      pairs: { EURUSD: { pipValuePerLot: v("pip_EURUSD") }, EURGBP: { pipValuePerLot: v("pip_EURGBP") }, EURJPY: { pipValuePerLot: v("pip_EURJPY") } }
    };
    const { ok, data } = await apiPost("/api/admin/cpi-config", { config: cfg });
    document.getElementById("cfgMsg").innerText = ok ? "✅ Saved. Future decodes use these values." : "Could not save: " + errText(data);
  }


  // ---- admin Release Ledger: hit / miss / trap for every release ----
  let relRows = [];
  let relStats = {};
  let relDiagnostics = null;
  let relDiagnosticsError = "";
  let relFilter = "ALL";
  const REL_PILL = { HIT: "hit", MISS: "miss", TRAP: "trap", INLINE: "done", "NO CALL": "done", PENDING: "up" };

  function relLedgerHtml() {
    const chips = ["ALL", "USD", "GBP", "EUR", "CAD", "AUD"].map(c =>
      `<button class="cur-chip rel-chip${c === "ALL" ? " active" : ""}" data-cur="${c}" onclick="relSetFilter('${c}')">${FILTER_LABEL[c]}</button>`).join("");
    return `<details class="card desk-only" id="relCard" style="border-color: var(--gold);" ontoggle="if (this.open) loadRelLedger()">
      <summary style="cursor:pointer; font-weight:800; color:var(--gold-bright);">📒 Release Ledger — Hit / Miss / Trap for Every News Release (Admin Only)</summary>
      <p style="font-size:0.8rem; color:var(--muted); margin:0.7rem 0;">A release is added when you publish its projection and completed when you send its decoder result. HIT = projection matched the print. MISS = print went the other way. TRAP = the decoder flagged a divergence trap. INLINE = print was flat. NO CALL = no directional projection.</p>
      <div class="cur-filter">${chips}</div>
      <p id="relOutcomeRate" style="font-size:0.85rem; color:var(--gold-bright); font-weight:700; margin:0.5rem 0;">Rolling outcome win rate: —</p>
      <h3 style="margin-top:0.85rem;">Empirical Performance &amp; Calibration</h3>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Catalyst</th><th>Scored Calls</th><th>Win / Hit</th><th>Trap Rate</th><th>Avg HIT Score</th><th>Avg MISS Score</th><th>History</th></tr></thead>
        <tbody id="relDiagnostics"><tr><td colspan="7" style="color:var(--muted);">Loading diagnostics...</td></tr></tbody>
      </table></div>
      <div style="margin:0.65rem 0 0.9rem;">
        <strong>Calibration insights</strong>
        <ul id="relInsights" style="margin:0.35rem 0 0 1.2rem; color:var(--muted); font-size:0.82rem;">
          <li>Loading diagnostics...</li>
        </ul>
      </div>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Release</th><th>Releases</th><th>Hit</th><th>Miss</th><th>Trap</th><th>Inline</th><th>No Call</th><th>Pending</th><th>Hit Rate</th></tr></thead>
        <tbody id="relStats"><tr><td colspan="9" style="color:var(--muted);">Loading...</td></tr></tbody>
      </table></div>
      <div style="display:flex; gap:0.6rem; flex-wrap:wrap; margin:0.8rem 0;">
        <a class="btn-outline" href="/api/admin/release-ledger.csv" style="text-decoration:none; display:inline-block; padding:0.55rem 1rem; border-radius:6px;">⬇️ Export CSV</a>
        <button class="btn-outline" onclick="loadRelLedger()">🔄 Refresh</button>
      </div>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Date</th><th>Release</th><th>Our Call</th><th>Decoder Verdict</th><th>Result</th><th>Correct it</th><th>Outcome</th></tr></thead>
        <tbody id="relRows"></tbody>
      </table></div>
    </details>`;
  }

  function relSetFilter(cur) {
    relFilter = cur;
    document.querySelectorAll(".rel-chip").forEach(c => c.classList.toggle("active", c.dataset.cur === cur));
    relRender();
  }

  function relRender() {
    const stBody = document.getElementById("relStats");
    if (!stBody) return;
    const keys = Object.keys(relStats).filter(k => k !== "ALL" && (relFilter === "ALL" || k.indexOf(relFilter + "_") === 0)).sort();
    const line = (name, b) => `<tr><td><strong>${esc(name)}</strong></td><td>${b.releases}</td><td>${b.HIT}</td><td>${b.MISS}</td><td>${b.TRAP}</td><td>${b.INLINE}</td><td>${b["NO CALL"]}</td><td>${b.PENDING}</td><td>${b.hit_rate === null ? "—" : b.hit_rate + "%"}</td></tr>`;
    const total = { releases: 0, HIT: 0, MISS: 0, TRAP: 0, INLINE: 0, "NO CALL": 0, PENDING: 0, hit_rate: null };
    keys.forEach(k => { ["releases", "HIT", "MISS", "TRAP", "INLINE", "NO CALL", "PENDING"].forEach(f => { total[f] += relStats[k][f]; }); });
    total.hit_rate = (total.HIT + total.MISS) ? Math.round(total.HIT / (total.HIT + total.MISS) * 1000) / 10 : null;
    stBody.innerHTML = keys.length ? keys.map(k => line(FLAG[k.slice(0, 3)] + " " + k.replace("_", " "), relStats[k])).join("") + line("Total", total)
      : `<tr><td colspan="9" style="color:var(--muted);">No releases logged yet. Publish a projection and each release appears here automatically.</td></tr>`;
    const rows = relRows.map((r, i) => ({ r: r, i: i })).filter(x => relFilter === "ALL" || x.r.currency === relFilter);
    const wins = rows.filter(x => x.r.outcome === "WIN").length;
    const losses = rows.filter(x => x.r.outcome === "LOSS").length;
    const rate = wins + losses ? `${Math.round(wins / (wins + losses) * 1000) / 10}% (${wins} / ${wins + losses})` : "— (0 wins / 0 losses)";
    const rateEl = document.getElementById("relOutcomeRate");
    if (rateEl) rateEl.innerText = `Rolling outcome win rate: ${rate}`;
    document.getElementById("relRows").innerHTML = rows.length ? rows.map(x => {
      const r = x.r;
      const sel = ["HIT", "MISS", "TRAP", "INLINE", "NO CALL"].map(o => `<option value="${o}"${r.result === o ? " selected" : ""}>${o}</option>`).join("");
      const outcomes = ["PENDING", "WIN", "LOSS", "BUFFER SKIP"].map(o => `<option value="${o}"${(r.outcome || "PENDING") === o ? " selected" : ""}>${o}</option>`).join("");
      return `<tr><td>${esc(r.release_date)}</td><td><strong>${esc(FLAG[r.currency] || "")} ${esc(r.currency)} ${esc(r.module)}</strong></td>
        <td>${esc(r.projection_label || "—")}</td><td style="font-size:0.8rem;">${esc(r.decoder_verdict || "Awaiting decode")}</td>
        <td><span class="pill ${REL_PILL[r.result] || "done"}">${esc(r.result)}</span>${r.manual ? " ✎" : ""}</td>
        <td><select id="rl_o_${x.i}">${sel}</select> <button class="btn-outline" onclick="relOverride(${x.i})">Save</button></td>
        <td><select id="rl_out_${x.i}" style="width:auto; min-width:8rem;">${outcomes}</select> <button class="btn-outline" onclick="relOutcomeOverride(${x.i})">Save</button></td></tr>`;
    }).join("") : `<tr><td colspan="7" style="color:var(--muted);">Nothing to show for this filter.</td></tr>`;
    relRenderDiagnostics();
  }

  function relRenderDiagnostics() {
    const body = document.getElementById("relDiagnostics");
    const insights = document.getElementById("relInsights");
    if (!body || !insights) return;
    if (relDiagnosticsError) {
      body.innerHTML = `<tr><td colspan="7" style="color:var(--red);">${esc(relDiagnosticsError)}</td></tr>`;
      insights.innerHTML = "<li>Diagnostics could not be loaded. Refresh to try again.</li>";
      return;
    }
    if (!relDiagnostics) return;
    const pct = value => value === null || value === undefined ? "—" : `${Number(value).toFixed(1)}%`;
    const score = value => value === null || value === undefined ? "—" : Number(value).toFixed(2);
    const line = (label, metric) => `<tr><td><strong>${esc(label)}</strong></td>
      <td>${metric.total_scored_calls}</td><td>${pct(metric.hit_rate_pct)}</td><td>${pct(metric.trap_rate_pct)}</td>
      <td>${score(metric.average_hit_score)}</td><td>${score(metric.average_miss_score)}</td><td>${metric.history_entries}</td></tr>`;
    const catalysts = relDiagnostics.catalysts || [];
    body.innerHTML = catalysts.length
      ? catalysts.map(item => line(item.event_id, item)).join("") + line("Overall", relDiagnostics.overall)
      : line("Overall", relDiagnostics.overall);
    insights.innerHTML = (relDiagnostics.insights || []).map(note => `<li>${esc(note)}</li>`).join("")
      || "<li>No calibration insights are available.</li>";
  }

  async function loadRelLedger() {
    if (!document.getElementById("relStats")) return;
    try {
      const res = await fetch("/api/admin/release-ledger", { cache: "no-store" });
      if (!res.ok) throw new Error("bad response");
      const data = await res.json();
      relRows = data.rows; relStats = data.stats;
      relRender();
    } catch (e) {
      document.getElementById("relStats").innerHTML = `<tr><td colspan="9" style="color:var(--red);">Could not load the ledger. Tap Refresh to try again.</td></tr>`;
    }
    try {
      const res = await fetch("/api/admin/release-diagnostics", { cache: "no-store" });
      if (!res.ok) throw new Error("Could not load performance diagnostics.");
      relDiagnostics = await res.json();
      relDiagnosticsError = "";
    } catch (e) {
      relDiagnostics = null;
      relDiagnosticsError = e.message || "Could not load performance diagnostics.";
    }
    relRenderDiagnostics();
  }

  async function relOverride(i) {
    const r = relRows[i];
    const { ok, data } = await apiPost("/api/admin/release-ledger/override", { id: r.id, result: document.getElementById("rl_o_" + i).value });
    if (!ok) { alert(errText(data)); return; }
    loadRelLedger();
  }

  async function relOutcomeOverride(i) {
    const r = relRows[i];
    const { ok, data } = await apiPost("/api/admin/release-ledger/outcome", {
      id: r.id, outcome: document.getElementById("rl_out_" + i).value
    });
    if (!ok) { alert(errText(data)); return; }
    loadRelLedger();
  }


  // ==========================================================================
  // Payments: M-Pesa STK Push client flow + Payments & Access card (admin)
  // ==========================================================================
  let payInfo = { enabled: false, price_kes: 400, whatsapp: "" };

  function lockedCardHtml(ev) {
    const price = Number(payInfo.price_kes).toLocaleString();
    const savedPhone = safeStorageGet("am_mpesa_phone") || payInfo.whatsapp || "";
    return `<div class="card event-card" id="event_${esc(ev.event_id)}" style="border-color:var(--gold); text-align:center;">
      <div class="dept-tag" style="margin-bottom:0.4rem;">Next Event</div>
      <h2 style="justify-content:center; font-size:1.25rem;">${esc(FLAG[ev.currency] || "")} ${esc(ev.title)}</h2>
      ${spreadWarningHtml(ev)}
      <p style="font-size:1.6rem; margin:0.6rem 0;">🔒</p>
      <p style="font-size:0.9rem; color:#d1d5db; margin-bottom:0.9rem;">Unlock this event's A&amp;M Research Desk projection and post-release decode for <strong>KSh ${esc(price)}</strong> via M-Pesa. Your first event is free. This is an educational-only service and does not provide financial advice or trading signals.</p>
      <label for="payphone_${esc(ev.event_id)}">M-Pesa phone number</label>
      <input type="tel" id="payphone_${esc(ev.event_id)}" value="${esc(savedPhone)}" autocomplete="tel" placeholder="0712345678" />
      <div class="terms-check" style="text-align:left;">
        <input type="checkbox" id="payterms_${esc(ev.event_id)}" required />
        <div><label for="payterms_${esc(ev.event_id)}" style="color:var(--text); font-size:inherit; margin:0;">I agree to unlock access to this event for KSh ${esc(price)} and accept the Terms &amp; Conditions and Educational-Only Risk Disclaimer.</label>
          <button type="button" class="terms-link" onclick="openTerms()">View terms</button>
        </div>
      </div>
      <button class="btn btn-publish" id="paybtn_${esc(ev.event_id)}" onclick="payForEvent('${esc(ev.event_id)}')">Unlock Event — KSh ${esc(price)} (M-Pesa)</button>
      <button class="btn-outline" style="width:100%; margin-top:0.6rem;" onclick="payCheck('${esc(ev.event_id)}')">I've already paid — check again</button>
      <div class="payment-steps" id="paysteps_${esc(ev.event_id)}">
        <span class="payment-step" data-step="1">1. STK Sent</span>
        <span class="payment-step" data-step="2">2. Enter M-Pesa PIN</span>
        <span class="payment-step" data-step="3">3. Unlocked</span>
      </div>
      <p id="paymsg_${esc(ev.event_id)}" style="font-size:0.82rem; margin-top:0.6rem; color:var(--gold);"></p>
    </div>`;
  }

  function setPayProgress(id, step) {
    const container = document.getElementById("paysteps_" + id);
    if (!container) return;
    container.querySelectorAll(".payment-step").forEach(el => {
      const current = Number(el.dataset.step);
      el.classList.toggle("complete", current < step || (step === 3 && current === 3));
      el.classList.toggle("active", current === step && step < 3);
    });
  }

  async function payForEvent(id) {
    const msg = document.getElementById("paymsg_" + id);
    const button = document.getElementById("paybtn_" + id);
    const phone = document.getElementById("payphone_" + id).value.trim();
    if (!phone) { msg.innerText = "Enter the phone number registered with M-Pesa."; return; }
    if (!document.getElementById("payterms_" + id).checked) {
      msg.innerText = "Please accept the Terms & Conditions  before unlocking this event.";
      return;
    }
    button.disabled = true;
    try {
      msg.innerText = "Starting your payment...";
      setPayProgress(id, 0);
      const { ok, data } = await apiPost("/api/pay/start", { event_id: id, phone, accepted_terms: true });
      if (!ok) { msg.innerText = errText(data); setPayProgress(id, 0); button.disabled = false; return; }
      if (data.already) {
        safeStorageSet("am_mpesa_phone", phone);
        setPayProgress(id, 3);
        loadClientQueue(true);
        return;
      }
      if (data.pending) {
        safeStorageSet("am_mpesa_phone", phone);
        setPayProgress(id, 2);
        msg.innerText = "Check your phone and enter your M-Pesa PIN.";
        for (let i = 0; i < 24; i++) {
          await new Promise(resolve => setTimeout(resolve, 5000));
          const checked = await apiPost("/api/pay/check", { event_id: id });
          if (checked.ok && checked.data.unlocked) {
            setPayProgress(id, 3);
            msg.innerText = "Payment confirmed. This event is unlocked.";
            loadClientQueue(true);
            return;
          }
          if (checked.ok && checked.data.checked === 0) {
            setPayProgress(id, 0);
            msg.innerText = "M-Pesa did not confirm this payment. If you were charged, contact support with your M-Pesa receipt.";
            button.disabled = false;
            return;
          }
        }
        msg.innerText = `Payment is still pending. If you completed the M-Pesa prompt, wait a moment and tap "I've already paid, check again".`;
      } else {
        msg.innerText = "Could not start the M-Pesa prompt. Please try again.";
      }
    } catch (e) {
      setPayProgress(id, 0);
      msg.innerText = "Could not reach the payment service. Please try again.";
    }
    button.disabled = false;
  }

  async function payCheck(id) {
    const msg = document.getElementById("paymsg_" + id);
    msg.innerText = "Checking your payment...";
    try {
      const { ok, data } = await apiPost("/api/pay/check", { event_id: id });
      if (!ok) { msg.innerText = errText(data); return; }
      if (data.unlocked) { setPayProgress(id, 3); loadClientQueue(true); return; }
      msg.innerText = data.checked ? "Your payment has not been confirmed yet. Please wait a moment and try again." : "We could not find a pending payment for this event. If you paid, contact support with your M-Pesa receipt.";
    } catch (e) {
      msg.innerText = "Could not reach the payment service. Please try again.";
    }
  }

  // ---- admin Payments & Access card ----
  function payAdminHtml() {
    const keyList = TAB_ORDER.map(k => `<option value="${k}">`).join("");
    return `<details class="card desk-only" id="payCard" style="border-color: var(--gold);" ontoggle="if (this.open) loadPayAdmin()">
      <summary style="cursor:pointer; font-weight:800; color:var(--gold-bright);">💳 Payments &amp; Access (Admin Only)</summary>
      <div id="payStatus" style="margin:0.8rem 0; font-size:0.85rem; color:var(--muted);">Loading...</div>
      <div class="form-grid">
        <div class="check-row"><input type="checkbox" id="payEnabled" /><label for="payEnabled" style="margin:0; color:var(--text); cursor:pointer;">Payments ON (clients must unlock each event)</label></div>
        <div class="check-row"><input type="checkbox" id="payFree" /><label for="payFree" style="margin:0; color:var(--text); cursor:pointer;">First event free for every new account</label></div>
        <div><label>Price per event (KSh)</label><input type="number" id="payPrice" step="10" /></div>
      </div>
      <div style="display:flex; gap:0.6rem; flex-wrap:wrap; margin-top:0.7rem;">
        <button class="btn" onclick="savePayConfig()">💾 Save Payment Settings</button>
        <button class="btn-outline" onclick="recheckPayments()">🔁 Re-check Pending</button>
        <a class="btn-outline" href="/api/admin/payments.csv" style="text-decoration:none; display:inline-block; padding:0.55rem 1rem; border-radius:6px;">⬇️ Export CSV</a>
        <button class="btn-outline" onclick="loadPayAdmin()">🔄 Refresh</button>
      </div>
      <p id="payMsg" style="font-size:0.8rem; margin-top:0.4rem; color:var(--gold);"></p>
      <p id="paySummary" style="font-size:0.85rem; margin:0.8rem 0;"></p>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Event</th><th>Paid</th><th>Free</th><th>Admin</th><th>Revenue (KSh)</th></tr></thead>
        <tbody id="payByEvent"></tbody>
      </table></div>
      <h2 style="margin-top:1rem;"><span>✅ Manual Approval (backup or gift)</span></h2>
      <div class="form-grid">
        <div><label>Client email</label><input type="text" id="apEmail" /></div>
        <div><label>Event</label><input type="text" id="apEvent" list="apEvents" placeholder="e.g. USD_NFP" /><datalist id="apEvents">${keyList}</datalist></div>
        <div><label>Release date (optional, YYYY-MM-DD)</label><input type="text" id="apDate" placeholder="uses the queued event if blank" /></div>
      </div>
      <button class="btn-outline" style="margin-top:0.6rem;" onclick="approvePayment()">Approve Access</button>
      <h2 style="margin-top:1rem;"><span>🧾 Recent Payments &amp; Unlocks</span></h2>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>When</th><th>Client</th><th>Event</th><th>Type</th><th>Status</th><th>KSh</th></tr></thead>
        <tbody id="payRows"></tbody>
      </table></div>
      <h2 style="margin-top:1rem;"><span>🕵️ Abuse Review (sign-ups)</span></h2>
      <p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.5rem;">Accounts that share an email inbox, phone number or network, and free events that were refused. Review them yourself; nothing here blocks anyone automatically except the free event.</p>
      <div style="overflow-x:auto;"><table>
        <thead><tr><th>Flag</th><th>Detail</th><th>Accounts</th></tr></thead>
        <tbody id="payReview"></tbody>
      </table></div>
    </details>`;
  }

  async function loadPayAdmin() {
    const status = document.getElementById("payStatus");
    if (!status) return;
    try {
      const [cr, pr] = await Promise.all([fetch("/api/admin/pay-config", { cache: "no-store" }), fetch("/api/admin/payments", { cache: "no-store" })]);
      if (!cr.ok || !pr.ok) throw new Error("bad response");
      const c = await cr.json();
      const p = await pr.json();
      document.getElementById("payEnabled").checked = c.config.enabled;
      document.getElementById("payFree").checked = c.config.free_first_event;
      document.getElementById("payPrice").value = c.config.price_kes;
      status.innerHTML = `PayHero (M-Pesa Till): <strong>${c.payhero_configured ? "configured" : "NOT CONFIGURED"}</strong><br>Callback URL: <strong>${esc(c.callback_url)}</strong>`;
      const s = p.summary;
      document.getElementById("paySummary").innerText = `Revenue: KSh ${Number(s.revenue_kes).toLocaleString()} | Paid unlocks: ${s.paid_count} | Free unlocks: ${s.free_count} | Admin approvals: ${s.admin_count} | Pending: ${s.pending}`;
      const ev = Object.keys(s.by_event).sort().reverse();
      document.getElementById("payByEvent").innerHTML = ev.length ? ev.map(k => { const b = s.by_event[k]; return `<tr><td>${esc(k)}</td><td>${b.paid}</td><td>${b.free}</td><td>${b.admin}</td><td>${Number(b.revenue_kes).toLocaleString()}</td></tr>`; }).join("")
        : `<tr><td colspan="5" style="color:var(--muted);">No unlocks yet.</td></tr>`;
      document.getElementById("payRows").innerHTML = p.payments.length ? p.payments.slice(0, 60).map(r =>
        `<tr><td>${esc(fmtTime(r.created_at))}</td><td>${esc(r.email)}</td><td>${esc(r.event_key)}</td><td>${esc(r.method)}</td><td><span class="pill ${r.status === "SUCCESS" ? "hit" : r.status === "PENDING" ? "up" : "miss"}">${esc(r.status)}</span></td><td>${Number(r.amount_kes || 0).toLocaleString()}</td></tr>`).join("")
        : `<tr><td colspan="6" style="color:var(--muted);">Nothing yet.</td></tr>`;
      document.getElementById("payReview").innerHTML = p.review.length ? p.review.map(r =>
        `<tr><td><span class="pill trap">${esc(r.kind)}</span></td><td style="font-size:0.8rem;">${esc(r.key)}</td><td style="font-size:0.8rem;">${esc(r.accounts.join(", "))}</td></tr>`).join("")
        : `<tr><td colspan="3" style="color:var(--muted);">Nothing suspicious found.</td></tr>`;
    } catch (e) {
      status.innerText = "Could not load the payments data. Tap Refresh to try again.";
    }
  }

  async function savePayConfig() {
    const body = { enabled: document.getElementById("payEnabled").checked, free_first_event: document.getElementById("payFree").checked, price_kes: Number(document.getElementById("payPrice").value) };
    if (body.enabled && !confirm("Turn payments ON? Clients will have to unlock every event after their free one.")) return;
    const { ok, data } = await apiPost("/api/admin/pay-config", body);
    document.getElementById("payMsg").innerText = ok ? "✅ Saved." : "Could not save: " + errText(data);
    if (ok) loadPayAdmin();
  }

  async function approvePayment() {
    const body = { email: document.getElementById("apEmail").value.trim(), event_id: document.getElementById("apEvent").value.trim().toUpperCase() };
    const d = document.getElementById("apDate").value.trim();
    if (d) body.release_date = d;
    const { ok, data } = await apiPost("/api/admin/payments/approve", body);
    document.getElementById("payMsg").innerText = ok ? "✅ Access granted for " + data.event_key : "Could not approve: " + errText(data);
    if (ok) loadPayAdmin();
  }

  async function recheckPayments() {
    const { ok, data } = await apiPost("/api/admin/payments/recheck", {});
    document.getElementById("payMsg").innerText = ok ? `Checked ${data.checked} pending payment(s); unlocked ${data.unlocked}.` : "Could not re-check: " + errText(data);
    if (ok) loadPayAdmin();
  }


  // ==========================================================================
  // UK Jobs price study: how GBP pairs behaved around the ONS release (MT5 1-minute exports).
  // Runs entirely in this browser tab: the files are read here and never uploaded.
  // Price behaviour only: with no forecasts it cannot test the trap rule.
  // ==========================================================================
  const STUDY_DATES = ["2023-12-12","2024-01-16","2024-02-13","2024-03-12","2024-04-16","2024-05-14","2024-06-11","2024-07-18","2024-08-13","2024-09-10","2024-10-15","2024-11-12","2024-12-17","2025-01-21","2025-02-18","2025-03-20","2025-04-15","2025-05-13","2025-06-10","2025-07-17","2025-08-12","2025-09-16","2025-10-14","2025-11-11","2025-12-16","2026-01-20","2026-02-17","2026-03-19","2026-04-21","2026-05-19","2026-06-18","2026-07-21","2026-08-18","2026-09-15","2026-10-20","2026-11-17"];
  const STUDY_PIP = { GBPUSD: 0.0001, GBPJPY: 0.01, EURGBP: 0.0001 };
  const STUDY_STOPS = [8, 12, 15, 20];
  const STUDY_R = [1, 1.5, 1.8];
  const STUDY_EXITS = [15, 20];
  const STUDY_ENTRIES = [["E1", "1 min after release"], ["E2", "38.2% pullback"], ["E3", "5 min after release"]];
  const STUDY_COSTS = [1, 2, 3];
  const NL = String.fromCharCode(10);
  const TAB = String.fromCharCode(9);
  let studyLast = null;

  // ---- parsing (works on text chunks, so large files never sit in memory as one string) ----
  function studyNewParser(dateSet, R) {
    return { dateSet: dateSet, lo: R - 40, hi: R + 40, left: "", idx: null, delim: TAB, days: {}, rows: 0, kept: 0 };
  }

  function studyFeed(p, text, final) {
    const lines = (p.left + text).split(NL);
    p.left = final ? "" : lines.pop();
    for (let i = 0; i < lines.length; i++) studyLine(p, lines[i]);
    if (final && p.left) studyLine(p, p.left);
  }

  function studyLine(p, raw) {
    const line = raw.trim();
    if (!line) return;
    if (!p.idx) {
      if (line.toLowerCase().indexOf("<date>") === 0 || line.toLowerCase().indexOf("date") === 0) {
        p.delim = line.indexOf(TAB) >= 0 ? TAB : (line.indexOf(";") >= 0 ? ";" : ",");
        const names = line.split(p.delim).map(c => c.trim().toLowerCase().split("<").join("").split(">").join(""));
        const find = n => names.indexOf(n);
        p.idx = { date: find("date"), time: find("time"), open: find("open"), high: find("high"), low: find("low"),
                  close: find("close"), tv: find("tickvol") >= 0 ? find("tickvol") : find("vol") };
        return;
      }
      p.idx = { date: 0, time: 1, open: 2, high: 3, low: 4, close: 5, tv: 6 };
    }
    p.rows++;
    const c = line.split(p.delim);
    const d = (c[p.idx.date] || "").trim().split(".").join("-");
    if (!p.dateSet.has(d)) return;
    const t = (c[p.idx.time] || "").split(":");
    const m = Number(t[0]) * 60 + Number(t[1]);
    if (!(m >= p.lo && m <= p.hi)) return;
    const bar = [Number(c[p.idx.open]), Number(c[p.idx.high]), Number(c[p.idx.low]), Number(c[p.idx.close]), Number(c[p.idx.tv]) || 0];
    if (bar.slice(0, 4).some(v => !isFinite(v))) return;
    (p.days[d] = p.days[d] || {})[m] = bar;
    p.kept++;
  }

  // ---- small helpers ----
  const sMedian = a => { if (!a.length) return NaN; const s = a.slice().sort((x, y) => x - y); const h = s.length >> 1; return s.length % 2 ? s[h] : (s[h - 1] + s[h]) / 2; };
  const sQuant = (a, q) => { if (!a.length) return NaN; const s = a.slice().sort((x, y) => x - y); const pos = (s.length - 1) * q; const lo = Math.floor(pos); return s[lo] + (s[Math.min(lo + 1, s.length - 1)] - s[lo]) * (pos - lo); };
  const sMean = a => a.length ? a.reduce((x, y) => x + y, 0) / a.length : NaN;
  const fx = (v, n) => isFinite(v) ? Number(v).toFixed(n === undefined ? 1 : n) : "—";

  // ---- what happened around one release (all lookups by timestamp, so a missing minute cannot shift anything) ----
  function studyReaction(day, R, pip) {
    const b0 = day[R - 1], f = day[R];
    if (!b0 || !f) return null;
    const ref = b0[3];                               // price at the release (close of the minute before)
    const m1 = f[3] - ref;                            // move through the first minute
    const dir = m1 > 0 ? 1 : m1 < 0 ? -1 : 0;
    let hi = -Infinity, lo = Infinity, last = null, recovered = false;
    for (let k = 0; k < 15; k++) {
      const b = day[R + k];
      if (!b) continue;
      hi = Math.max(hi, b[1]); lo = Math.min(lo, b[2]); last = b[3];
      if (k > 0 && dir > 0 && b[2] <= ref) recovered = true;
      if (k > 0 && dir < 0 && b[1] >= ref) recovered = true;
    }
    const net15 = (last - ref) / pip;                 // price 15 minutes after the release
    const pre = [];
    for (let m = R - 30; m < R; m++) if (day[m]) pre.push(day[m][4]);
    const base = sMedian(pre);
    return { ref: ref, dir: dir, firstMove: m1 / pip, range15: (hi - lo) / pip, net15: net15,
             continued: dir !== 0 && Math.sign(net15) === dir, recovered: dir !== 0 && recovered,
             volRatio: base > 0 ? f[4] / base : NaN, day: day, first: f };
  }

  function studyCloseAt(day, lastMin, from) {          // latest available bar close at or before lastMin
    for (let m = lastMin; m >= from; m--) if (day[m]) return day[m][3];
    return null;
  }

  function studyEntry(kind, day, R, r) {
    if (kind === "E1") { const b = day[R + 1]; return b ? { px: b[0], start: R + 1 } : null; }
    if (kind === "E3") { const b = day[R + 5]; return b ? { px: b[0], start: R + 5 } : null; }
    const rng = r.first[1] - r.first[2];
    const px = r.dir > 0 ? r.first[1] - 0.382 * rng : r.first[2] + 0.382 * rng;
    for (let m = R + 1; m <= R + 5; m++) {
      const b = day[m];
      if (b && ((r.dir > 0 && b[2] <= px) || (r.dir < 0 && b[1] >= px))) return { px: px, start: m };
    }
    return null;
  }

  // stop is checked before target inside a bar (the cautious choice). The time exit is the close of the
  // last bar before R + exitMin, i.e. the price exactly exitMin minutes after the release.
  function studySimulate(day, R, dir, entry, stop, target, exitMin) {
    const lastBar = R + exitMin - 1;
    for (let m = entry.start; m <= lastBar; m++) {
      const b = day[m];
      if (!b) continue;
      const adverse = dir > 0 ? entry.px - b[2] : b[1] - entry.px;
      const favour = dir > 0 ? b[1] - entry.px : entry.px - b[2];
      if (adverse >= stop) return -stop;
      if (favour >= target) return target;
    }
    const c = studyCloseAt(day, lastBar, entry.start);
    return c === null ? 0 : (c - entry.px) * dir;
  }

  function studyGrid(rows, pip, scale, minMove, cost, subset) {
    const out = {};
    STUDY_STOPS.forEach(sg => STUDY_R.forEach(tr => STUDY_EXITS.forEach(ex => STUDY_ENTRIES.forEach(en => {
      const stopPips = sg * scale, rs = [];
      rows.forEach(r => {
        if (subset && !subset.has(r.date)) return;
        if (r.dir === 0 || Math.abs(r.firstMove) < minMove) return;
        const e = studyEntry(en[0], r.day, r.R, r);
        if (!e) return;
        const pnl = studySimulate(r.day, r.R, r.dir, e, stopPips * pip, stopPips * tr * pip, ex);
        rs.push((pnl / pip - cost) / stopPips);
      });
      out[en[0] + "|" + sg + "|" + tr + "|" + ex] = { entry: en[0], stop: stopPips, tr: tr, ex: ex, n: rs.length,
        win: rs.length ? rs.filter(v => v > 0).length / rs.length * 100 : NaN, avgR: sMean(rs) };
    }))));
    return out;
  }

  function studyAnalyse(parsed, dates, R, opts) {
    const sorted = dates.slice().sort();
    const res = { pairs: {}, timing: [], dates: sorted, disc: [], hold: [] };
    const pairs = Object.keys(parsed);
    const rows = {};
    pairs.forEach(p => {
      rows[p] = [];
      sorted.forEach(d => {
        const day = parsed[p].days[d];
        const r = day ? studyReaction(day, R, STUDY_PIP[p]) : null;
        if (r) { r.date = d; r.R = R; rows[p].push(r); }
      });
    });
    const base = rows.GBPUSD || [];
    const have = base.map(r => r.date);
    const half = Math.floor(have.length / 2);
    const disc = new Set(have.slice(0, half)), hold = new Set(have.slice(half));
    res.disc = have.slice(0, half); res.hold = have.slice(half);
    const baseRange = sMedian(base.map(r => r.range15));
    sorted.forEach(d => {
      const r = base.find(x => x.date === d);
      res.timing.push({ date: d, weekday: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][new Date(d + "T00:00:00Z").getUTCDay()],
                        found: !!r, ratio: r ? r.volRatio : NaN, move: r ? r.firstMove : NaN });
    });
    pairs.forEach(p => {
      const pip = STUDY_PIP[p], rs = rows[p];
      const scale = baseRange > 0 ? sMedian(rs.map(r => r.range15)) / baseRange : 1;
      const dd = rs.filter(r => r.dir !== 0);
      const part = set => dd.filter(r => !set || set.has(r.date));
      const cont = set => { const a = part(set); return { n: a.length, c: a.filter(r => r.continued).length, rec: a.filter(r => r.recovered).length }; };
      const dis = studyGrid(rs, pip, scale, opts.minMove * scale, opts.cost * scale, disc);
      const hol = studyGrid(rs, pip, scale, opts.minMove * scale, opts.cost * scale, hold);
      const merged = Object.keys(dis).filter(k => dis[k].n >= 5 && hol[k].n >= 5).map(k => ({ k: k, d: dis[k], h: hol[k] }));
      const sens = STUDY_COSTS.map(c => {
        const h2 = studyGrid(rs, pip, scale, opts.minMove * scale, c * scale, hold);
        const v = Object.keys(h2).filter(k => h2[k].n >= 5).map(k => h2[k].avgR);
        return { cost: c * scale, share: v.length ? v.filter(x => x > 0).length / v.length * 100 : NaN, med: sMedian(v), n: v.length };
      });
      const byEntry = STUDY_ENTRIES.map(en => ({ entry: en[0], name: en[1],
        disc: sMean(merged.filter(m => m.d.entry === en[0]).map(m => m.d.avgR)), hold: sMean(merged.filter(m => m.d.entry === en[0]).map(m => m.h.avgR)) }));
      res.pairs[p] = {
        scale: scale, n: rs.length,
        move: { first: rs.map(r => Math.abs(r.firstMove)), range: rs.map(r => r.range15) },
        cont: { all: cont(null), disc: cont(disc), hold: cont(hold) },
        top: merged.sort((a, b) => b.d.avgR - a.d.avgR).slice(0, 5),
        combos: merged.length, posHold: merged.length ? merged.filter(m => m.h.avgR > 0).length / merged.length * 100 : NaN,
        medHold: sMedian(merged.map(m => m.h.avgR)), sens: sens, byEntry: byEntry, rows: rs
      };
    });
    return res;
  }

  // ---- screen ----
  function studyCardHtml() {
    const fileIn = (p, req) => `<div><label>${p} 1-minute export (.csv) ${req ? "*" : "(optional)"}</label><input type="file" id="study_f_${p}" accept=".csv,.txt" /></div>`;
    return `<details class="card desk-only" id="studyCard" style="border-color: var(--gold);">
      <summary style="cursor:pointer; font-weight:800; color:var(--gold-bright);">📈 UK Jobs Price Study — MT5 Files (Admin Only)</summary>
      <p style="font-size:0.8rem; color:var(--muted); margin:0.7rem 0;">Measures how GBP pairs moved around the ONS release and which entry, stop and target combinations survived. The files are read in this browser tab and never uploaded. It uses prices only, so it cannot test the trap rule (that needs forecasts and actuals).</p>
      <div class="form-grid">
        ${fileIn("GBPUSD", true)}${fileIn("GBPJPY", false)}${fileIn("EURGBP", false)}
        <div><label>File-clock time of the release bar (07:00 UK = 09:00 on most brokers)</label><input type="text" id="study_rel" value="09:00" /></div>
        <div><label>Round-trip cost (GBP/USD pips)</label><input type="number" id="study_cost" value="2" step="0.5" /></div>
        <div><label>Skip releases with a first-minute move under (GBP/USD pips)</label><input type="number" id="study_min" value="3" step="0.5" /></div>
      </div>
      <label style="margin-top:0.8rem;">Release dates (one per line, YYYY-MM-DD). Pre-filled from the research workbook, so please confirm them against the ONS calendar.</label>
      <textarea id="study_dates" rows="6" style="width:100%; background:#04140f; border:1px solid var(--border); color:#fff; padding:0.5rem; border-radius:6px;">${STUDY_DATES.join(NL)}</textarea>
      <div style="display:flex; gap:0.6rem; flex-wrap:wrap; margin-top:0.8rem;">
        <button class="btn" onclick="runStudy()">▶ Run Study</button>
        <button class="btn-outline" onclick="studyDownload()">⬇️ Download Per-Release CSV</button>
      </div>
      <p id="studyMsg" style="font-size:0.82rem; margin-top:0.5rem; color:var(--gold);"></p>
      <div id="studyOut"></div>
    </details>`;
  }

  async function studyReadFile(file, parser, onProgress) {
    const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
    const label = (head[0] === 0xFF && head[1] === 0xFE) ? "utf-16le" : (head[0] === 0xFE && head[1] === 0xFF) ? "utf-16be" : "utf-8";
    if (file.stream && typeof TextDecoderStream !== "undefined") {
      const reader = file.stream().pipeThrough(new TextDecoderStream(label)).getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        studyFeed(parser, value, false);
        onProgress(parser.rows);
      }
      studyFeed(parser, "", true);
    } else {
      studyFeed(parser, new TextDecoder(label).decode(await file.arrayBuffer()), true);
    }
  }

  async function runStudy() {
    if (!(currentUser && currentUser.is_admin)) return;
    const msg = document.getElementById("studyMsg");
    const out = document.getElementById("studyOut");
    const dates = document.getElementById("study_dates").value.split(NL).map(s => s.trim()).filter(Boolean);
    const rel = document.getElementById("study_rel").value.trim().split(":");
    const R = Number(rel[0]) * 60 + Number(rel[1]);
    if (!dates.length || !isFinite(R)) { msg.innerText = "Check the release dates and the release-bar time."; return; }
    const gu = document.getElementById("study_f_GBPUSD").files[0];
    if (!gu) { msg.innerText = "Choose the GBPUSD file first."; return; }
    const parsed = {};
    try {
      for (const p of ["GBPUSD", "GBPJPY", "EURGBP"]) {
        const f = document.getElementById("study_f_" + p).files[0];
        if (!f) continue;
        const parser = studyNewParser(new Set(dates), R);
        await studyReadFile(f, parser, n => { msg.innerText = `Reading ${p}: ${n.toLocaleString()} rows...`; });
        if (!parser.kept) { msg.innerText = `${p}: no bars found on the release dates. Check the file format, the dates and the release-bar time.`; return; }
        parsed[p] = parser;
      }
      msg.innerText = "Analysing...";
      studyLast = studyAnalyse(parsed, dates, R, { cost: Number(document.getElementById("study_cost").value) || 1, minMove: Number(document.getElementById("study_min").value) || 0 });
      out.innerHTML = studyRender(studyLast);
      msg.innerText = "Done.";
    } catch (e) {
      msg.innerText = "Could not finish the study: " + (e && e.message ? e.message : "unknown error");
    }
  }

  function studyRender(res) {
    const T = (head, body) => `<div style="overflow-x:auto;"><table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>`;
    const row = cells => `<tr>${cells.map(c => `<td>${c}</td>`).join("")}</tr>`;
    const flagged = res.timing.filter(t => !t.found || !(t.ratio >= 2));
    let html = `<h2 style="margin-top:1.1rem;"><span>1. Release check</span></h2>
      <p style="font-size:0.85rem; margin-bottom:0.5rem;">${res.timing.length - flagged.length} of ${res.timing.length} dates show a clear volume spike at the release bar. ${flagged.length ? "Check these (wrong date, wrong clock offset, or missing data): <strong>" + esc(flagged.map(t => t.date + " " + t.weekday).join(", ")) + "</strong>" : "All dates look right."}</p>
      <p style="font-size:0.8rem; color:var(--muted);">Discovery set (used to pick rules): ${res.disc.length} releases. Holdout set (used to judge them): ${res.hold.length} releases.</p>`;
    Object.keys(res.pairs).forEach(p => {
      const r = res.pairs[p];
      const q = a => `${fx(sMedian(a))} (25–75%: ${fx(sQuant(a, 0.25))}–${fx(sQuant(a, 0.75))}, 90%: ${fx(sQuant(a, 0.9))})`;
      const pc = c => c.n ? `${c.c}/${c.n} (${Math.round(c.c / c.n * 100)}%)` : "—";
      const rc = c => c.n ? `${c.rec}/${c.n} (${Math.round(c.rec / c.n * 100)}%)` : "—";
      html += `<h2 style="margin-top:1.2rem;"><span>2. ${esc(p)} — ${r.n} releases (stop scale ×${fx(r.scale, 2)})</span></h2>` + T(["Measure", "Result"], [
        row(["First-minute move, pips", q(r.move.first)]),
        row(["15-minute range, pips", q(r.move.range)]),
        row(["First move still right after 15 min (all / discovery / holdout)", `${pc(r.cont.all)} | ${pc(r.cont.disc)} | ${pc(r.cont.hold)}`]),
        row(["Traded back through the release price within 15 min (all / discovery / holdout)", `${rc(r.cont.all)} | ${rc(r.cont.disc)} | ${rc(r.cont.hold)}`])].join(""));
      html += `<p style="font-size:0.85rem; margin:0.8rem 0 0.4rem;"><strong>Trading the first-minute direction.</strong> Best 5 of ${r.combos} rule combinations on the discovery set, then how they did on the holdout:</p>` +
        T(["Entry", "Stop (pips)", "Target (R)", "Exit (min)", "Disc. trades", "Disc. avg R", "Holdout trades", "Holdout win %", "Holdout avg R"],
          r.top.map(m => row([esc(m.d.entry), fx(m.d.stop), m.d.tr, m.d.ex, m.d.n, fx(m.d.avgR, 2), m.h.n, fx(m.h.win, 0), fx(m.h.avgR, 2)])).join("") || row(["Not enough trades (need 5 in each set)", "", "", "", "", "", "", "", ""]));
      html += `<p style="font-size:0.85rem; margin:0.6rem 0;">Share of ALL ${r.combos} combinations that made money on the holdout: <strong>${fx(r.posHold, 0)}%</strong>. Median holdout average R: <strong>${fx(r.medHold, 2)}</strong>. If most combinations lose, a good-looking top row is luck.</p>`;
      html += T(["Entry method", "Avg R, discovery", "Avg R, holdout"], r.byEntry.map(b => row([esc(b.entry + ": " + b.name), fx(b.disc, 3), fx(b.hold, 3)])).join(""));
      html += `<p style="font-size:0.85rem; margin:0.6rem 0 0.3rem;">Cost sensitivity (holdout, all combinations):</p>` +
        T(["Round-trip cost (pips)", "Share profitable", "Median avg R"], r.sens.map(s => row([fx(s.cost, 1), fx(s.share, 0) + "%", fx(s.med, 3)])).join(""));
    });
    html += `<p style="font-size:0.78rem; color:var(--muted); margin-top:1rem;">⚠️ A small sample: about ${res.hold.length} holdout releases means a few trades per rule. Treat this as a first look, not proof. Pullback entries assume a fill whenever price touches the level, which flatters them.</p>`;
    return html;
  }

  function studyDownload() {
    if (!studyLast) { document.getElementById("studyMsg").innerText = "Run the study first."; return; }
    const lines = ["pair,date,dir,first_move_pips,range15_pips,net15_pips,continued15,recovered_ref15,vol_ratio"];
    Object.keys(studyLast.pairs).forEach(p => studyLast.pairs[p].rows.forEach(r =>
      lines.push([p, r.date, r.dir, fx(r.firstMove, 2), fx(r.range15, 2), fx(r.net15, 2), r.continued, r.recovered, fx(r.volRatio, 2)].join(","))));
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([lines.join(NL)], { type: "text/csv" }));
    a.download = "uk_jobs_price_study.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // ---- one-time admin setup: new tabs, desk views, schedule panels, queue manager ----
  let v2Ready = false;
  function setupV2Desk() {
    if (v2Ready) return;
    v2Ready = true;
    const tabsBox = document.getElementById("tabsBox");
    ["GBP_CPI", "GBP_JOBS_V3", "EUR_CPI", "EUR_PMI", ...NEW_CATALYST_KEYS].forEach(k => {
      tabsBox.insertAdjacentHTML("beforeend", `<button class="tab" id="tab${tabIdFor(k)}" onclick="switchTab('${k}')">${MODS[k].tabLabel}</button>`);
      document.getElementById("newViews").insertAdjacentHTML("beforeend", buildDeskView(k));
    });
    // the jobs schedule/publish card sits under the v3 result, like every other tab
    document.getElementById("gbpjobsDeskCard").insertAdjacentHTML("afterend", schedulePanelHtml("GBP_JOBS"));
    TAB_ORDER.forEach(k => {
      if (k === "GBP_JOBS_V3") return;   // model terminal, not a publishable event type
      const host = document.getElementById(MODS[k].prefix + "DeskCard");
      if (host) host.insertAdjacentHTML("afterend", schedulePanelHtml(k));
    });
    const deskAlertKeys = TAB_ORDER.filter(k => k !== "GBP_JOBS").map(k => k);
    const alertCardIds = new Set();
    deskAlertKeys.forEach(k => {
      const eventKey = k === "GBP_JOBS_V3" ? "GBP_JOBS" : k;
      const mod = MODS[k];
      const host = mod && document.getElementById(mod.prefix + "DeskCard");
      if (!host || alertCardIds.has(host.id)) return;
      alertCardIds.add(host.id);
      host.insertAdjacentHTML("beforeend",
        `<button class="btn-outline wa-copy" style="margin-top:0.7rem;" onclick="copyWhatsAppAlert('${eventKey}')">📋 Copy WhatsApp Alert</button>`);
    });
    document.getElementById("queueCard").insertAdjacentHTML("beforebegin", sheetHtml());
    document.getElementById("queueCard").insertAdjacentHTML("beforebegin", payAdminHtml());
    document.getElementById("queueCard").insertAdjacentHTML("beforebegin", relLedgerHtml());
    document.getElementById("curFilter").innerHTML = ["ALL", "USD", "GBP", "EUR", "CAD", "AUD"].map(c =>
      `<button class="cur-chip${c === "ALL" ? " active" : ""}" data-cur="${c}" onclick="setCurFilter('${c}')">${FILTER_LABEL[c]}</button>`).join("");
  }

  if (currentUser) {
    fetch("/api/me")
      .then(r => r.ok ? r.json() : null)
      .then(me => {
        if (me) { currentUser.is_admin = me.is_admin; enterTerminal(); }
        else { safeStorageRemove("am_user"); currentUser = null; }
      })
      .catch(err => {
        console.warn("Could not validate the saved session.", err);
        enterTerminal().catch(initErr => console.error("Terminal initialization failed.", initErr));
      });
  }
</script>
</body>
</html>"""

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))