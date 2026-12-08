import os
import json
import hmac
import hashlib
from datetime import datetime, date, timezone
from urllib.parse import parse_qsl
from decimal import Decimal

from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text


# =========================================
# CONFIGURATION
# =========================================

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable missing")

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgres://",
        "postgresql+psycopg://",
        1
    )

elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgresql://",
        "postgresql+psycopg://",
        1
    )

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)


# =========================================
# FASTAPI APP
# =========================================

app = FastAPI(
    title="NexaEarn API",
    description="NexaEarn Telegram Mini App Backend",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://nahedhossen0909-create.github.io"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# =========================================
# DATABASE TABLES
# =========================================

def init_database():

    with engine.begin() as db:

        db.execute(text("""
            CREATE TABLE IF NOT EXISTS users (
                telegram_id BIGINT PRIMARY KEY,
                username TEXT,
                first_name TEXT,
                balance NUMERIC(12,2) DEFAULT 0,
                total_earned NUMERIC(12,2) DEFAULT 0,
                referral_code TEXT UNIQUE,
                referred_by BIGINT,
                referrals_count INTEGER DEFAULT 0,
                daily_bonus_date DATE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))

        db.execute(text("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """))

        db.execute(text("""
            CREATE TABLE IF NOT EXISTS transactions (
                id SERIAL PRIMARY KEY,
                telegram_id BIGINT NOT NULL,
                type TEXT NOT NULL,
                amount NUMERIC(12,2) NOT NULL,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))

        db.execute(text("""
            CREATE TABLE IF NOT EXISTS withdrawals (
                id SERIAL PRIMARY KEY,
                telegram_id BIGINT NOT NULL,
                amount NUMERIC(12,2) NOT NULL,
                method TEXT NOT NULL,
                account_number TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))

        # Existing users table-এ প্রয়োজনীয় column যোগ করা
        db.execute(text("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS total_earned NUMERIC(12,2) DEFAULT 0
        """))

        db.execute(text("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS referral_code TEXT
        """))

        db.execute(text("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS referred_by BIGINT
        """))

        db.execute(text("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS referrals_count INTEGER DEFAULT 0
        """))

        db.execute(text("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS daily_bonus_date DATE
        """))

        defaults = {
            "referral_bonus": "5",
            "daily_bonus": "1",
            "min_withdraw": "50",
            "referral_enabled": "1",
            "daily_bonus_enabled": "1"
        }

        for key, value in defaults.items():

            db.execute(
                text("""
                    INSERT INTO settings (key, value)
                    VALUES (:key, :value)
                    ON CONFLICT (key) DO NOTHING
                """),
                {
                    "key": key,
                    "value": value
                }
            )


@app.on_event("startup")
def startup():
    init_database()


# =========================================
# SETTINGS
# =========================================

def get_setting(db, key, default="0"):

    result = db.execute(
        text("""
            SELECT value FROM settings
            WHERE key = :key
        """),
        {"key": key}
    ).fetchone()

    if result:
        return result[0]

    return default


# =========================================
# TELEGRAM INIT DATA VERIFICATION
# =========================================

def verify_telegram(init_data):

    if not BOT_TOKEN:
        raise HTTPException(
            status_code=500,
            detail="Telegram bot token is not configured"
        )

    if not init_data:
        raise HTTPException(
            status_code=401,
            detail="Telegram authentication data missing"
        )

    try:

        parsed = dict(parse_qsl(init_data, keep_blank_values=True))

        received_hash = parsed.pop("hash", None)

        if not received_hash:
            raise ValueError("Hash missing")

        parsed.pop("signature", None)

        data_check_string = "\n".join(
            f"{key}={value}"
            for key, value in sorted(parsed.items())
        )

        secret_key = hmac.new(
            b"WebAppData",
            BOT_TOKEN.encode(),
            hashlib.sha256
        ).digest()

        calculated_hash = hmac.new(
            secret_key,
            data_check_string.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            calculated_hash,
            received_hash
        ):
            raise ValueError("Invalid Telegram signature")

        auth_date = int(parsed.get("auth_date", "0"))

        now = int(datetime.now(timezone.utc).timestamp())

        if auth_date <= 0 or now - auth_date > 86400 or auth_date > now + 60:
            raise ValueError("Telegram login expired or invalid")

        user = json.loads(parsed["user"])

        return user

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired Telegram login"
        )


# =========================================
# REFERRAL CODE
# =========================================

def make_referral_code(telegram_id):

    return "NX" + str(telegram_id)


# =========================================
# AUTH REQUEST
# =========================================

class AuthRequest(BaseModel):

    initData: str

    referral_code: str | None = None


@app.post("/api/auth/telegram")
def telegram_login(data: AuthRequest):

    telegram_user = verify_telegram(data.initData)

    telegram_id = int(telegram_user["id"])

    username = telegram_user.get("username", "")

    first_name = telegram_user.get("first_name", "")

    referral_code = make_referral_code(telegram_id)

    with engine.begin() as db:

        existing = db.execute(
            text("""
                SELECT telegram_id
                FROM users
                WHERE telegram_id = :uid
            """),
            {"uid": telegram_id}
        ).fetchone()

        if existing:

            db.execute(
                text("""
                    UPDATE users
                    SET username = :username,
                        first_name = :first_name
                    WHERE telegram_id = :uid
                """),
                {
                    "uid": telegram_id,
                    "username": username,
                    "first_name": first_name
                }
            )

        else:

            db.execute(
                text("""
                    INSERT INTO users (
                        telegram_id,
                        username,
                        first_name,
                        balance,
                        total_earned,
                        referral_code
                    )
                    VALUES (
                        :uid,
                        :username,
                        :first_name,
                        0,
                        0,
                        :referral_code
                    )
                """),
                {
                    "uid": telegram_id,
                    "username": username,
                    "first_name": first_name,
                    "referral_code": referral_code
                }
            )

            # Referral reward
            if data.referral_code:

                enabled = get_setting(
                    db,
                    "referral_enabled",
                    "1"
                )

                if enabled == "1":

                    referrer = db.execute(
                        text("""
                            SELECT telegram_id
                            FROM users
                            WHERE referral_code = :code
                        """),
                        {"code": data.referral_code}
                    ).fetchone()

                    if referrer and int(referrer[0]) != telegram_id:

                        bonus = Decimal(
                            get_setting(db, "referral_bonus", "5")
                        )

                        if bonus > 0:

                            referrer_id = int(referrer[0])

                            db.execute(
                                text("""
                                    UPDATE users
                                    SET balance = balance + :bonus,
                                        total_earned = total_earned + :bonus,
                                        referrals_count = referrals_count + 1
                                    WHERE telegram_id = :uid
                                """),
                                {
                                    "bonus": bonus,
                                    "uid": referrer_id
                                }
                            )

                            db.execute(
                                text("""
                                    INSERT INTO transactions (
                                        telegram_id,
                                        type,
                                        amount,
                                        description
                                    )
                                    VALUES (
                                        :uid,
                                        'referral',
                                        :amount,
                                        'Referral bonus'
                                    )
                                """),
                                {
                                    "uid": referrer_id,
                                    "amount": bonus
                                }
                            )

                            db.execute(
                                text("""
                                    UPDATE users
                                    SET referred_by = :referrer
                                    WHERE telegram_id = :uid
                                """),
                                {
                                    "referrer": referrer_id,
                                    "uid": telegram_id
                                }
                            )

        user = db.execute(
            text("""
                SELECT
                    telegram_id,
                    username,
                    first_name,
                    balance,
                    total_earned,
                    referral_code,
                    referrals_count
                FROM users
                WHERE telegram_id = :uid
            """),
            {"uid": telegram_id}
        ).mappings().first()

        return {
            "success": True,
            "message": "Login successful",
            "user": dict(user)
        }


# =========================================
# AUTHENTICATED USER HELPER
# =========================================

class UserRequest(BaseModel):

    initData: str


def authenticated_user(init_data):

    telegram_user = verify_telegram(init_data)

    return int(telegram_user["id"])


# =========================================
# USER SUMMARY
# =========================================

@app.post("/api/user/summary")
def user_summary(data: UserRequest):

    uid = authenticated_user(data.initData)

    with engine.connect() as db:

        user = db.execute(
            text("""
                SELECT
                    telegram_id,
                    username,
                    first_name,
                    balance,
                    total_earned,
                    referral_code,
                    referrals_count
                FROM users
                WHERE telegram_id = :uid
            """),
            {"uid": uid}
        ).mappings().first()

        if not user:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        return {
            "success": True,
            "user": dict(user)
        }


# =========================================
# TRANSACTION HISTORY
# =========================================

@app.post("/api/user/transactions")
def user_transactions(data: UserRequest):

    uid = authenticated_user(data.initData)

    with engine.connect() as db:

        rows = db.execute(
            text("""
                SELECT
                    id,
                    type,
                    amount,
                    description,
                    created_at
                FROM transactions
                WHERE telegram_id = :uid
                ORDER BY id DESC
                LIMIT 50
            """),
            {"uid": uid}
        ).mappings().all()

        return {
            "success": True,
            "transactions": [
                dict(row) for row in rows
            ]
        }


# =========================================
# DAILY BONUS
# =========================================

@app.post("/api/bonus/daily")
def daily_bonus(data: UserRequest):

    uid = authenticated_user(data.initData)

    with engine.begin() as db:

        enabled = get_setting(
            db,
            "daily_bonus_enabled",
            "1"
        )

        if enabled != "1":
            raise HTTPException(
                status_code=403,
                detail="Daily bonus is disabled"
            )

        today = date.today()

        user = db.execute(
            text("""
                SELECT balance, daily_bonus_date
                FROM users
                WHERE telegram_id = :uid
                FOR UPDATE
            """),
            {"uid": uid}
        ).mappings().first()

        if not user:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        if user["daily_bonus_date"] == today:
            raise HTTPException(
                status_code=400,
                detail="Daily bonus already claimed today"
            )

        bonus = Decimal(
            get_setting(db, "daily_bonus", "1")
        )

        if bonus <= 0:
            raise HTTPException(
                status_code=400,
                detail="Invalid bonus amount"
            )

        db.execute(
            text("""
                UPDATE users
                SET balance = balance + :bonus,
                    total_earned = total_earned + :bonus,
                    daily_bonus_date = :today
                WHERE telegram_id = :uid
            """),
            {
                "bonus": bonus,
                "today": today,
                "uid": uid
            }
        )

        db.execute(
            text("""
                INSERT INTO transactions (
                    telegram_id,
                    type,
                    amount,
                    description
                )
                VALUES (
                    :uid,
                    'daily_bonus',
                    :amount,
                    'Daily login bonus'
                )
            """),
            {
                "uid": uid,
                "amount": bonus
            }
        )

        return {
            "success": True,
            "message": "Daily bonus claimed",
            "bonus": float(bonus)
        }


# =========================================
# WITHDRAW REQUEST
# =========================================

class WithdrawRequest(BaseModel):

    initData: str

    amount: Decimal = Field(gt=0)

    method: str

    account_number: str = Field(min_length=5, max_length=100)


@app.post("/api/withdraw")
def withdraw_request(data: WithdrawRequest):

    uid = authenticated_user(data.initData)

    allowed_methods = [
        "bKash",
        "Nagad",
        "Rocket"
    ]

    if data.method not in allowed_methods:
        raise HTTPException(
            status_code=400,
            detail="Invalid payment method"
        )

    with engine.begin() as db:

        minimum = Decimal(
            get_setting(db, "min_withdraw", "50")
        )

        if data.amount < minimum:
            raise HTTPException(
                status_code=400,
                detail=f"Minimum withdrawal is {minimum} BDT"
            )

        user = db.execute(
            text("""
                SELECT balance
                FROM users
                WHERE telegram_id = :uid
                FOR UPDATE
            """),
            {"uid": uid}
        ).fetchone()

        if not user:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        balance = Decimal(str(user[0]))

        if balance < data.amount:
            raise HTTPException(
                status_code=400,
                detail="Insufficient balance"
            )

        db.execute(
            text("""
                UPDATE users
                SET balance = balance - :amount
                WHERE telegram_id = :uid
            """),
            {
                "amount": data.amount,
                "uid": uid
            }
        )

        result = db.execute(
            text("""
                INSERT INTO withdrawals (
                    telegram_id,
                    amount,
                    method,
                    account_number,
                    status
                )
                VALUES (
                    :uid,
                    :amount,
                    :method,
                    :account,
                    'pending'
                )
                RETURNING id
            """),
            {
                "uid": uid,
                "amount": data.amount,
                "method": data.method,
                "account": data.account_number
            }
        )

        withdrawal_id = result.scalar_one()

        db.execute(
            text("""
                INSERT INTO transactions (
                    telegram_id,
                    type,
                    amount,
                    description
                )
                VALUES (
                    :uid,
                    'withdraw',
                    :amount,
                    'Withdrawal request submitted'
                )
            """),
            {
                "uid": uid,
                "amount": -data.amount
            }
        )

        return {
            "success": True,
            "message": "Withdrawal request submitted",
            "withdrawal_id": withdrawal_id
        }


# =========================================
# ADMIN AUTHENTICATION
# =========================================

def verify_admin(api_key):

    if not ADMIN_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="Admin API key is not configured"
        )

    if not api_key or not hmac.compare_digest(
        api_key,
        ADMIN_API_KEY
    ):
        raise HTTPException(
            status_code=403,
            detail="Admin access denied"
        )


# =========================================
# ADMIN OVERVIEW
# =========================================

@app.get("/api/admin/overview")
def admin_overview(
    x_admin_key: str = Header(None)
):

    verify_admin(x_admin_key)

    with engine.connect() as db:

        users = db.execute(
            text("SELECT COUNT(*) FROM users")
        ).scalar()

        pending = db.execute(
            text("""
                SELECT COUNT(*)
                FROM withdrawals
                WHERE status = 'pending'
            """)
        ).scalar()

        balance = db.execute(
            text("""
                SELECT COALESCE(SUM(balance), 0)
                FROM users
            """)
        ).scalar()

        return {
            "success": True,
            "total_users": users,
            "pending_withdrawals": pending,
            "total_user_balance": float(balance)
        }


# =========================================
# ADMIN SETTINGS
# =========================================

class AdminSettingRequest(BaseModel):

    key: str

    value: str


@app.post("/api/admin/settings")
def admin_update_setting(
    data: AdminSettingRequest,
    x_admin_key: str = Header(None)
):

    verify_admin(x_admin_key)

    allowed_settings = [
        "referral_bonus",
        "daily_bonus",
        "min_withdraw",
        "referral_enabled",
        "daily_bonus_enabled"
    ]

    if data.key not in allowed_settings:
        raise HTTPException(
            status_code=400,
            detail="Invalid setting"
        )

    if data.key in [
        "referral_bonus",
        "daily_bonus",
        "min_withdraw"
    ]:
        try:
            if Decimal(data.value) < 0:
                raise ValueError()
        except Exception:
            raise HTTPException(
                status_code=400,
                detail="Invalid amount"
            )

    if data.key in [
        "referral_enabled",
        "daily_bonus_enabled"
    ] and data.value not in ["0", "1"]:
        raise HTTPException(
            status_code=400,
            detail="Value must be 0 or 1"
        )

    with engine.begin() as db:

        db.execute(
            text("""
                INSERT INTO settings (key, value)
                VALUES (:key, :value)
                ON CONFLICT (key)
                DO UPDATE SET value = EXCLUDED.value
            """),
            {
                "key": data.key,
                "value": data.value
            }
        )

    return {
        "success": True,
        "message": "Setting updated"
    }


# =========================================
# ADMIN ADD / REMOVE BALANCE
# =========================================

class AdminBalanceRequest(BaseModel):

    telegram_id: int

    amount: Decimal = Field(gt=0)

    action: str

    note: str = "Admin balance adjustment"


@app.post("/api/admin/balance")
def admin_balance(
    data: AdminBalanceRequest,
    x_admin_key: str = Header(None)
):

    verify_admin(x_admin_key)

    if data.action not in ["add", "subtract"]:
        raise HTTPException(
            status_code=400,
            detail="Action must be add or subtract"
        )

    with engine.begin() as db:

        user = db.execute(
            text("""
                SELECT balance
                FROM users
                WHERE telegram_id = :uid
                FOR UPDATE
            """),
            {"uid": data.telegram_id}
        ).fetchone()

        if not user:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        if data.action == "subtract":

            if Decimal(str(user[0])) < data.amount:
                raise HTTPException(
                    status_code=400,
                    detail="Insufficient user balance"
                )

            change = -data.amount

        else:
            change = data.amount

        db.execute(
            text("""
                UPDATE users
                SET balance = balance + :amount,
                    total_earned = total_earned + :earned
                WHERE telegram_id = :uid
            """),
            {
                "amount": change,
                "earned": max(change, Decimal("0")),
                "uid": data.telegram_id
            }
        )

        db.execute(
            text("""
                INSERT INTO transactions (
                    telegram_id,
                    type,
                    amount,
                    description
                )
                VALUES (
                    :uid,
                    'admin_adjustment',
                    :amount,
                    :note
                )
            """),
            {
                "uid": data.telegram_id,
                "amount": change,
                "note": data.note
            }
        )

    return {
        "success": True,
        "message": "Balance updated"
    }


# =========================================
# ADMIN WITHDRAWAL LIST
# =========================================

@app.get("/api/admin/withdrawals")
def admin_withdrawals(
    status: str = "pending",
    x_admin_key: str = Header(None)
):

    verify_admin(x_admin_key)

    if status not in ["pending", "approved", "rejected"]:
        raise HTTPException(
            status_code=400,
            detail="Invalid withdrawal status"
        )

    with engine.connect() as db:

        rows = db.execute(
            text("""
                SELECT *
                FROM withdrawals
                WHERE status = :status
                ORDER BY id DESC
                LIMIT 100
            """),
            {"status": status}
        ).mappings().all()

        return {
            "success": True,
            "withdrawals": [
                dict(row) for row in rows
            ]
        }


# =========================================
# ADMIN APPROVE / REJECT WITHDRAWAL
# =========================================

class WithdrawalDecision(BaseModel):

    action: str


@app.post("/api/admin/withdrawals/{withdrawal_id}/decision")
def admin_withdrawal_decision(
    withdrawal_id: int,
    data: WithdrawalDecision,
    x_admin_key: str = Header(None)
):

    verify_admin(x_admin_key)

    if data.action not in ["approve", "reject"]:
        raise HTTPException(
            status_code=400,
            detail="Action must be approve or reject"
        )

    with engine.begin() as db:

        withdrawal = db.execute(
            text("""
                SELECT *
                FROM withdrawals
                WHERE id = :wid
                FOR UPDATE
            """),
            {"wid": withdrawal_id}
        ).mappings().first()

        if not withdrawal:
            raise HTTPException(
                status_code=404,
                detail="Withdrawal not found"
            )

        if withdrawal["status"] != "pending":
            raise HTTPException(
                status_code=400,
                detail="Withdrawal already processed"
            )

        if data.action == "approve":

            db.execute(
                text("""
                    UPDATE withdrawals
                    SET status = 'approved'
                    WHERE id = :wid
                """),
                {"wid": withdrawal_id}
            )

        else:

            amount = withdrawal["amount"]

            uid = withdrawal["telegram_id"]

            db.execute(
                text("""
                    UPDATE users
                    SET balance = balance + :amount
                    WHERE telegram_id = :uid
                """),
                {
                    "amount": amount,
                    "uid": uid
                }
            )

            db.execute(
                text("""
                    UPDATE withdrawals
                    SET status = 'rejected'
                    WHERE id = :wid
                """),
                {"wid": withdrawal_id}
            )

            db.execute(
                text("""
                    INSERT INTO transactions (
                        telegram_id,
                        type,
                        amount,
                        description
                    )
                    VALUES (
                        :uid,
                        'withdraw_refund',
                        :amount,
                        'Withdrawal rejected - amount refunded'
                    )
                """),
                {
                    "uid": uid,
                    "amount": amount
                }
            )

    return {
        "success": True,
        "message": f"Withdrawal {data.action}d successfully"
    }


# =========================================
# BASIC ROUTES
# =========================================

@app.get("/")
def home():

    return {
        "success": True,
        "status": "online",
        "app": "NexaEarn",
        "version": "3.0.0",
        "message": "NexaEarn API is running"
    }


@app.get("/health")
def health():

    return {
        "success": True,
        "status": "healthy"
    }


@app.get("/health/db")
def database_health():

    try:

        with engine.connect() as db:
            db.execute(text("SELECT 1"))

        return {
            "success": True,
            "status": "connected",
            "database": "PostgreSQL"
        }

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )


@app.get("/api")
def api_info():

    return {
        "success": True,
        "app": "NexaEarn",
        "version": "3.0.0",
        "currency": "BDT"
    }
