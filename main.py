import os
import json
import hmac
import hashlib
import time
from urllib.parse import parse_qsl

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError


app = FastAPI(
    title="NexaEarn API",
    description="NexaEarn Telegram Mini App Backend",
    version="2.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://nahedhossen0909-create.github.io"
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"]
)


DATABASE_URL = os.getenv("DATABASE_URL")
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")

engine = None

if DATABASE_URL:
    db_url = DATABASE_URL.replace(
        "postgres://", "postgresql+psycopg://", 1
    ).replace(
        "postgresql://", "postgresql+psycopg://", 1
    )

    engine = create_engine(
        db_url,
        pool_pre_ping=True,
        pool_recycle=300
    )


def create_tables():
    if engine is None:
        return

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS users (
                telegram_id BIGINT PRIMARY KEY,
                username VARCHAR(100),
                first_name VARCHAR(150),
                balance NUMERIC(12,2) NOT NULL DEFAULT 0,
                referral_code VARCHAR(30) UNIQUE,
                referred_by BIGINT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))


@app.on_event("startup")
def startup():
    if engine:
        create_tables()


class TelegramLogin(BaseModel):
    initData: str


def verify_telegram_data(init_data: str):
    if not BOT_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Telegram bot token is not configured"
        )

    try:
        data = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = data.pop("hash", None)

        if not received_hash:
            raise ValueError("Missing hash")

        auth_date = int(data.get("auth_date", "0"))

        if time.time() - auth_date > 86400:
            raise ValueError("Login data expired")

        if auth_date > time.time() + 60:
            raise ValueError("Invalid auth date")

        data_check_string = "\n".join(
            f"{key}={value}"
            for key, value in sorted(data.items())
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

        user = json.loads(data["user"])
        return user

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired Telegram login"
        )


@app.get("/")
def home():
    return {
        "status": "online",
        "app": "NexaEarn",
        "version": "2.0.0"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/health/db")
def database_health():
    if engine is None:
        raise HTTPException(
            status_code=503,
            detail="DATABASE_URL is missing"
        )

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        return {
            "status": "connected",
            "database": "PostgreSQL"
        }

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )


@app.post("/api/auth/telegram")
def telegram_login(payload: TelegramLogin):
    telegram_user = verify_telegram_data(payload.initData)

    telegram_id = telegram_user.get("id")

    if not telegram_id:
        raise HTTPException(
            status_code=400,
            detail="Telegram user ID missing"
        )

    if engine is None:
        raise HTTPException(
            status_code=503,
            detail="Database is not configured"
        )

    username = telegram_user.get("username", "")
    first_name = telegram_user.get("first_name", "User")
    referral_code = f"NX{telegram_id}"

    try:
        with engine.begin() as conn:
            conn.execute(
                text("""
                    INSERT INTO users (
                        telegram_id,
                        username,
                        first_name,
                        referral_code
                    )
                    VALUES (
                        :telegram_id,
                        :username,
                        :first_name,
                        :referral_code
                    )
                    ON CONFLICT (telegram_id)
                    DO UPDATE SET
                        username = EXCLUDED.username,
                        first_name = EXCLUDED.first_name
                """),
                {
                    "telegram_id": telegram_id,
                    "username": username,
                    "first_name": first_name,
                    "referral_code": referral_code
                }
            )

            user = conn.execute(
                text("""
                    SELECT
                        telegram_id,
                        username,
                        first_name,
                        balance,
                        referral_code
                    FROM users
                    WHERE telegram_id = :telegram_id
                """),
                {"telegram_id": telegram_id}
            ).mappings().first()

        return {
            "success": True,
            "user": dict(user)
        }

    except SQLAlchemyError:
        raise HTTPException(
            status_code=500,
            detail="Could not save user"
        )
