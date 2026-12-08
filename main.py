# -*- coding: utf-8 -*-

import os
import json
import hmac
import hashlib
import time
import logging

from urllib.parse import parse_qsl

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from pydantic import BaseModel, Field

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError


# ==========================================
# LOGGING
# ==========================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger("NexaEarn")


# ==========================================
# APP CONFIGURATION
# ==========================================

app = FastAPI(
    title="NexaEarn API",
    description="NexaEarn Telegram Mini App Backend",
    version="2.1.0"
)


# ==========================================
# CORS
# ==========================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://nahedhossen0909-create.github.io"
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"]
)


# ==========================================
# ENVIRONMENT VARIABLES
# ==========================================

DATABASE_URL = os.getenv("DATABASE_URL")
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")


# ==========================================
# DATABASE CONNECTION
# ==========================================

engine = None


def connect_database():

    global engine

    if not DATABASE_URL:
        logger.warning("DATABASE_URL is missing")
        return

    try:

        db_url = DATABASE_URL.strip()

        if db_url.startswith("postgres://"):
            db_url = db_url.replace(
                "postgres://",
                "postgresql+psycopg://",
                1
            )

        elif db_url.startswith("postgresql://"):
            db_url = db_url.replace(
                "postgresql://",
                "postgresql+psycopg://",
                1
            )

        engine = create_engine(
            db_url,
            pool_pre_ping=True,
            pool_recycle=300,
            pool_size=3,
            max_overflow=2
        )

        logger.info("Database engine initialized")

    except Exception:

        logger.exception("Database initialization failed")

        engine = None


connect_database()


# ==========================================
# DATABASE TABLES
# ==========================================

def create_tables():

    if engine is None:
        logger.warning("Database unavailable")
        return

    with engine.begin() as conn:

        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS users (

                telegram_id BIGINT PRIMARY KEY,

                username VARCHAR(100),

                first_name VARCHAR(150),

                balance NUMERIC(12,2)
                    NOT NULL DEFAULT 0,

                referral_code VARCHAR(30) UNIQUE,

                referred_by BIGINT,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )
        """))

    logger.info("Database tables ready")


# ==========================================
# STARTUP
# ==========================================

@app.on_event("startup")
def startup():

    logger.info("Starting NexaEarn API")

    if engine is not None:

        try:
            create_tables()

        except SQLAlchemyError:

            logger.exception(
                "Database table initialization failed"
            )

    else:

        logger.warning(
            "NexaEarn started without database"
        )


# ==========================================
# REQUEST MODELS
# ==========================================

class TelegramLogin(BaseModel):

    initData: str = Field(
        ...,
        min_length=1
    )


# ==========================================
# TELEGRAM LOGIN VERIFICATION
# ==========================================

def verify_telegram_data(init_data: str):

    if not BOT_TOKEN:

        raise HTTPException(
            status_code=503,
            detail="Telegram bot token is not configured"
        )

    try:

        # Parse Telegram initData
        pairs = parse_qsl(
            init_data,
            keep_blank_values=True
        )

        # Reject duplicate parameters
        if len(dict(pairs)) != len(pairs):
            raise ValueError("Duplicate parameters")

        data = dict(pairs)

        # Extract Telegram hash
        received_hash = data.pop("hash", None)

        if not received_hash:
            raise ValueError("Missing hash")

        # Validate authentication date
        auth_date = int(
            data.get("auth_date", "0")
        )

        current_time = int(time.time())

        if auth_date <= 0:
            raise ValueError("Invalid auth date")

        if current_time - auth_date > 86400:
            raise ValueError("Login expired")

        if auth_date > current_time + 60:
            raise ValueError("Future auth date")

        # Create data check string
        data_check_string = "\n".join(
            f"{key}={value}"
            for key, value in sorted(data.items())
        )

        # Telegram secret key
        secret_key = hmac.new(
            b"WebAppData",
            BOT_TOKEN.encode("utf-8"),
            hashlib.sha256
        ).digest()

        # Calculate signature
        calculated_hash = hmac.new(
            secret_key,
            data_check_string.encode("utf-8"),
            hashlib.sha256
        ).hexdigest()

        # Compare signatures
        if not hmac.compare_digest(
            calculated_hash,
            received_hash
        ):
            raise ValueError("Invalid signature")

        # Extract user information
        if "user" not in data:
            raise ValueError("User data missing")

        telegram_user = json.loads(data["user"])

        if not isinstance(telegram_user, dict):
            raise ValueError("Invalid user data")

        telegram_id = int(
            telegram_user.get("id", 0)
        )

        if telegram_id <= 0:
            raise ValueError("Invalid Telegram ID")

        return telegram_user

    except Exception as error:

        logger.warning(
            "Telegram verification failed: %s",
            str(error)
        )

        raise HTTPException(
            status_code=401,
            detail="Invalid or expired Telegram login"
        )


# ==========================================
# HOME
# ==========================================

@app.get("/")
def home():

    return {
        "success": True,
        "status": "online",
        "app": "NexaEarn",
        "version": "2.1.0",
        "message": "NexaEarn API is running"
    }


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    return {
        "success": True,
        "status": "healthy",
        "app": "NexaEarn"
    }


# ==========================================
# DATABASE HEALTH
# ==========================================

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
            "success": True,
            "status": "connected",
            "database": "PostgreSQL"
        }

    except SQLAlchemyError:

        logger.exception(
            "Database health check failed"
        )

        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )


# ==========================================
# TELEGRAM AUTHENTICATION
# ==========================================

@app.post("/api/auth/telegram")
def telegram_login(payload: TelegramLogin):

    # Verify Telegram login
    telegram_user = verify_telegram_data(
        payload.initData
    )

    telegram_id = int(
        telegram_user["id"]
    )

    username = telegram_user.get(
        "username", ""
    )

    first_name = telegram_user.get(
        "first_name", "User"
    )

    referral_code = f"NX{telegram_id}"

    # Database check
    if engine is None:

        raise HTTPException(
            status_code=503,
            detail="Database is not configured"
        )

    try:

        with engine.begin() as conn:

            # Create or update user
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

            # Get user information
            user = conn.execute(
                text("""
                    SELECT

                        telegram_id,
                        username,
                        first_name,
                        balance,
                        referral_code,
                        referred_by,
                        created_at

                    FROM users

                    WHERE telegram_id = :telegram_id

                """),

                {
                    "telegram_id": telegram_id
                }

            ).mappings().first()

        if not user:

            raise HTTPException(
                status_code=500,
                detail="User could not be retrieved"
            )

        logger.info(
            "User authenticated: %s",
            telegram_id
        )

        return {
            "success": True,
            "message": "Login successful",
            "user": dict(user)
        }

    except HTTPException:
        raise

    except SQLAlchemyError:

        logger.exception(
            "User database operation failed"
        )

        raise HTTPException(
            status_code=500,
            detail="Could not save user"
        )


# ==========================================
# API INFORMATION
# ==========================================

@app.get("/api")
def api_info():

    return {
        "app": "NexaEarn",
        "version": "2.1.0",
        "endpoints": [
            "/",
            "/health",
            "/health/db",
            "/api/auth/telegram",
            "/docs"
        ]
    }


# ==========================================
# END
# ==========================================
