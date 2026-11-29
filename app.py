import json
import os
from datetime import datetime, timezone
from typing import Any, Optional

import psycopg2
from psycopg2.extras import Json, RealDictCursor
from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

APP_NAME = "SGTE API"
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
TOKEN_MAX_AGE = int(os.getenv("TOKEN_MAX_AGE", "604800"))  # 7 dias

if not SECRET_KEY:
    # Para produção, configure SECRET_KEY nas variáveis do Render.
    SECRET_KEY = os.urandom(32).hex()

app = FastAPI(title=APP_NAME, version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Em produção, restrinja ao domínio do frontend.
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

serializer = URLSafeTimedSerializer(SECRET_KEY, salt="sgte-session")


def get_connection():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="DATABASE_URL não configurada no Render.")
    try:
        return psycopg2.connect(DATABASE_URL, sslmode="require", connect_timeout=15)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Falha ao conectar ao Neon: {exc}")


def default_database() -> dict:
    return {
        "routes": [], "stops": [], "issues": [], "buses": [],
        "users": [
            {"id": "sgte-admin-default", "name": "Administrador SGTE",
             "login": "admin", "password": "admin123", "role": "admin",
             "active": True, "busId": ""}
        ],
        "feedback": [], "driverJourneys": {}, "driverJourneyHistory": [],
        "tracking": {}, "settings": {}
    }


def init_db():
    conn = get_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS sgte_app_state (
                        id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
                        data JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cur.execute("SELECT data FROM sgte_app_state WHERE id = 1")
                row = cur.fetchone()
                if row is None:
                    cur.execute(
                        "INSERT INTO sgte_app_state (id, data) VALUES (1, %s)",
                        (Json(default_database()),)
                    )
                else:
                    state = row[0]
                    if isinstance(state, str):
                        state = json.loads(state)
                    if not isinstance(state, dict):
                        state = default_database()
                    state.setdefault("users", [])
                    defaults = default_database()["users"]
                    if not any(str(u.get("login", "")).lower() == "admin" for u in state["users"]):
                        state["users"].extend(defaults)
                    for key, value in default_database().items():
                        state.setdefault(key, value)
                    cur.execute(
                        "UPDATE sgte_app_state SET data=%s, updated_at=NOW() WHERE id=1",
                        (Json(state),)
                    )
    finally:
        conn.close()


@app.on_event("startup")
def startup():
    init_db()


def read_state() -> dict:
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT data FROM sgte_app_state WHERE id=1")
            row = cur.fetchone()
            if not row:
                return default_database()
            data = row[0]
            if isinstance(data, str):
                data = json.loads(data)
            return data if isinstance(data, dict) else default_database()
    finally:
        conn.close()


def write_state(data: dict):
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="O campo data precisa ser um objeto JSON.")
    # Mantém a estrutura original usada pelo INDEX.html e não descarta coleções existentes.
    base = default_database()
    for key, value in base.items():
        data.setdefault(key, value)
    conn = get_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO sgte_app_state (id, data, updated_at)
                    VALUES (1, %s, NOW())
                    ON CONFLICT (id) DO UPDATE
                    SET data=EXCLUDED.data, updated_at=NOW()
                """, (Json(data),))
    finally:
        conn.close()


def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Sessão não autenticada.")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = serializer.loads(token, max_age=TOKEN_MAX_AGE)
    except SignatureExpired:
        raise HTTPException(status_code=401, detail="Sessão expirada. Entre novamente.")
    except BadSignature:
        raise HTTPException(status_code=401, detail="Token de sessão inválido.")
    state = read_state()
    user = next((u for u in state.get("users", [])
                 if str(u.get("id")) == str(payload.get("user_id"))), None)
    if not user or user.get("active") is False:
        raise HTTPException(status_code=401, detail="Usuário inexistente ou inativo.")
    return {"id": user.get("id"), "login": user.get("login"),
            "name": user.get("name"), "role": user.get("role")}


class LoginBody(BaseModel):
    login: str
    password: str
    role: str


class RegisterBody(BaseModel):
    name: str
    login: str
    password: str
    role: str = "student"
    busId: str = ""


class DataBody(BaseModel):
    data: dict[str, Any] = Field(default_factory=dict)


@app.get("/")
def root():
    return {"service": APP_NAME, "status": "online", "database": "Neon PostgreSQL"}


@app.get("/health")
def health():
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
        return {"status": "ok", "database": "connected"}
    finally:
        conn.close()


@app.post("/api/login")
def login(body: LoginBody):
    state = read_state()
    login_name = body.login.strip().lower()
    user = next((u for u in state.get("users", [])
                 if str(u.get("login", "")).lower() == login_name
                 and str(u.get("password", "")) == body.password
                 and str(u.get("role", "")) == body.role
                 and u.get("active", True) is not False), None)
    if not user:
        raise HTTPException(status_code=401, detail="Usuário ou senha inválidos para a modalidade escolhida, ou usuário inativo.")
    token = serializer.dumps({"user_id": user.get("id")})
    safe_user = {k: user.get(k) for k in ("id", "name", "login", "role", "busId", "active")}
    return {"access_token": token, "token_type": "bearer", "user": safe_user, "data": state}


@app.get("/api/me")
def me(user: dict = Depends(get_current_user)):
    return {"user": user}


@app.get("/api/data")
def get_data(user: dict = Depends(get_current_user)):
    return {"data": read_state(), "updated_at": datetime.now(timezone.utc).isoformat()}


@app.put("/api/data")
def put_data(body: DataBody, user: dict = Depends(get_current_user)):
    write_state(body.data)
    return {"ok": True, "message": "Dados sincronizados com o Neon."}


@app.post("/api/register")
def register(body: RegisterBody):
    name, login_name = body.name.strip(), body.login.strip().lower()
    if not name or not login_name or not body.password:
        raise HTTPException(status_code=400, detail="Preencha nome, usuário e senha.")
    if body.role not in ("student", "driver"):
        raise HTTPException(status_code=403, detail="O cadastro público permite apenas Aluno ou Motorista.")
    state = read_state()
    if any(str(u.get("login", "")).lower() == login_name for u in state.get("users", [])):
        raise HTTPException(status_code=409, detail="Este nome de usuário já existe. Escolha outro.")
    user = {
        "id": "usr-" + os.urandom(10).hex(), "name": name,
        "login": login_name, "password": body.password, "role": body.role,
        "active": True, "busId": body.busId if body.role == "driver" else ""
    }
    state.setdefault("users", []).append(user)
    write_state(state)
    return {"ok": True, "data": state}


@app.post("/api/tracking/position")
def tracking_position(payload: dict[str, Any], user: dict = Depends(get_current_user)):
    required = ("busId", "lat", "lon")
    if any(k not in payload for k in required):
        raise HTTPException(status_code=400, detail="Informe busId, lat e lon.")
    state = read_state()
    state.setdefault("tracking", {})[str(payload["busId"])] = payload
    for bus in state.get("buses", []):
        if str(bus.get("id")) == str(payload["busId"]):
            bus["lastGps"] = payload
            break
    write_state(state)
    return {"ok": True}


@app.on_event("shutdown")
def shutdown():
    pass
