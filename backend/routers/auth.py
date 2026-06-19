"""V Hunt Authentication"""
from fastapi import APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import bcrypt
import jwt
import aiosqlite
from datetime import datetime, timedelta
from core.config import settings
from core.database import get_db

router = APIRouter()
security = HTTPBearer()

class LoginRequest(BaseModel):
    username: str
    password: str

def create_token(user_id: int, username: str, role: str) -> str:
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=24),
        "iat": datetime.utcnow()
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, settings.SECRET_KEY, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

@router.post("/login")
async def login(req: LoginRequest):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM users WHERE username=?", (req.username,)) as cur:
            user = await cur.fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    try:
        valid = bcrypt.checkpw(req.password.encode(), user["password_hash"].encode())
    except Exception:
        valid = False
    if not valid:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_token(user["id"], user["username"], user["role"])
    async with aiosqlite.connect(settings.DB_PATH) as db:
        await db.execute("UPDATE users SET last_login=? WHERE id=?", (datetime.utcnow(), user["id"]))
        await db.commit()
    return {"token": token, "username": user["username"], "role": user["role"]}

@router.get("/me")
async def me(user=Depends(verify_token)):
    return {"username": user["username"], "role": user["role"]}
