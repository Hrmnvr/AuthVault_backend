import secrets
import sqlite3
import json
import re
import os
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext

# 1. LOAD OR CREATE CONFIGURATION
def get_config():
    config_path = "config.json"
    if not os.path.exists(config_path):
        cfg = {
            "security": {
                "min_password_length": 8,
                "require_api_key": True,
                "require_special_chars": True,
                "require_capitals": True
            },
            "server": {
                "port": 8000
            },
            "database": {
                "db_name": "vault.db"
            }
        }
        with open(config_path, "w") as f:
            json.dump(cfg, f, indent=4)
        return cfg
    with open(config_path, "r") as f:
        return json.load(f)

CONFIG = get_config()

# Generate a fresh API key for this session
DYNAMIC_API_KEY = secrets.token_urlsafe(16)

# Setup Argon2 hashing
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

app = FastAPI(title="AuthVault Server")

# Allow all origins for easier frontend-to-backend connection across systems
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# 2. DATABASE INIT
def init_db():
    db_path = CONFIG.get("database", {}).get("db_name", "vault.db")
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        email TEXT UNIQUE,
        password_hash TEXT
    )''')
    conn.commit()
    return conn

db_conn = init_db()

# 3. SCHEMAS
class AuthRequest(BaseModel):
    username: str = None
    email: EmailStr
    password: str

# 4. VALIDATOR
def validate_pass(password: str):
    rules = CONFIG["security"]
    if len(password) < rules["min_password_length"]:
        raise HTTPException(400, f"Password too short (Min {rules['min_password_length']})")
    if rules["require_special_chars"] and not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        raise HTTPException(400, "Password needs a special character.")
    if rules.get("require_capitals") and not re.search(r"[A-Z]", password):
        raise HTTPException(400, "Password needs an uppercase letter.")

# 5. ENDPOINTS
@app.post("/signup")
async def signup(req: AuthRequest, x_api_key: str = Header(None)):
    if CONFIG["security"]["require_api_key"] and x_api_key != DYNAMIC_API_KEY:
        raise HTTPException(403, "Invalid API Key")
    
    validate_pass(req.password)
    hashed = pwd_context.hash(req.password)
    
    try:
        cursor = db_conn.cursor()
        cursor.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", 
                       (req.username, req.email, hashed))
        db_conn.commit()
        return {"status": "success", "message": "User registered"}
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Email already exists")

@app.post("/login")
async def login(req: AuthRequest, x_api_key: str = Header(None)):
    if CONFIG["security"]["require_api_key"] and x_api_key != DYNAMIC_API_KEY:
        raise HTTPException(403, "Invalid API Key")
    
    cursor = db_conn.cursor()
    cursor.execute("SELECT password_hash, username FROM users WHERE email = ?", (req.email,))
    user = cursor.fetchone()
    
    if user and pwd_context.verify(req.password, user[0]):
        return {"status": "success", "username": user[1]}
    
    raise HTTPException(401, "Invalid email or password")

if __name__ == "__main__":
    import uvicorn
    print("\n" + "═"*50)
    print(f" 🔐 AUTHVAULT BACKEND IS ACTIVE")
    print(f" 🌐 SERVER PORT: {CONFIG['server']['port']}")
    if CONFIG["security"]["require_api_key"]:
        print(f" 🔑 YOUR API KEY: {DYNAMIC_API_KEY}")
        print(f" ⚠️  Provide this Key and your URL to the Frontend user.")
    print(" ═"*50 + "\n")
    uvicorn.run(app, host="0.0.0.0", port=CONFIG["server"]["port"])