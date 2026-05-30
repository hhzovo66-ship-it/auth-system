from fastapi import FastAPI, HTTPException 
from pydantic import BaseModel 
import uvicorn 
import pymysql 
import bcrypt

#密码工具
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8') # type: ignore
def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8')) # type: ignore

#数据库连接
def get_db():
    return pymysql.connect(  # type: ignore
        host="localhost",
        user="root",
        password="",
        db="auth_db",
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor
    )

#fastapi应用
app = FastAPI(title="ZM FastAPI App")

#请求体定义
class User(BaseModel):
    username: str
    password: str

class LoginRequest(BaseModel):
    username: str
    password: str

#健康检查
@app.get("/ping")
async def ping():
    return {"message": "pong"}

#用户注册
@app.post("/register")
def register(user: User):
    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("SELECT * FROM users WHERE username = %s", (user.username,))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Username already exists")
        hashed_password = hash_password(user.password)
        cursor.execute("INSERT INTO users (username, password_hash) VALUES (%s, %s)", (user.username, hashed_password))
        db.commit()
        return {"message": "User registered successfully"}
    finally:
        db.close()

#用户登录
@app.post("/login")
def login(login_request: LoginRequest): # type: ignore
    db = get_db()
    try:
        cursor = db.cursor()

        cursor.execute("SELECT * FROM users WHERE username = %s", (login_request.username,))
        user = cursor.fetchone()
        if not user:
            raise HTTPException(401, "Invalid username or password")
        if user['locked']: # type: ignore
            raise HTTPException(403, "Account is locked")
        #密码错误
        if not verify_password(login_request.password, user['password_hash']):
            attempts = user['failed_attempts'] + 1 # type: ignore
            cursor.execute(
                "UPDATE users" \
                " SET failed_attempts = %s, "\
                " locked = IF(%s >= 5, 1, locked)" \
                " WHERE username = %s",
                (attempts, attempts, login_request.username)
            )
            db.commit()
            if attempts >= 5:
                raise HTTPException(403, "Account is locked")
            raise HTTPException(401, f"Invalid password({attempts}/5)")
        #登录成功，重置失败次数
        cursor.execute("UPDATE users SET failed_attempts = 0 WHERE username = %s", (login_request.username,))
        db.commit()
        return {"message": "Login successful", "username": user['username']} # type: ignore
    finally:
        db.close()
#解锁账户
class UnlockBody(BaseModel):
    username: str
    admin_key: str

ADMIN_KEY = "your key here"
#curl -X POST http://localhost:8000/unlock \
    #-H "Content-Type: application/json" \
    #-d '{"username":"zm","admin_key":"zm123456"}'
@app.post("/unlock")
def unlock_account(body: UnlockBody):
    if body.admin_key != ADMIN_KEY:
        raise HTTPException(403, "管理员密钥错误")

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute(
            "UPDATE users SET locked = 0, failed_attempts = 0 WHERE username = %s",
            (body.username,),
        )
        if cursor.rowcount == 0:
            raise HTTPException(404, "用户不存在")
        db.commit()
        return {"msg": f"{body.username} 已解锁"}
    finally:
        db.close()
            
 #入口
if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000) # type: ignore               