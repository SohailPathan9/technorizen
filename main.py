
import base64
from datetime import datetime, timedelta

from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from passlib.context import CryptContext
from jose import jwt

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import hashlib
import os

import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()





app = FastAPI()

SECRET_KEY = "123456"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_EMAIL = os.getenv("SMTP_EMAIL")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")





from fastapi import Depends, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError

security = HTTPBearer()

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security)
):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")

        if email is None:
            raise HTTPException(status_code=401, detail="Invalid token")

        return email

    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")



def hash_password(password: str) -> str:
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return pwd_context.hash(digest)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    digest = hashlib.sha256(plain_password.encode("utf-8")).digest()
    return pwd_context.verify(digest, hashed_password)





DATABASE_URL = "sqlite:///./database.db"

engine = create_engine(
    DATABASE_URL, connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    first_name = Column(String)
    last_name = Column(String)
    age = Column(Integer)
    email = Column(String, unique=True, index=True)
    phone = Column(String)
    profile_photo = Column(String)
    hashed_password = Column(String)


Base.metadata.create_all(bind=engine)




def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)




def send_registration_email(to_email: str, first_name: str):
    try:
        msg = MIMEMultipart()
        msg["From"] = SMTP_EMAIL
        msg["To"] = to_email
        msg["Subject"] = "Registration Successful"

        body = f"""
Hi {first_name},

Your account has been successfully created!

You can now log in using your email.

Thanks,
Team
        """

        msg.attach(MIMEText(body, "plain"))

        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT)
        server.starttls()
        server.login(SMTP_EMAIL, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()

    except Exception as e:
        print("Email sending failed:", e)




@app.post("/registration")
def create_user(
    first_name: str = Form(...),
    last_name: str = Form(...),
    age: int = Form(...),
    email: str = Form(...),
    phone: str = Form(...),
    password: str = Form(...),
    profile_photo: UploadFile = File(...)
):
    db = SessionLocal()

    if db.query(User).filter(User.email == email).first():
        db.close()
        raise HTTPException(status_code=400, detail="Email already exists")

    image_bytes = profile_photo.file.read()
    image_base64 = base64.b64encode(image_bytes).decode("utf-8")

    user = User(
        first_name=first_name,
        last_name=last_name,
        age=age,
        email=email,
        phone=phone,
        profile_photo=image_base64,
        hashed_password=hash_password(password)
    )

    db.add(user)
    db.commit()
    db.refresh(user)
    db.close()

    send_registration_email(email, first_name)

    return {
        "message": "User created successfully. Confirmation email sent.",
        "user_id": user.id
    }


@app.post("/login")
def login(email: str = Form(...), password: str = Form(...)):
    db = SessionLocal()
    user = db.query(User).filter(User.email == email).first()

    if not user or not verify_password(password, user.hashed_password):
        db.close()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    db.close()

    access_token = create_access_token({"sub": user.email})

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


@app.get("/users")
def get_users(current_user: str = Depends(get_current_user)):
    db = SessionLocal()
    users = db.query(User).all()
    db.close()

    return [
        {
            "id": u.id,
            "first_name": u.first_name,
            "last_name": u.last_name,
            "age": u.age,
            "email": u.email,
            "phone": u.phone,
            "profile_photo": u.profile_photo
        }
        for u in users
    ]



@app.get("/users/{user_id}")
def get_user(
    user_id: int,
    current_user: str = Depends(get_current_user)
):
    db = SessionLocal()
    user = db.query(User).filter(User.id == user_id).first()
    db.close()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return {
        "id": user.id,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "age": user.age,
        "email": user.email,
        "phone": user.phone,
        "profile_photo": user.profile_photo
    }



@app.put("/users/{user_id}")
def update_user(
    user_id: int,
    first_name: str = Form(...),
    last_name: str = Form(...),
    age: int = Form(...),
    email: str = Form(...),
    phone: str = Form(...),
    password: str = Form(None),
    profile_photo: UploadFile = File(None),
    current_user: str = Depends(get_current_user)
):
    db = SessionLocal()
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        db.close()
        raise HTTPException(status_code=404, detail="User not found")

    if profile_photo:
        image_bytes = profile_photo.file.read()
        user.profile_photo = base64.b64encode(image_bytes).decode("utf-8")

    if password:
        user.hashed_password = hash_password(password)

    user.first_name = first_name
    user.last_name = last_name
    user.age = age
    user.email = email
    user.phone = phone

    db.commit()
    db.close()

    return {"message": "User updated"}



@app.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    current_user: str = Depends(get_current_user)
):
    db = SessionLocal()
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        db.close()
        raise HTTPException(status_code=404, detail="User not found")

    db.delete(user)
    db.commit()
    db.close()

    return {"message": "User deleted"}
