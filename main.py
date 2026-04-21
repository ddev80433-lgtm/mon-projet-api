from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import create_engine, Column, Integer, String, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from jose import JWTError, jwt
from passlib.context import CryptContext
from dotenv import load_dotenv
import os

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()
pwd_context = CryptContext(schemes=["bcrypt"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

app = FastAPI()

class User(Base):
    __tablename__ = "users"
    id       = Column(Integer, primary_key=True, index=True)
    email    = Column(String, unique=True)
    password = Column(String)

class Task(Base):
    __tablename__ = "tasks"
    id      = Column(Integer, primary_key=True, index=True)
    title   = Column(String)
    done    = Column(Boolean, default=False)
    user_id = Column(Integer)

Base.metadata.create_all(bind=engine)

@app.get("/health")
def health_check():
    return {"status": "ok"}

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("user_id")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Token invalide")
        return user_id
    except JWTError:
        raise HTTPException(status_code=401, detail="Token invalide")

@app.post("/register")
def register(email: str, password: str):
    db = SessionLocal()
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email déjà utilisé")
    hashed = pwd_context.hash(password)
    user = User(email=email, password=hashed)
    db.add(user)
    db.commit()
    db.refresh(user)
    db.close()
    return {"message": "Compte créé !"}

@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    db = SessionLocal()
    user = db.query(User).filter(User.email == form_data.username).first()
    db.close()
    if not user or not pwd_context.verify(form_data.password, user.password):
        raise HTTPException(status_code=401, detail="Email ou mot de passe incorrect")
    token = jwt.encode({"user_id": user.id}, SECRET_KEY, algorithm=ALGORITHM)
    return {"access_token": token, "token_type": "bearer"}

@app.get("/tasks")
def get_tasks(user_id: int = Depends(get_current_user)):
    db = SessionLocal()
    tasks = db.query(Task).filter(Task.user_id == user_id).all()
    db.close()
    return tasks

@app.post("/tasks")
def create_task(title: str, user_id: int = Depends(get_current_user)):
    db = SessionLocal()
    task = Task(title=title, done=False, user_id=user_id)
    db.add(task)
    db.commit()
    db.refresh(task)
    db.close()
    return task

@app.put("/tasks/{id}")
def complete_task(id: int, user_id: int = Depends(get_current_user)):
    db = SessionLocal()
    task = db.query(Task).filter(Task.id == id, Task.user_id == user_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Tâche introuvable")
    task.done = True
    db.commit()
    db.refresh(task)
    db.close()
    return task

@app.delete("/tasks/{id}")
def delete_task(id: int, user_id: int = Depends(get_current_user)):
    db = SessionLocal()
    task = db.query(Task).filter(Task.id == id, Task.user_id == user_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Tâche introuvable")
    db.delete(task)
    db.commit()
    db.close()
    return {"message": "Tâche supprimée"}