import os
from datetime import datetime
from pathlib import Path

from sqlalchemy import Column, DateTime, Integer, String, create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.pool import StaticPool

SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite://")

Base = declarative_base()


class ScanResultDB(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_type = Column(String, index=True)
    target = Column(String)
    risk_score = Column(Integer)
    classification = Column(String)
    summary = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)


def create_sqlite_engine(database_url: str):
    if database_url in {"sqlite://", "sqlite:///:memory:"}:
        return create_memory_engine()

    if database_url.startswith("sqlite:///") and database_url != "sqlite:///:memory:":
        db_path = Path(database_url.replace("sqlite:///", "", 1))
        if db_path.parent != Path("."):
            db_path.parent.mkdir(parents=True, exist_ok=True)

    return create_engine(database_url, connect_args={"check_same_thread": False})


def create_memory_engine():
    return create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


engine = create_sqlite_engine(SQLALCHEMY_DATABASE_URL)

try:
    Base.metadata.create_all(bind=engine)
except OperationalError as exc:
    print(f"Warning: file-backed SQLite failed ({exc}). Falling back to in-memory database.")
    engine = create_memory_engine()
    Base.metadata.create_all(bind=engine)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
