from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request as UrlRequest, urlopen
from uuid import uuid4

from fastapi import FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeSerializer
from sqlalchemy import Boolean, DateTime, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
TEMPLATES_DIR = BASE_DIR / "app" / "templates"
STATIC_DIR = BASE_DIR / "app" / "static"

DB_URL = os.getenv("PINCLIP_DB_URL", f"sqlite:///{DATA_DIR / 'pinclip.db'}")
STORAGE_DIR = Path(os.getenv("PINCLIP_STORAGE_DIR", str(DATA_DIR / 'storage')))
MAX_ITEMS = int(os.getenv("PINCLIP_MAX_ITEMS", "30"))
RETENTION_HOURS = int(os.getenv("PINCLIP_RETENTION_HOURS", "168"))
MAX_ATTACHMENT_MB = int(os.getenv("PINCLIP_MAX_ATTACHMENT_MB", "20"))
SECRET_KEY = os.getenv("PINCLIP_SECRET_KEY", "change-me")
CLEANUP_INTERVAL_SECONDS = max(60, int(os.getenv("PINCLIP_CLEANUP_INTERVAL_SECONDS", "3600")))
PUBLIC_BASE_URL = (os.getenv("PINCLIP_PUBLIC_BASE_URL") or "").strip().rstrip("/")
MAX_ATTACHMENT_BYTES = MAX_ATTACHMENT_MB * 1024 * 1024
UTC = timezone.utc
delete_token_signer = URLSafeSerializer(SECRET_KEY, salt="pinclip-delete")

DATA_DIR.mkdir(parents=True, exist_ok=True)
STORAGE_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

engine = create_engine(DB_URL, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)


class Base(DeclarativeBase):
    pass


class Clip(Base):
    __tablename__ = "clips"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    access_code: Mapped[str] = mapped_column(String(2), index=True)
    device_name: Mapped[str] = mapped_column(String(120), default="")
    content: Mapped[str] = mapped_column(Text)
    is_protected: Mapped[bool] = mapped_column(Boolean, default=False)
    password_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    needs_password: Mapped[bool] = mapped_column(Boolean, default=False)
    view_limit: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    view_count: Mapped[int] = mapped_column(Integer, default=0)
    attachment_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    attachment_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    attachment_size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


def now_utc() -> datetime:
    # Keep DB comparisons stable on SQLite by using naive UTC datetime.
    return datetime.now(UTC).replace(tzinfo=None)


def as_utc_naive(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def generate_access_code() -> str:
    return f"{secrets.randbelow(100):02d}"


def hash_password(password: str) -> str:
    return hashlib.sha256(f"{SECRET_KEY}:{password}".encode()).hexdigest()


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    if not password_hash:
        return False
    return secrets.compare_digest(hash_password(password), password_hash)


def guess_device_name(request: Request) -> str:
    explicit = (request.headers.get("x-device-name") or request.headers.get("x-device") or "").strip()
    if explicit:
        return explicit[:120]

    user_agent = (request.headers.get("user-agent") or "").strip()
    if not user_agent:
        return ""

    ua = user_agent.lower()
    if "iphone" in ua:
        return "iPhone"
    if "ipad" in ua:
        return "iPad"
    if "android" in ua:
        return "Android"
    if "mac os x" in ua or "macintosh" in ua:
        return "Mac"
    if "windows" in ua:
        return "Windows PC"
    if "linux" in ua:
        return "Linux"
    return ""


def extract_client_ip(request: Request) -> str:
    forwarded_for = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    candidate = forwarded_for or real_ip or (request.client.host if request.client else "")
    if not candidate:
        return ""
    try:
        ip_obj = ipaddress.ip_address(candidate)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return ""
    except ValueError:
        return ""
    return candidate


def resolve_ip_location(ip: str) -> str:
    if not ip:
        return ""
    api = f"http://ip-api.com/json/{quote(ip)}?lang=zh-CN&fields=status,regionName,city"
    req = UrlRequest(api, headers={"User-Agent": "PinClip/1.0"})
    try:
        with urlopen(req, timeout=1.2) as response:
            payload = json.loads(response.read().decode("utf-8", errors="ignore"))
    except (URLError, TimeoutError, json.JSONDecodeError, OSError):
        return ""
    if payload.get("status") != "success":
        return ""
    region = (payload.get("regionName") or "").strip()
    city = (payload.get("city") or "").strip()
    return f"{region}{city}".strip()


def guess_source_label(request: Request) -> str:
    device_name = guess_device_name(request)
    if device_name:
        return device_name
    client_ip = extract_client_ip(request)
    location = resolve_ip_location(client_ip)
    if location:
        return location[:120]
    return client_ip[:120]


def delete_clip_files(clip: Clip) -> None:
    if clip.attachment_path:
        path = Path(clip.attachment_path)
        if path.exists() and STORAGE_DIR in path.parents:
            path.unlink(missing_ok=True)


def cleanup_expired(session: Session) -> None:
    now = now_utc()
    expired = session.scalars(select(Clip).where(Clip.expires_at <= now)).all()
    for clip in expired:
        delete_clip_files(clip)
        session.delete(clip)
    session.commit()


def cleanup_consumed(session: Session) -> None:
    consumed = session.scalars(
        select(Clip).where(Clip.view_limit.is_not(None), Clip.view_count >= Clip.view_limit)
    ).all()
    for clip in consumed:
        delete_clip_files(clip)
        session.delete(clip)
    session.commit()


def cleanup_overflow(session: Session) -> None:
    clips = session.scalars(select(Clip).order_by(Clip.created_at.desc(), Clip.id.desc())).all()
    for clip in clips[MAX_ITEMS:]:
        delete_clip_files(clip)
        session.delete(clip)
    session.commit()


def assert_clip_still_viewable(session: Session, clip: Clip) -> None:
    if clip.view_limit is not None and clip.view_count >= clip.view_limit:
        delete_clip_files(clip)
        session.delete(clip)
        session.commit()
        raise HTTPException(status_code=404, detail="内容已达到查看上限并自动删除")


def record_view(session: Session, clip: Clip) -> bool:
    clip.view_count += 1
    consumed = clip.view_limit is not None and clip.view_count >= clip.view_limit
    session.commit()
    return consumed


def clip_to_view_model(clip: Clip) -> dict:
    return {
        "id": clip.id,
        "access_code": clip.access_code,
        "device_name": clip.device_name,
        "content": clip.content,
        "is_protected": clip.is_protected,
        "needs_password": clip.needs_password,
        "view_limit": clip.view_limit,
        "view_count": clip.view_count,
        "attachment_name": clip.attachment_name,
        "created_at": clip.created_at,
        "expires_at": clip.expires_at,
    }


def build_delete_token(clip: Clip) -> str:
    return delete_token_signer.dumps({"clip_id": clip.id, "created_at": clip.created_at.isoformat()})


def verify_delete_token(clip: Clip, token: str) -> bool:
    if not token:
        return False
    try:
        payload = delete_token_signer.loads(token)
    except BadSignature:
        return False
    return payload == {"clip_id": clip.id, "created_at": clip.created_at.isoformat()}


def build_share_url(request: Request, access_code: str) -> str:
    base = PUBLIC_BASE_URL or str(request.base_url).rstrip("/")
    return f"{base}/code/{access_code}"


def run_cleanup_once() -> None:
    with SessionLocal() as session:
        cleanup_expired(session)
        cleanup_consumed(session)
        cleanup_overflow(session)


async def cleanup_loop() -> None:
    while True:
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
        run_cleanup_once()


def save_upload(upload: UploadFile) -> tuple[str, str, int]:
    suffix = Path(upload.filename or "file").suffix
    safe_name = Path(upload.filename or "attachment").name
    stored_name = f"{uuid4().hex}{suffix}"
    destination = STORAGE_DIR / stored_name
    size = 0
    with destination.open("wb") as f:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_ATTACHMENT_BYTES:
                destination.unlink(missing_ok=True)
                raise HTTPException(status_code=400, detail=f"附件超过 {MAX_ATTACHMENT_MB}MB 限制")
            f.write(chunk)
    return safe_name, str(destination), size


def get_clip_or_404(session: Session, clip_id: int) -> Clip:
    clip = session.get(Clip, clip_id)
    if not clip:
        raise HTTPException(status_code=404, detail="内容不存在")
    if as_utc_naive(clip.expires_at) <= now_utc():
        delete_clip_files(clip)
        session.delete(clip)
        session.commit()
        raise HTTPException(status_code=404, detail="内容已过期")
    return clip


Base.metadata.create_all(engine)

app = FastAPI(title="PinClip")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.on_event("startup")
async def startup_event() -> None:
    run_cleanup_once()
    app.state.cleanup_task = asyncio.create_task(cleanup_loop())


@app.on_event("shutdown")
async def shutdown_event() -> None:
    task = getattr(app.state, "cleanup_task", None)
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    with SessionLocal() as session:
        cleanup_expired(session)
        cleanup_consumed(session)
        cleanup_overflow(session)
        clips = session.scalars(select(Clip).order_by(Clip.created_at.desc(), Clip.id.desc())).all()
    created_code = (request.query_params.get("created") or "").strip()
    if not (len(created_code) == 2 and created_code.isdigit()):
        created_code = None
    created_share_url = build_share_url(request, created_code) if created_code else None
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "clips": clips,
            "max_items": MAX_ITEMS,
            "retention_hours": RETENTION_HOURS,
            "max_attachment_mb": MAX_ATTACHMENT_MB,
            "created_code": created_code,
            "created_share_url": created_share_url,
        },
    )


@app.post("/clips")
async def create_clip(
    request: Request,
    content: str = Form(...),
    password: Optional[str] = Form(None),
    view_limit: int = Form(0),
    expires_in_hours: int = Form(RETENTION_HOURS),
    attachment: Optional[UploadFile] = None,
):
    content = content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="内容不能为空")

    access_code = generate_access_code()
    device_name = guess_source_label(request)

    password_hash = None
    needs_password = False
    is_protected = bool((password or "").strip())
    if is_protected:
        password_hash = hash_password(password.strip())
        needs_password = True

    if view_limit < 0:
        raise HTTPException(status_code=400, detail="查看次数不能小于 0")
    normalized_view_limit = view_limit if view_limit > 0 else None
    if expires_in_hours < 1 or expires_in_hours > RETENTION_HOURS:
        raise HTTPException(
            status_code=400,
            detail=f"过期时间必须在 1 到 {RETENTION_HOURS} 小时之间",
        )

    attachment_name = None
    attachment_path = None
    attachment_size = None
    if attachment and attachment.filename:
        attachment_name, attachment_path, attachment_size = save_upload(attachment)

    expires_at = now_utc() + timedelta(hours=expires_in_hours)
    with SessionLocal() as session:
        clip = Clip(
            access_code=access_code,
            device_name=device_name,
            content=content,
            is_protected=is_protected,
            password_hash=password_hash,
            needs_password=needs_password,
            view_limit=normalized_view_limit,
            view_count=0,
            attachment_name=attachment_name,
            attachment_path=attachment_path,
            attachment_size=attachment_size,
            expires_at=expires_at,
        )
        session.add(clip)
        session.commit()
        cleanup_expired(session)
        cleanup_consumed(session)
        cleanup_overflow(session)
    return RedirectResponse(url=f"/?created={access_code}", status_code=303)


@app.get("/clips/{clip_id}", response_class=HTMLResponse)
def view_clip(request: Request, clip_id: int):
    with SessionLocal() as session:
        cleanup_expired(session)
        cleanup_consumed(session)
        clip = get_clip_or_404(session, clip_id)
        can_open_without_password = not clip.needs_password
        consumed = False
        delete_token = None
        if can_open_without_password:
            assert_clip_still_viewable(session, clip)
            consumed = record_view(session, clip)
            delete_token = build_delete_token(clip)
        clip_view = clip_to_view_model(clip)
        if consumed:
            delete_clip_files(clip)
            session.delete(clip)
            session.commit()
    return templates.TemplateResponse(
        request,
        "detail.html",
        {"clip": clip_view, "revealed": can_open_without_password, "error": None, "delete_token": delete_token},
    )


@app.post("/clips/{clip_id}/unlock", response_class=HTMLResponse)
def unlock_clip(request: Request, clip_id: int, password: Optional[str] = Form(None)):
    with SessionLocal() as session:
        cleanup_expired(session)
        cleanup_consumed(session)
        clip = get_clip_or_404(session, clip_id)
        clip_view = clip_to_view_model(clip)
        try:
            assert_clip_still_viewable(session, clip)
        except HTTPException:
            return templates.TemplateResponse(
                request,
                "detail.html",
                {"clip": clip_view, "revealed": False, "error": "该内容已达到查看次数上限并自动删除", "delete_token": None},
                status_code=404,
            )
        if clip.needs_password and not verify_password(password or "", clip.password_hash):
            return templates.TemplateResponse(
                request,
                "detail.html",
                {"clip": clip_view, "revealed": False, "error": "密码不正确", "delete_token": None},
                status_code=403,
            )
        consumed = record_view(session, clip)
        delete_token = build_delete_token(clip)
        clip_view = clip_to_view_model(clip)
        if consumed:
            delete_clip_files(clip)
            session.delete(clip)
            session.commit()
            delete_token = None
        revealed = True
    return templates.TemplateResponse(
        request,
        "detail.html",
        {"clip": clip_view, "revealed": revealed, "error": None, "delete_token": delete_token},
    )


@app.post("/clips/{clip_id}/delete")
def remove_clip(clip_id: int, delete_token: Optional[str] = Form(None)):
    with SessionLocal() as session:
        clip = session.get(Clip, clip_id)
        if clip:
            if not verify_delete_token(clip, delete_token or ""):
                raise HTTPException(status_code=403, detail="请先成功查看内容后再删除")
            delete_clip_files(clip)
            session.delete(clip)
            session.commit()
    return RedirectResponse(url="/", status_code=303)


@app.get("/code/{access_code}", response_class=HTMLResponse)
def lookup_by_code(access_code: str):
    access_code = access_code.strip()
    if not (len(access_code) == 2 and access_code.isdigit()):
        raise HTTPException(status_code=400, detail="访问代码必须是两位数字")
    with SessionLocal() as session:
        cleanup_expired(session)
        cleanup_consumed(session)
        clip = session.scalars(
            select(Clip).where(Clip.access_code == access_code).order_by(Clip.created_at.desc(), Clip.id.desc())
        ).first()
        if not clip:
            raise HTTPException(status_code=404, detail="没有找到对应内容")
    return RedirectResponse(url=f"/clips/{clip.id}", status_code=303)


@app.get("/clips/{clip_id}/attachment")
def download_attachment(clip_id: int):
    with SessionLocal() as session:
        cleanup_expired(session)
        cleanup_consumed(session)
        clip = get_clip_or_404(session, clip_id)
        if not clip.attachment_path or not clip.attachment_name:
            raise HTTPException(status_code=404, detail="附件不存在")
        path = Path(clip.attachment_path)
        if not path.exists():
            raise HTTPException(status_code=404, detail="附件不存在")
        return FileResponse(path, filename=clip.attachment_name)
