import os
import json
import hmac
import hashlib
import time
import base64
import asyncio
import logging
from urllib.parse import parse_qsl
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Depends, UploadFile, File, Form
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.tl.functions.account import UpdateProfileRequest
from telethon.tl.functions.messages import GetBotCallbackAnswerRequest
from telethon.tl import types  # ИСПРАВЛЕННЫЙ ИМПОРТ
from aiogram import Bot, Dispatcher
from aiogram.filters import CommandStart
from aiogram.types import Message, InlineKeyboardMarkup, InlineKeyboardButton, WebAppInfo
import uvicorn

log = logging.getLogger("main")

# Обязательные env: BOT_TOKEN, API_ID, API_HASH, WEBAPP_URL
BOT_TOKEN = os.environ["BOT_TOKEN"]
API_ID = int(os.environ["API_ID"])
API_HASH = os.environ["API_HASH"]
WEBAPP_URL = os.environ["WEBAPP_URL"].rstrip("/")

SESSIONS_DIR = Path(os.getenv("SESSIONS_DIR", "sessions"))
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
MEDIA_CACHE = Path(os.getenv("MEDIA_CACHE", "media_cache"))
MEDIA_CACHE.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Multi-user Telegram Client")
bot = Bot(BOT_TOKEN)
dp = Dispatcher()
clients: dict[int, TelegramClient] = {}
clients_lock = asyncio.Lock()


# ---------- Auth ----------

def verify_init_data(init_data: str) -> dict:
    if not init_data:
        raise HTTPException(401, "Открой Mini App через бота")
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash")
        auth_date = int(pairs.get("auth_date", "0"))
        if abs(time.time() - auth_date) > 86400:
            raise ValueError("Expired initData")
        data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
        secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
        calculated = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated, received_hash):
            raise ValueError("Bad signature")
        return json.loads(pairs["user"])
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(401, "Недействительная авторизация Mini App")


async def user_auth(x_telegram_init_data: str = Header(default="")):
    return verify_init_data(x_telegram_init_data)


def _session_file(tg_user_id: int) -> Path:
    return SESSIONS_DIR / f"{tg_user_id}.json"


def _read_session(tg_user_id: int) -> Optional[dict]:
    sf = _session_file(tg_user_id)
    if not sf.exists():
        return None
    try:
        return json.loads(sf.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_session(tg_user_id: int, data: dict):
    sf = _session_file(tg_user_id)
    sf.write_text(json.dumps(data), encoding="utf-8")
    try: sf.chmod(0o600)
    except OSError: pass


def _owner_for(viewer_uid: int):
    """Кому из владельцев принадлежит аккаунт, которым может пользоваться viewer_uid:
    сам себе (owner), либо владелец, который выдал ему доступ (partner). Иначе (None, None)."""
    if _session_file(viewer_uid).exists():
        return viewer_uid, "owner"
    for f in SESSIONS_DIR.glob("*.json"):
        try:
            owner_uid = int(f.stem)
        except ValueError:
            continue
        data = _read_session(owner_uid)
        if data and viewer_uid in (data.get("shared_with") or []):
            return owner_uid, "partner"
    return None, None


async def get_client_for(tg_user_id: int) -> TelegramClient:
    """Клиент именно для владельца tg_user_id (по его собственному файлу сессии)."""
    existing = clients.get(tg_user_id)
    if existing is not None:
        try:
            if await existing.is_user_authorized():
                return existing
        except Exception:
            pass
        try:
            await existing.disconnect()
        except Exception:
            pass
        clients.pop(tg_user_id, None)

    data = _read_session(tg_user_id)
    if data is None:
        raise HTTPException(409, "Сначала подключи Telegram-аккаунт")
    if int(data.get("api_id", 0)) != API_ID or data.get("api_hash") != API_HASH:
        raise HTTPException(409, "Сессия сохранена с другими API_ID/API_HASH")

    c = TelegramClient(StringSession(data["session"]), API_ID, API_HASH)
    await c.connect()
    if not await c.is_user_authorized():
        await c.disconnect()
        raise HTTPException(409, "Сессия недействительна, подключи заново")
    clients[tg_user_id] = c
    return c


async def get_access_for(viewer_uid: int):
    """Клиент для того, кем сейчас пользуется viewer_uid — своим аккаунтом (owner)
    или аккаунтом, к которому ему дали доступ (partner). Возвращает (client, owner_uid, role)."""
    owner_uid, role = _owner_for(viewer_uid)
    if owner_uid is None:
        raise HTTPException(409, "Сначала подключи Telegram-аккаунт или попроси владельца выдать доступ")
    client = await get_client_for(owner_uid)
    return client, owner_uid, role


def require_owner(role: str):
    if role != "owner":
        raise HTTPException(403, "Это может сделать только владелец аккаунта")


async def resolve_entity(c: TelegramClient, peer: int):
    """Как account.py в TwaragaSwap: если сущность ещё не закеширована (частый случай
    с ботами и сразу после подключения) — Telethon кидает ValueError. Обновляем список
    диалогов и пробуем ещё раз, вместо того чтобы ронять весь запрос 500-кой без тела,
    которую фронт не может распарсить («Пустой ответ сервера»)."""
    try:
        return await c.get_entity(peer)
    except ValueError:
        try:
            await c.get_dialogs(limit=100)
            return await c.get_entity(peer)
        except ValueError:
            raise HTTPException(404, "Чат не найден. Откройте список чатов и обновите его (↻).")


async def resolve_user_id(target: str) -> int:
    """Принимает '@username', 'username' или числовой ID и возвращает числовой Telegram ID."""
    target = target.strip().lstrip("@")
    if not target:
        raise HTTPException(400, "Укажите ID или юзернейм")
    if target.lstrip("-").isdigit():
        return int(target)
    try:
        chat = await bot.get_chat(target)
    except Exception as e:
        raise HTTPException(400, f"Не удалось найти пользователя @{target}: {e}")
    if chat.type != "private":
        raise HTTPException(400, "Это не личный аккаунт пользователя")
    return chat.id


# ---------- Media helpers ----------

def media_kind(m) -> Optional[str]:
    try:
        if m.photo: return "photo"
        if m.sticker:
            return "sticker_tgs" if (m.sticker.mime_type == "application/x-tgsticker") else "sticker"
        if m.gif: return "gif"
        if m.video: return "video"
        if m.voice: return "voice"
        if m.audio: return "audio"
        if m.document: return "document"
    except Exception:
        pass
    return None


def media_mime(m) -> str:
    if m.photo: return "image/jpeg"
    if m.document and m.document.mime_type:
        return m.document.mime_type
    return "application/octet-stream"


def media_filename(m) -> str:
    if m.document:
        for a in m.document.attributes:
            fn = getattr(a, "file_name", None)
            if fn: return fn
        return f"file_{m.id}"
    if m.photo: return f"photo_{m.id}.jpg"
    return f"media_{m.id}"


def media_size(m) -> int:
    try:
        if m.document and m.document.size: return int(m.document.size)
        if m.photo and m.photo.sizes:
            return sum(int(getattr(s, "size", 0) or 0) for s in m.photo.sizes)
    except Exception:
        pass
    return 0


def extract_inline_keyboard(m):
    # Один непредвиденный тип кнопки не должен ронять загрузку всего списка сообщений —
    # как _keyboards() в account.py TwaragaSwap: ловим и логируем, а не падаем.
    try:
        rm = getattr(m, "reply_markup", None)
        if not isinstance(rm, types.ReplyInlineMarkup):
            return None
        rows = []
        for row in rm.rows:
            btns = []
            for b in row.buttons:
                item = {"text": b.text}
                if isinstance(b, types.KeyboardButtonCallback):
                    item["type"] = "callback"
                    item["data"] = base64.b64encode(b.data).decode("ascii")
                elif isinstance(b, types.KeyboardButtonUrl):
                    item["type"] = "url"
                    item["url"] = b.url
                elif isinstance(b, types.KeyboardButtonSwitchInline):
                    item["type"] = "switch_inline"
                    item["query"] = b.query
                else:
                    item["type"] = "other"
                btns.append(item)
            if btns: rows.append(btns)
        return rows or None
    except Exception:
        log.exception("Не удалось разобрать инлайн-клавиатуру сообщения %s", getattr(m, "id", "?"))
        return None


def extract_reply_keyboard(m):
    try:
        rm = getattr(m, "reply_markup", None)
        if not isinstance(rm, types.ReplyKeyboardMarkup):
            return None
        rows = []
        for row in rm.rows:
            btns = [{"text": b.text} for b in row.buttons]
            if btns: rows.append(btns)
        return rows or None
    except Exception:
        log.exception("Не удалось разобрать reply-клавиатуру сообщения %s", getattr(m, "id", "?"))
        return None


# ---------- Models ----------

class SessionBody(BaseModel):
    session: str


class SendBody(BaseModel):
    peer: int
    message: str
    reply_to: int = 0


class ReadBody(BaseModel):
    peer: int


class ProfileBody(BaseModel):
    first_name: str
    last_name: str = ""
    about: str = ""


class CallbackBody(BaseModel):
    peer: int
    msg_id: int
    data: str


class ShareBody(BaseModel):
    target: str


class ShareRemoveBody(BaseModel):
    id: int


# ---------- Endpoints ----------

@app.get("/", response_class=HTMLResponse)
async def home():
    return HTML


@app.get("/health")
async def health():
    return {"ok": True}


@app.post("/api/connect-session")
async def connect_session(body: SessionBody, user=Depends(user_auth)):
    raw = body.session.strip()
    if not raw or len(raw) < 80:
        raise HTTPException(400, "Похоже, это не Telethon StringSession")
    tg_user_id = int(user["id"])
    async with clients_lock:
        candidate = TelegramClient(StringSession(raw), API_ID, API_HASH)
        try:
            await candidate.connect()
            if not await candidate.is_user_authorized():
                raise HTTPException(401, "Сессия не авторизована или недействительна")
            me = await candidate.get_me()
            if not me:
                raise HTTPException(401, "Не удалось получить данные аккаунта")
            # Переподключение своего аккаунта не должно стирать уже выданный доступ напарникам.
            old_data = _read_session(tg_user_id)
            shared_with = (old_data or {}).get("shared_with") or []
            _write_session(tg_user_id, {
                "api_id": API_ID, "api_hash": API_HASH,
                "session": raw, "telegram_account_id": me.id,
                "shared_with": shared_with,
            })
            old = clients.pop(tg_user_id, None)
            if old is not None:
                try: await old.disconnect()
                except Exception: pass
            clients[tg_user_id] = candidate
            return {"ok": True, "authorized": True, "id": me.id,
                    "first_name": me.first_name, "username": me.username}
        except HTTPException:
            await candidate.disconnect()
            raise
        except Exception as e:
            await candidate.disconnect()
            raise HTTPException(400, f"Не удалось подключить сессию: {e}")


@app.get("/api/status")
async def status(user=Depends(user_auth)):
    viewer_uid = int(user["id"])
    try:
        c, owner_uid, role = await get_access_for(viewer_uid)
        me = await c.get_me()
        return {"authorized": True, "role": role, "id": me.id, "first_name": me.first_name,
                "last_name": me.last_name, "username": me.username,
                "phone": me.phone, "premium": bool(getattr(me, "premium", False))}
    except HTTPException as e:
        if e.status_code == 409:
            return {"authorized": False}
        raise


@app.get("/api/dialogs")
async def dialogs(limit: int = 80, user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    result = []
    async for d in c.iter_dialogs(limit=max(1, min(limit, 100))):
        ent = d.entity
        result.append({
            "id": d.id, "title": d.name or "Без имени",
            "username": getattr(ent, "username", None),
            "unread": d.unread_count,
            "message": (d.message.message if d.message and getattr(d.message, "message", None) else ""),
            "date": d.date.isoformat() if d.date else "",
            "group": bool(getattr(ent, "megagroup", False) or getattr(ent, "broadcast", False)
                          or ent.__class__.__name__ in ("Chat", "ChatForbidden")),
            "verified": bool(getattr(ent, "verified", False)),
        })
    return result


@app.get("/api/messages/{peer}")
async def messages(peer: int, limit: int = 60, user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    entity = await resolve_entity(c, peer)
    result = []
    try:
        async for m in c.iter_messages(entity, limit=max(1, min(limit, 100))):
            kind = media_kind(m)
            media = None
            if kind:
                media = {"kind": kind, "mime": media_mime(m),
                         "file_name": media_filename(m), "size": media_size(m)}
            result.append({
                "id": m.id,
                "text": m.message or "",
                "out": bool(m.out),
                "date": m.date.isoformat() if m.date else "",
                "media": media,
                "reply_to": m.reply_to_msg_id,
                "views": m.views,
                "edited": bool(m.edit_date),
                "inline_keyboard": extract_inline_keyboard(m),
                "reply_keyboard": extract_reply_keyboard(m),
            })
    except HTTPException:
        raise
    except Exception as e:
        log.exception("Не удалось загрузить историю для %s", peer)
        raise HTTPException(500, f"Не удалось загрузить историю: {e}")
    result.reverse()
    try: await c.send_read_acknowledge(entity)
    except Exception: pass
    return result


@app.get("/api/media/{peer}/{msg_id}")
async def media(peer: int, msg_id: int, user=Depends(user_auth)):
    c, owner_uid, _ = await get_access_for(int(user["id"]))
    entity = await resolve_entity(c, peer)
    msg = await c.get_messages(entity, ids=msg_id)
    if not msg or not msg.media:
        raise HTTPException(404, "Медиа нет")
    # Кэш общий на аккаунт (owner_uid), а не на зрителя — партнёр видит то же, что владелец.
    cache_path = MEDIA_CACHE / f"{owner_uid}_{peer}_{msg_id}"
    if not cache_path.exists():
        try:
            path = await c.download_media(msg, file=str(cache_path))
        except Exception as e:
            raise HTTPException(500, f"Не удалось скачать: {e}")
        if not path:
            raise HTTPException(500, "Не удалось скачать")
        try: cache_path.chmod(0o600)
        except OSError: pass
    return FileResponse(str(cache_path), media_type=media_mime(msg),
                        filename=media_filename(msg))


@app.post("/api/send")
async def send(body: SendBody, user=Depends(user_auth)):
    if not body.message.strip():
        raise HTTPException(400, "Пустое сообщение")
    c, _, _ = await get_access_for(int(user["id"]))
    kwargs = {}
    if body.reply_to: kwargs["reply_to"] = body.reply_to
    sent = await c.send_message(body.peer, body.message.strip(), **kwargs)
    return {"ok": True, "id": sent.id}


@app.post("/api/send-file")
async def send_file(
    peer: int = Form(...),
    caption: str = Form(""),
    reply_to: int = Form(0),
    file: UploadFile = File(...),
    user=Depends(user_auth),
):
    c, owner_uid, _ = await get_access_for(int(user["id"]))
    fname = file.filename or "file"
    tmp = MEDIA_CACHE / f"up_{owner_uid}_{int(time.time()*1000)}_{fname}"
    try:
        with open(tmp, "wb") as f:
            while True:
                chunk = await file.read(1 << 20)
                if not chunk: break
                f.write(chunk)
        kwargs = {}
        if caption.strip(): kwargs["caption"] = caption.strip()
        if reply_to: kwargs["reply_to"] = reply_to
        sent = await c.send_file(peer, str(tmp), **kwargs)
        return {"ok": True, "id": sent.id}
    except Exception as e:
        raise HTTPException(400, f"Ошибка отправки: {e}")
    finally:
        try: tmp.unlink()
        except Exception: pass


@app.post("/api/callback")
async def callback(body: CallbackBody, user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    entity = await resolve_entity(c, body.peer)
    try:
        data_bytes = base64.b64decode(body.data)
    except Exception:
        raise HTTPException(400, "Неверные данные кнопки")
    try:
        res = await c(GetBotCallbackAnswerRequest(
            peer=entity, msg_id=body.msg_id, data=data_bytes))
        return {"ok": True, "message": res.message or "",
                "alert": bool(res.alert), "url": getattr(res, "url", None)}
    except Exception as e:
        raise HTTPException(400, f"Ошибка кнопки: {e}")


@app.post("/api/read")
async def mark_read(body: ReadBody, user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    await c.send_read_acknowledge(body.peer)
    return {"ok": True}


@app.get("/api/contacts")
async def contacts(user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    result = []
    async for u in c.iter_contacts():
        result.append({"id": u.id,
                       "name": " ".join(x for x in [u.first_name, u.last_name] if x),
                       "username": u.username, "phone": u.phone})
    return result


@app.get("/api/search")
async def search(q: str, user=Depends(user_auth)):
    if not q.strip():
        return []
    c, _, _ = await get_access_for(int(user["id"]))
    result = []
    async for d in c.iter_dialogs(limit=100):
        async for m in c.iter_messages(d.entity, search=q.strip(), limit=5):
            result.append({"peer": d.id, "chat": d.name, "id": m.id,
                           "text": m.message or "",
                           "date": m.date.isoformat() if m.date else ""})
            if len(result) >= 40:
                return result
    return result


@app.get("/api/chats/{peer}/info")
async def chat_info(peer: int, user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    e = await resolve_entity(c, peer)
    return {"id": e.id, "title": getattr(e, "title", None),
            "username": getattr(e, "username", None),
            "participants_count": getattr(e, "participants_count", None),
            "about": getattr(e, "about", None),
            "broadcast": bool(getattr(e, "broadcast", False)),
            "megagroup": bool(getattr(e, "megagroup", False))}


@app.get("/api/profile")
async def profile(user=Depends(user_auth)):
    c, _, role = await get_access_for(int(user["id"]))
    me = await c.get_me()
    full = await c.get_entity("me")
    return {"id": me.id, "first_name": me.first_name, "last_name": me.last_name,
            "username": me.username, "phone": me.phone,
            "about": getattr(full, "about", ""), "role": role}


@app.post("/api/profile")
async def update_profile(body: ProfileBody, user=Depends(user_auth)):
    c, _, role = await get_access_for(int(user["id"]))
    require_owner(role)
    await c(UpdateProfileRequest(first_name=body.first_name,
                                 last_name=body.last_name, about=body.about))
    return {"ok": True}


@app.get("/api/participants/{peer}")
async def participants(peer: int, user=Depends(user_auth)):
    c, _, _ = await get_access_for(int(user["id"]))
    result = []
    async for p in c.iter_participants(peer, limit=100):
        result.append({"id": p.id,
                       "name": " ".join(x for x in [p.first_name, p.last_name] if x),
                       "username": p.username, "bot": bool(p.bot)})
    return result


@app.post("/api/logout")
async def logout(user=Depends(user_auth)):
    tg_user_id = int(user["id"])
    _, role = _owner_for(tg_user_id)
    require_owner(role)
    c = clients.pop(tg_user_id, None)
    if c is not None:
        try: await c.log_out()
        except Exception:
            try: await c.disconnect()
            except Exception: pass
    sf = _session_file(tg_user_id)
    if sf.exists():
        try: sf.unlink()
        except OSError: pass
    return {"ok": True}


# ---------- Доступ для напарника ----------

@app.get("/api/share/list")
async def share_list(user=Depends(user_auth)):
    tg_user_id = int(user["id"])
    data = _read_session(tg_user_id)
    if data is None:
        raise HTTPException(409, "Сначала подключи свой Telegram-аккаунт")
    ids = data.get("shared_with") or []
    out = []
    for uid in ids:
        name = str(uid)
        try:
            chat = await bot.get_chat(uid)
            name = ("@" + chat.username) if chat.username else (chat.full_name or str(uid))
        except Exception:
            pass
        out.append({"id": uid, "name": name})
    return out


@app.post("/api/share/add")
async def share_add(body: ShareBody, user=Depends(user_auth)):
    tg_user_id = int(user["id"])
    data = _read_session(tg_user_id)
    if data is None:
        raise HTTPException(409, "Сначала подключи свой Telegram-аккаунт")
    target_id = await resolve_user_id(body.target)
    if target_id == tg_user_id:
        raise HTTPException(400, "Это и так ваш аккаунт")
    shared = data.get("shared_with") or []
    if target_id not in shared:
        shared.append(target_id)
    data["shared_with"] = shared
    _write_session(tg_user_id, data)
    return {"ok": True, "id": target_id}


@app.post("/api/share/remove")
async def share_remove(body: ShareRemoveBody, user=Depends(user_auth)):
    tg_user_id = int(user["id"])
    data = _read_session(tg_user_id)
    if data is None:
        raise HTTPException(409, "Сначала подключи свой Telegram-аккаунт")
    shared = [x for x in (data.get("shared_with") or []) if x != body.id]
    data["shared_with"] = shared
    _write_session(tg_user_id, data)
    return {"ok": True}


@dp.message(CommandStart())
async def start(message: Message):
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="Открыть клиент", web_app=WebAppInfo(url=WEBAPP_URL))
    ]])
    await message.answer(
        "Личный Telegram Client\n\nОткрой Mini App и подключи свой аккаунт через Telethon StringSession, "
        "или попроси владельца выдать тебе доступ к уже подключённому.",
        reply_markup=kb)


@app.on_event("startup")
async def startup():
    asyncio.create_task(dp.start_polling(bot))


@app.on_event("shutdown")
async def shutdown():
    for c in list(clients.values()):
        try: await c.disconnect()
        except Exception: pass
    clients.clear()
    await bot.session.close()


HTML = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#101114"><script src="https://telegram.org/js/telegram-web-app.js"></script>
<title>Private Telegram</title>
<style>
:root{color-scheme:dark;--bg:#101114;--panel:#181a20;--panel2:#20232b;--line:#292c35;--text:#f2f3f5;--muted:#9297a3;--accent:#8b9cff;
  --sat:env(safe-area-inset-top,0px);--sab:env(safe-area-inset-bottom,0px);--sal:env(safe-area-inset-left,0px);--sar:env(safe-area-inset-right,0px)}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font:15px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overscroll-behavior:none}
body::before{content:"";position:fixed;inset:0 0 auto;height:var(--sat);background:var(--bg);z-index:10}
button,input,textarea{font:inherit}button{border:0;border-radius:12px;padding:12px 14px;background:var(--accent);color:#101114;font-weight:650;cursor:pointer}
input,textarea{width:100%;background:var(--panel2);border:1px solid var(--line);border-radius:12px;color:var(--text);padding:13px;outline:none}
.top{height:52px;display:flex;align-items:center;justify-content:space-between;padding:calc(10px + var(--sat)) 16px 10px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:3}
.brand{font-weight:750;letter-spacing:.2px}.muted{color:var(--muted);font-size:12px}
main{padding:12px calc(12px + var(--sar)) calc(84px + var(--sab)) calc(12px + var(--sal));max-width:760px;margin:auto}
.page-title{font-size:28px;font-weight:800;margin:6px 2px 10px}
.row{display:flex;gap:11px;align-items:center;padding:13px 10px;border-bottom:1px solid var(--line);cursor:pointer;transition:background .12s}
.row:active{background:var(--panel)}
.avatar{width:46px;height:46px;border-radius:50%;display:grid;place-items:center;font-weight:700;flex:none;color:#fff;font-size:17px}
.grow{flex:1;min-width:0}
.title{font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.preview{color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:4px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:14px;margin:10px 0}
.stack{display:grid;gap:10px}.hidden{display:none!important}
.toolbar{display:flex;gap:8px;margin:4px 0 10px}.toolbar>*{flex:1}
.messages{display:flex;flex-direction:column;gap:8px;padding:8px 0 16px}
.bubble{max-width:86%;padding:10px 12px;border-radius:15px;background:var(--panel2);overflow-wrap:anywhere;transition:opacity .2s}
.bubble.out{align-self:flex-end;background:#303b59}
.bubble.in{align-self:flex-start}
.bubble.deleted{opacity:.42}
.deleted-tag{font-size:10px;color:#ff9fa8;margin-bottom:4px;font-weight:650;letter-spacing:.3px}
.msg-text{white-space:pre-wrap}
.msg-media{display:block;max-width:100%;border-radius:12px;margin:0 0 6px}
.msg-media.sticker{background:transparent;max-width:160px}
video.msg-media{max-height:380px}
audio.msg-media{width:100%;margin:0 0 6px}
.sticker-placeholder{font-size:13px;color:var(--muted);padding:6px 0}
.msg-file{display:inline-flex;align-items:center;gap:6px;color:#dce1ff;text-decoration:none;padding:6px 0;font-weight:600}
.time{font-size:10px;color:var(--muted);margin-top:5px}
.chathead{display:flex;align-items:center;gap:10px;padding:8px 0}
.sendbar{display:flex;gap:8px;position:sticky;bottom:0;background:var(--bg);padding:10px 0 calc(10px + var(--sab));z-index:3}
.sendbar textarea{resize:none;height:46px}
.sendbar button{width:auto;padding:12px 14px;flex:none}
.sendbar textarea{flex:1}
.smallbtn{background:var(--panel2);color:var(--text);padding:9px 11px}
.notice{padding:12px;color:var(--muted);text-align:center}
.section-title{font-size:19px;font-weight:750;margin:12px 0}
.ikb{display:flex;flex-direction:column;gap:5px;margin-top:8px}
.ikb-row{display:flex;gap:5px}
.ikb-btn{flex:1;background:#30364b;color:#dce1ff;padding:9px 8px;font-size:13px;border-radius:10px;white-space:normal;word-break:break-word}
.rkb{position:sticky;bottom:66px;background:var(--bg);padding:8px 0;z-index:2;border-top:1px solid var(--line);display:none}
.rkb.visible{display:block}
.rkb-row{display:flex;gap:6px;margin-bottom:6px}
.rkb-row:last-child{margin-bottom:0}
.rkb-btn{flex:1;background:var(--panel2);color:var(--text);padding:10px 8px;font-size:13px}
.toast{position:fixed;bottom:calc(100px + var(--sab));left:50%;transform:translateX(-50%);background:#303b59;color:#fff;padding:10px 16px;border-radius:12px;font-size:14px;z-index:100;opacity:0;transition:opacity .2s;pointer-events:none;max-width:80%}
.toast.show{opacity:1}
.share-row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--line)}
.share-row:last-child{border-bottom:0}
.share-row button{width:auto;padding:7px 12px;font-size:12px;background:#4a2430;color:#ffb4c0}

/* Навигация в духе Telegram: нижний таббар + полноэкранный выезжающий чат */
.bottom-nav{position:fixed;left:0;right:0;bottom:0;display:flex;background:var(--panel);border-top:1px solid var(--line);
  padding:6px calc(4px + var(--sal)) calc(6px + var(--sab)) calc(4px + var(--sar));z-index:6;transition:transform .2s ease}
.bottom-nav.away{transform:translateY(100%)}
.bottom-nav button{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;background:transparent;color:var(--muted);font-size:10px;padding:6px 2px;border-radius:12px}
.bottom-nav button.active{color:var(--accent)}
.bottom-nav svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
#conversation{position:fixed;top:0;left:0;right:0;bottom:0;background:var(--bg);transform:translateX(100%);
  transition:transform .22s cubic-bezier(.3,.7,.4,1);z-index:5;overflow-y:auto;
  padding:calc(10px + var(--sat)) calc(12px + var(--sar)) calc(90px + var(--sab)) calc(12px + var(--sal))}
#conversation.open{transform:translateX(0)}
</style></head>
<body>
<header class="top"><div class="brand">private<span style="color:var(--accent)">.</span>telegram</div><div class="muted" id="state">Проверка…</div></header>
<main>
<section id="login" class="hidden">
  <div class="section-title">Подключение сессии</div>
  <div class="card stack">
    <div class="muted">Вставь собственную Telethon StringSession. Она отправляется только на сервер по HTTPS и не отображается обратно.</div>
    <textarea id="sessionString" rows="5" placeholder="Вставь StringSession…"></textarea>
    <button onclick="connectSession()">Подключить аккаунт</button>
    <div id="loginMsg" class="muted"></div>
    <div class="muted">Если владелец другого аккаунта выдал тебе доступ — просто открой «Чаты», подключать ничего не нужно.</div>
  </div>
</section>
<section id="loadFail" class="hidden">
  <div class="card stack" style="margin-top:40px">
    <div class="title">Не получилось загрузить</div>
    <div class="muted" id="loadFailMsg"></div>
    <button onclick="init()">Повторить</button>
  </div>
</section>
<section id="chats">
  <div class="page-title">Чаты</div>
  <div class="toolbar">
    <input id="dialogFilter" placeholder="Фильтр чатов…" oninput="filterDialogs()">
    <button class="smallbtn" onclick="loadDialogs()">↻</button>
  </div>
  <div id="dialogList"></div>
</section>
<section id="contacts" class="hidden">
  <div class="page-title">Контакты</div>
  <div id="contactList"></div>
</section>
<section id="search" class="hidden">
  <div class="page-title">Поиск</div>
  <div class="toolbar"><input id="searchQuery" placeholder="Что найти?"><button onclick="doSearch()">Найти</button></div>
  <div id="searchResults"></div>
</section>
<section id="profile" class="hidden">
  <div class="page-title">Профиль</div>
  <div class="card stack" id="profileInfo"></div>
  <div id="partnerNotice" class="card hidden">
    <div class="muted">Вы работаете в чужом аккаунте по доступу от владельца. Отключить аккаунт и менять профиль может только он.</div>
  </div>
  <div id="ownerProfileEdit" class="hidden">
    <div class="section-title">Редактирование профиля</div>
    <div class="card stack">
      <input id="firstName" placeholder="Имя">
      <input id="lastName" placeholder="Фамилия">
      <textarea id="about" placeholder="О себе"></textarea>
      <button onclick="saveProfile()">Сохранить профиль</button>
    </div>
    <div class="section-title">Доступ для напарника</div>
    <div class="card stack">
      <div class="muted">Человек с доступом видит те же чаты и может писать от имени аккаунта, но не может его отключить и менять профиль.</div>
      <div id="shareList"></div>
      <input id="shareTarget" placeholder="@username или ID">
      <button onclick="shareAdd()">Выдать доступ</button>
    </div>
    <button class="smallbtn" onclick="logout()">Отключить аккаунт</button>
  </div>
</section>
</main>

<section id="conversation">
  <div class="chathead">
    <button class="smallbtn" onclick="backChats()">←</button>
    <div class="grow">
      <div class="title" id="chatTitle">Чат</div>
      <div class="muted" id="chatSub"></div>
    </div>
    <button class="smallbtn" onclick="showChatInfo()">i</button>
    <button class="smallbtn" onclick="loadMessages()">↻</button>
  </div>
  <div id="messages" class="messages"></div>
  <div id="replyKeyboard" class="rkb"></div>
  <div class="sendbar">
    <textarea id="messageText" placeholder="Сообщение…"></textarea>
    <button class="smallbtn" onclick="document.getElementById('fileInput').click()">📎</button>
    <input type="file" id="fileInput" style="display:none" onchange="uploadFile(this)">
    <button onclick="sendMessage()">➤</button>
  </div>
</section>

<nav class="bottom-nav" id="tabs">
  <button class="active" data-page="chats">
    <svg viewBox="0 0 24 24"><path d="M4 5h16v11H8l-4 3V5z"/></svg>Чаты
  </button>
  <button data-page="contacts">
    <svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.2"/><circle cx="17" cy="9" r="2.6"/><path d="M3 20c0-3.6 2.8-6 6-6s6 2.4 6 6"/><path d="M15.5 14.3c2.6.3 4.5 2.4 4.5 5.1"/></svg>Контакты
  </button>
  <button data-page="search">
    <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.2"/><line x1="20" y1="20" x2="15.6" y2="15.6"/></svg>Поиск
  </button>
  <button data-page="profile">
    <svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="3.6"/><path d="M4.5 20c0-4.1 3.4-6.6 7.5-6.6s7.5 2.5 7.5 6.6"/></svg>Профиль
  </button>
</nav>

<script>
const tg=window.Telegram?.WebApp;
try{tg?.ready();tg?.expand();tg?.setHeaderColor?.('#101114');tg?.setBackgroundColor?.('#101114');}catch(e){}
const headers={'Content-Type':'application/json','X-Telegram-Init-Data':tg?.initData||''};
let dialogs=[],activePeer=null,activeTitle='';
let ikbStore={};
let myRole='owner';
let dialogsTimer=null;
const chatMemory=new Map(); // peer -> Map(id -> message); хранит пропавшие сообщения как "удалённые"
const AVATAR_COLORS=['#e17076','#f3826c','#e3ab53','#7bc862','#6ec9cb','#65aadd','#8976e0','#ee7aae'];

async function api(url,opts={}){
  const r=await fetch(url,{...opts,headers:{...headers,...(opts.headers||{})}});
  let d=await r.json().catch(()=>({detail:'Пустой ответ сервера'}));
  if(!r.ok)throw Error(d.detail||'Ошибка запроса');
  return d;
}
function msg(s){document.getElementById('loginMsg').textContent=s}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function avatarColor(name){let h=0;const s=String(name||'?');for(let i=0;i<s.length;i++)h=(h*31+s.codePointAt(i))>>>0;return AVATAR_COLORS[h%AVATAR_COLORS.length]}

function showToast(text){
  let t=document.getElementById('toast');
  if(!t){t=document.createElement('div');t.id='toast';t.className='toast';document.body.appendChild(t)}
  t.textContent=text;t.classList.add('show');
  clearTimeout(t._timer);t._timer=setTimeout(()=>t.classList.remove('show'),2500);
}
function openLink(url){
  if(tg?.openLink){tg.openLink(url)}else{window.open(url,'_blank')}
}

function showPage(p){
  document.querySelectorAll('main>section').forEach(x=>x.classList.add('hidden'));
  document.getElementById(p).classList.remove('hidden');
  document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('active',b.dataset.page===p));
  stopDialogsAutoRefresh();
  if(p==='chats')startDialogsAutoRefresh();
}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{
  showPage(b.dataset.page);
  if(b.dataset.page==='contacts')loadContacts();
  if(b.dataset.page==='profile')loadProfile();
});

// --- авторефреш списка чатов раз в 15 сек, только пока вкладка «Чаты» открыта и видима ---
function startDialogsAutoRefresh(){
  stopDialogsAutoRefresh();
  dialogsTimer=setInterval(()=>{
    if(document.hidden)return;
    if(document.getElementById('conversation').classList.contains('open'))return;
    if(document.getElementById('chats').classList.contains('hidden'))return;
    loadDialogs();
  },15000);
}
function stopDialogsAutoRefresh(){ if(dialogsTimer){clearInterval(dialogsTimer);dialogsTimer=null} }
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden && !document.getElementById('chats').classList.contains('hidden')) loadDialogs();
});

// --- запуск мини-аппа: статус, ветка логина/ошибки, кнопка "назад" Telegram ---
async function init(){
  document.getElementById('loadFail').classList.add('hidden');
  try{
    const s=await api('/api/status');
    if(!s.authorized){
      document.getElementById('tabs').classList.add('away');
      showPage('login');
      document.getElementById('state').textContent='Не подключён';
    }else{
      myRole=s.role||'owner';
      document.getElementById('login').classList.add('hidden');
      document.getElementById('tabs').classList.remove('away');
      document.getElementById('state').textContent=myRole==='partner'?'Доступ выдан':'Подключён';
      showPage('chats');
      loadDialogs();
    }
  }catch(e){
    // Не авторизован Mini App (нет initData) — это не сбой сети, а обычный случай при открытии не из Telegram
    if(String(e.message||'').includes('Mini App')){
      document.getElementById('state').textContent='Открой через Telegram';
      document.getElementById('tabs').classList.add('away');
      showPage('login');
      msg(e.message);
      return;
    }
    document.getElementById('state').textContent='Ошибка';
    document.getElementById('tabs').classList.add('away');
    document.getElementById('loadFailMsg').textContent=e.message;
    showPage('loadFail');
  }
}

tg?.BackButton?.onClick(()=>{
  if(document.getElementById('conversation').classList.contains('open')){backChats();return}
  if(!document.getElementById('chats').classList.contains('hidden'))return;
  document.querySelector('#tabs button[data-page="chats"]')?.click();
});
function updateBackButton(){
  const inChat=document.getElementById('conversation').classList.contains('open');
  const onChatsTab=!document.getElementById('chats').classList.contains('hidden');
  if(inChat || !onChatsTab){tg?.BackButton?.show()}else{tg?.BackButton?.hide()}
}

async function connectSession(){
  try{
    const session=document.getElementById('sessionString').value.trim();
    if(!session){msg('Вставь StringSession');return}
    await api('/api/connect-session',{method:'POST',body:JSON.stringify({session})});
    document.getElementById('sessionString').value='';
    location.reload();
  }catch(e){msg(e.message)}
}

async function loadDialogs(){
  try{
    dialogs=await api('/api/dialogs');
    renderDialogs(dialogs);
  }catch(e){
    document.getElementById('dialogList').innerHTML='<div class="notice">'+esc(e.message)+'</div>';
  }
}

function renderDialogs(items){
  const el=document.getElementById('dialogList');
  if(!items.length){el.innerHTML='<div class="notice">Диалогов пока нет</div>';return}
  el.innerHTML=items.map(d=>{
    const letter=(d.title||'?').slice(0,1).toUpperCase();
    return `
    <div class="row" data-peer="${d.id}">
      <div class="avatar" style="background:${avatarColor(d.title)}">${esc(letter)}</div>
      <div class="grow">
        <div class="title">${esc(d.title)}</div>
        <div class="preview">${esc(d.message||'Нет сообщений')}</div>
      </div>
      <div class="muted">${d.unread?d.unread+' new':''}</div>
    </div>`;}).join('');
  el.querySelectorAll('.row').forEach(r=>{
    const id=Number(r.dataset.peer);
    const d=dialogs.find(x=>x.id===id);
    r.onclick=()=>openChat(id, d?d.title:'Чат');
  });
}

function filterDialogs(){
  const q=document.getElementById('dialogFilter').value.toLowerCase();
  renderDialogs(dialogs.filter(d=>
    (d.title||'').toLowerCase().includes(q)||(d.message||'').toLowerCase().includes(q)));
}

async function openChat(peer,title){
  activePeer=peer;activeTitle=title;
  document.getElementById('chatTitle').textContent=title;
  document.getElementById('chatSub').textContent='Загрузка…';
  document.getElementById('messages').innerHTML='';
  document.getElementById('replyKeyboard').innerHTML='';
  document.getElementById('replyKeyboard').classList.remove('visible');
  document.getElementById('conversation').classList.add('open');
  document.getElementById('tabs').classList.add('away');
  stopDialogsAutoRefresh();
  updateBackButton();
  await loadMessages();
}

function renderMediaBlock(peer, m){
  if(!m.media) return '';
  const url=`/api/media/${peer}/${m.id}`;
  const k=m.media.kind;
  if(k==='photo') return `<img class="msg-media" src="${url}" loading="lazy" onclick="openLink('${url}')">`;
  if(k==='sticker') return `<img class="msg-media sticker" src="${url}" loading="lazy">`;
  if(k==='sticker_tgs') return `<div class="sticker-placeholder">[анимированный стикер]</div>`;
  if(k==='gif') return `<video class="msg-media" src="${url}" autoplay loop muted playsinline></video>`;
  if(k==='video') return `<video class="msg-media" src="${url}" controls preload="metadata"></video>`;
  if(k==='voice' || k==='audio') return `<audio class="msg-media" controls src="${url}"></audio>`;
  const name=(m.media.file_name||'файл').slice(0,60);
  return `<a class="msg-file" href="${url}" target="_blank">📎 ${esc(name)}</a>`;
}

function renderInlineKeyboard(peer, m){
  if(!m.inline_keyboard || m.deleted) return '';
  return `<div class="ikb">${m.inline_keyboard.map((row,ri)=>
    `<div class="ikb-row">${row.map((b,bi)=>{
      const key=`${peer}:${m.id}:${ri}:${bi}`;
      ikbStore[key]=b;
      return `<button class="ikb-btn" data-key="${key}">${esc(b.text)}</button>`;
    }).join('')}</div>`
  ).join('')}</div>`;
}

function attachInlineHandlers(){
  document.querySelectorAll('.ikb-btn').forEach(btn=>{
    btn.onclick=async()=>{
      const key=btn.dataset.key;
      const b=ikbStore[key];
      if(!b) return;
      const [peerStr,msgIdStr]=key.split(':');
      const peer=Number(peerStr), msgId=Number(msgIdStr);
      if(b.type==='url'){openLink(b.url);return}
      if(b.type==='callback'){
        try{
          const res=await api('/api/callback',{method:'POST',body:JSON.stringify({peer,msg_id:msgId,data:b.data})});
          if(res.alert && res.message){alert(res.message)}
          else if(res.message){showToast(res.message)}
          if(res.url){openLink(res.url)}
          await loadMessages();
        }catch(e){alert(e.message)}
      }else{
        showToast('Этот тип кнопки не поддерживается');
      }
    };
  });
}

function renderReplyKeyboard(freshMs){
  const c=document.getElementById('replyKeyboard');
  let kb=null;
  for(let i=freshMs.length-1;i>=0;i--){ if(freshMs[i].reply_keyboard){kb=freshMs[i].reply_keyboard;break} }
  if(!kb || !kb.length){c.innerHTML='';c.classList.remove('visible');return}
  c.classList.add('visible');
  c.innerHTML=kb.map(row=>`<div class="rkb-row">${row.map(b=>
    `<button class="rkb-btn" data-text="${esc(b.text)}">${esc(b.text)}</button>`).join('')}</div>`).join('');
  c.querySelectorAll('.rkb-btn').forEach(b=>{
    b.onclick=async()=>{
      try{
        await api('/api/send',{method:'POST',body:JSON.stringify({peer:activePeer,message:b.dataset.text})});
        await loadMessages();
        setTimeout(loadMessages,1500);
      }catch(e){alert(e.message)}
    };
  });
}

async function loadMessages(){
  try{
    const fresh=await api('/api/messages/'+activePeer);
    ikbStore={};
    const peer=activePeer;

    // Сообщение, которое раньше было в чате и пропало из свежего ответа — скорее всего удалено.
    // Не выкидываем его из списка, а оставляем полупрозрачным с пометкой "Удалено".
    const mem=chatMemory.get(peer)||new Map();
    const freshIds=new Set(fresh.map(m=>m.id));
    for(const [id,old] of mem){ if(!freshIds.has(id)) old.deleted=true; }
    for(const m of fresh){ mem.set(m.id,{...m,deleted:false}); }
    chatMemory.set(peer,mem);
    const merged=[...mem.values()].sort((a,b)=>a.id-b.id);

    document.getElementById('chatSub').textContent=fresh.length+' сообщений';
    document.getElementById('messages').innerHTML=merged.map(m=>`
      <div class="bubble ${m.out?'out':'in'} ${m.deleted?'deleted':''}">
        ${m.deleted?'<div class="deleted-tag">УДАЛЕНО</div>':''}
        ${renderMediaBlock(peer,m)}
        ${m.text?`<div class="msg-text">${esc(m.text)}</div>`:''}
        ${renderInlineKeyboard(peer,m)}
        <div class="time">${m.date?new Date(m.date).toLocaleString():''}</div>
      </div>`).join('');
    attachInlineHandlers();
    renderReplyKeyboard(fresh);
    window.scrollTo(0,document.body.scrollHeight);
  }catch(e){
    document.getElementById('messages').innerHTML='<div class="notice">'+esc(e.message)+'</div>';
  }
}

async function sendMessage(){
  const box=document.getElementById('messageText'),text=box.value.trim();
  if(!text||activePeer===null)return;
  try{
    await api('/api/send',{method:'POST',body:JSON.stringify({peer:activePeer,message:text})});
    box.value='';
    await loadMessages();
    setTimeout(loadMessages,1500);
  }catch(e){alert(e.message)}
}

async function uploadFile(input){
  const file=input.files[0];
  if(!file) return;
  const fd=new FormData();
  fd.append('file',file);
  fd.append('peer',activePeer);
  fd.append('caption',document.getElementById('messageText').value.trim());
  try{
    const r=await fetch('/api/send-file',{
      method:'POST',
      headers:{'X-Telegram-Init-Data':tg?.initData||''},
      body:fd
    });
    if(!r.ok){
      const d=await r.json().catch(()=>({}));
      throw Error(d.detail||'Ошибка отправки');
    }
    document.getElementById('messageText').value='';
    input.value='';
    await loadMessages();
    setTimeout(loadMessages,1500);
  }catch(e){alert(e.message)}
}

function backChats(){
  document.getElementById('conversation').classList.remove('open');
  document.getElementById('tabs').classList.remove('away');
  updateBackButton();
  startDialogsAutoRefresh();
  loadDialogs();
}

// Свайп слева направо по открытому чату — тоже назад, как в самом Telegram
(function(){
  let startX=null,startY=null;
  const conv=document.getElementById('conversation');
  conv.addEventListener('touchstart',e=>{
    if(!conv.classList.contains('open'))return;
    const t=e.touches[0];
    if(t.clientX>28)return; // свайп считаем только от самого левого края экрана
    startX=t.clientX;startY=t.clientY;
  },{passive:true});
  conv.addEventListener('touchend',e=>{
    if(startX===null)return;
    const t=e.changedTouches[0];
    const dx=t.clientX-startX, dy=Math.abs(t.clientY-startY);
    startX=null;
    if(dx>70 && dy<60) backChats();
  },{passive:true});
})();

async function showChatInfo(){
  try{
    const d=await api('/api/chats/'+activePeer+'/info');
    alert([d.title||activeTitle, d.username?'@'+d.username:'',
      d.participants_count?'Участников: '+d.participants_count:'', d.about||'']
      .filter(Boolean).join('\n'));
  }catch(e){alert(e.message)}
}

async function loadContacts(){
  try{
    const a=await api('/api/contacts');
    document.getElementById('contactList').innerHTML=a.map(x=>`
      <div class="row">
        <div class="avatar" style="background:${avatarColor(x.name)}">${esc((x.name||'?')[0]||'?')}</div>
        <div class="grow">
          <div class="title">${esc(x.name||'Без имени')}</div>
          <div class="preview">${x.username?'@'+esc(x.username):esc(x.phone||'')}</div>
        </div>
      </div>`).join('')||'<div class="notice">Контактов нет</div>';
  }catch(e){alert(e.message)}
}

async function doSearch(){
  try{
    const q=document.getElementById('searchQuery').value;
    const a=await api('/api/search?q='+encodeURIComponent(q));
    const el=document.getElementById('searchResults');
    if(!a.length){el.innerHTML='<div class="notice">Ничего не найдено</div>';return}
    el.innerHTML=a.map((x,i)=>`
      <div class="row" data-i="${i}">
        <div class="grow">
          <div class="title">${esc(x.chat||'Чат')}</div>
          <div class="preview">${esc(x.text)}</div>
        </div>
      </div>`).join('');
    el.querySelectorAll('.row').forEach(r=>{
      const x=a[Number(r.dataset.i)];
      r.onclick=()=>openChat(x.peer,x.chat||'Чат');
    });
  }catch(e){alert(e.message)}
}

async function loadProfile(){
  try{
    const p=await api('/api/profile');
    myRole=p.role||'owner';
    document.getElementById('profileInfo').innerHTML=`
      <div class="title">${esc(p.first_name||'')} ${esc(p.last_name||'')}</div>
      <div class="muted">@${esc(p.username||'не задан')} · ID ${p.id}</div>
      <div class="muted">${esc(p.phone||'')}</div>`;
    document.getElementById('partnerNotice').classList.toggle('hidden', myRole!=='partner');
    document.getElementById('ownerProfileEdit').classList.toggle('hidden', myRole==='partner');
    if(myRole!=='partner'){
      document.getElementById('firstName').value=p.first_name||'';
      document.getElementById('lastName').value=p.last_name||'';
      document.getElementById('about').value=p.about||'';
      loadShareList();
    }
  }catch(e){alert(e.message)}
}

async function loadShareList(){
  try{
    const a=await api('/api/share/list');
    const el=document.getElementById('shareList');
    el.innerHTML=a.length?a.map(x=>`
      <div class="share-row">
        <span>${esc(x.name)}</span>
        <button data-id="${x.id}">Убрать</button>
      </div>`).join(''):'<div class="muted">Доступ пока никому не выдан</div>';
    el.querySelectorAll('button[data-id]').forEach(b=>{
      b.onclick=async()=>{
        if(!confirm('Убрать доступ у '+b.previousElementSibling.textContent+'?'))return;
        try{ await api('/api/share/remove',{method:'POST',body:JSON.stringify({id:Number(b.dataset.id)})}); loadShareList(); }
        catch(e){alert(e.message)}
      };
    });
  }catch(e){
    document.getElementById('shareList').innerHTML='<div class="notice">'+esc(e.message)+'</div>';
  }
}

async function shareAdd(){
  const input=document.getElementById('shareTarget');
  const target=input.value.trim();
  if(!target){showToast('Укажите @username или ID');return}
  try{
    await api('/api/share/add',{method:'POST',body:JSON.stringify({target})});
    input.value='';
    showToast('Доступ выдан');
    loadShareList();
  }catch(e){alert(e.message)}
}

async function saveProfile(){
  try{
    await api('/api/profile',{method:'POST',body:JSON.stringify({
      first_name:document.getElementById('firstName').value,
      last_name:document.getElementById('lastName').value,
      about:document.getElementById('about').value,
    })});
    alert('Профиль обновлён');
  }catch(e){alert(e.message)}
}

async function logout(){
  if(!confirm('Отключить аккаунт на этом сервере?'))return;
  try{await api('/api/logout',{method:'POST'});location.reload()}
  catch(e){alert(e.message)}
}

init();
</script></body></html>"""


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "3000")))
