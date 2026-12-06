import os
import json
import hmac
import hashlib
import time
import asyncio
from urllib.parse import parse_qsl
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from telethon import TelegramClient
from telethon.errors import SessionPasswordNeededError
from telethon.tl.functions.account import UpdateProfileRequest
from aiogram import Bot, Dispatcher
from aiogram.filters import CommandStart
from aiogram.types import Message, InlineKeyboardMarkup, InlineKeyboardButton, WebAppInfo
import uvicorn

# Required environment variables:
# BOT_TOKEN, API_ID, API_HASH, OWNER_TG_ID, WEBAPP_URL
BOT_TOKEN = os.environ["BOT_TOKEN"]
API_ID = int(os.environ["API_ID"])
API_HASH = os.environ["API_HASH"]
OWNER_TG_ID = int(os.environ["OWNER_TG_ID"])
WEBAPP_URL = os.environ["WEBAPP_URL"].rstrip("/")

SESSION_PATH = Path(os.getenv("SESSION_PATH", "owner_account"))
app = FastAPI(title="Owner Telegram Client")
bot = Bot(BOT_TOKEN)
dp = Dispatcher()

client: Optional[TelegramClient] = None
pending_phone: Optional[str] = None
pending_code_hash: Optional[str] = None
login_lock = asyncio.Lock()


def verify_init_data(init_data: str) -> dict:
    """Verify Telegram Mini App initData using the bot token."""
    if not init_data:
        raise HTTPException(401, "Открой Mini App через своего бота")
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
        user = json.loads(pairs["user"])
        if int(user["id"]) != OWNER_TG_ID:
            raise HTTPException(403, "Нет доступа")
        return user
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(401, "Недействительная авторизация Mini App")


async def owner_auth(x_telegram_init_data: str = Header(default="")):
    return verify_init_data(x_telegram_init_data)


async def get_client() -> TelegramClient:
    global client
    if client is None:
        client = TelegramClient(str(SESSION_PATH), API_ID, API_HASH)
        await client.connect()
    if not await client.is_user_authorized():
        raise HTTPException(409, "Сначала подключи Telegram-аккаунт")
    me = await client.get_me()
    if not me or me.id != OWNER_TG_ID:
        await client.disconnect()
        client = None
        raise HTTPException(403, "Сессия принадлежит не владельцу")
    return client


class PhoneBody(BaseModel):
    phone: str


class CodeBody(BaseModel):
    code: str


class PasswordBody(BaseModel):
    password: str


class SendBody(BaseModel):
    peer: int
    message: str


class ReadBody(BaseModel):
    peer: int


class ProfileBody(BaseModel):
    first_name: str
    last_name: str = ""
    about: str = ""


@app.get("/", response_class=HTMLResponse)
async def home():
    return HTML


@app.get("/health")
async def health():
    return {"ok": True}


@app.post("/api/login/phone")
async def login_phone(body: PhoneBody, user=__import__("fastapi").Depends(owner_auth)):
    global client, pending_phone, pending_code_hash
    async with login_lock:
        if client is None:
            client = TelegramClient(str(SESSION_PATH), API_ID, API_HASH)
            await client.connect()
        if await client.is_user_authorized():
            me = await client.get_me()
            if me and me.id == OWNER_TG_ID:
                return {"ok": True, "authorized": True}
            await client.disconnect()
            client = None
            raise HTTPException(403, "На сервере обнаружена чужая сессия")
        try:
            sent = await client.send_code_request(body.phone.strip())
            pending_phone = body.phone.strip()
            pending_code_hash = sent.phone_code_hash
            return {"ok": True, "message": "Код отправлен в Telegram"}
        except Exception as e:
            raise HTTPException(400, f"Не удалось отправить код: {str(e)}")


@app.post("/api/login/code")
async def login_code(body: CodeBody, user=__import__("fastapi").Depends(owner_auth)):
    global client, pending_phone, pending_code_hash
    if client is None or not pending_phone or not pending_code_hash:
        raise HTTPException(400, "Сначала запроси код")
    try:
        await client.sign_in(pending_phone, body.code.strip(), phone_code_hash=pending_code_hash)
        me = await client.get_me()
        if not me or me.id != OWNER_TG_ID:
            await client.log_out()
            raise HTTPException(403, "Этот аккаунт не является аккаунтом владельца")
        pending_phone = pending_code_hash = None
        return {"ok": True, "authorized": True}
    except SessionPasswordNeededError:
        return {"ok": False, "password_required": True}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, f"Ошибка входа: {str(e)}")


@app.post("/api/login/password")
async def login_password(body: PasswordBody, user=__import__("fastapi").Depends(owner_auth)):
    global client, pending_phone, pending_code_hash
    if client is None:
        raise HTTPException(400, "Сессия входа не найдена")
    try:
        await client.sign_in(password=body.password)
        me = await client.get_me()
        if not me or me.id != OWNER_TG_ID:
            await client.log_out()
            raise HTTPException(403, "Этот аккаунт не является аккаунтом владельца")
        pending_phone = pending_code_hash = None
        return {"ok": True, "authorized": True}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, f"Ошибка пароля 2FA: {str(e)}")


@app.get("/api/status")
async def status(user=__import__("fastapi").Depends(owner_auth)):
    try:
        c = await get_client()
        me = await c.get_me()
        return {"authorized": True, "id": me.id, "first_name": me.first_name,
                "last_name": me.last_name, "username": me.username,
                "phone": me.phone, "premium": bool(getattr(me, "premium", False))}
    except HTTPException as e:
        if e.status_code == 409:
            return {"authorized": False}
        raise


@app.get("/api/dialogs")
async def dialogs(limit: int = 80, user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    result = []
    async for d in c.iter_dialogs(limit=max(1, min(limit, 100))):
        ent = d.entity
        result.append({
            "id": d.id,
            "title": d.name or "Без имени",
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
async def messages(peer: int, limit: int = 60, user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    entity = await c.get_entity(peer)
    result = []
    async for m in c.iter_messages(entity, limit=max(1, min(limit, 100))):
        result.append({
            "id": m.id,
            "text": m.message or "",
            "out": bool(m.out),
            "date": m.date.isoformat() if m.date else "",
            "media": bool(m.media),
            "reply_to": m.reply_to_msg_id,
            "views": m.views,
            "edited": bool(m.edit_date),
        })
    result.reverse()
    await c.send_read_acknowledge(entity)
    return result


@app.post("/api/send")
async def send(body: SendBody, user=__import__("fastapi").Depends(owner_auth)):
    if not body.message.strip():
        raise HTTPException(400, "Пустое сообщение")
    c = await get_client()
    sent = await c.send_message(body.peer, body.message.strip())
    return {"ok": True, "id": sent.id}


@app.post("/api/read")
async def mark_read(body: ReadBody, user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    await c.send_read_acknowledge(body.peer)
    return {"ok": True}


@app.get("/api/contacts")
async def contacts(user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    result = []
    async for u in c.iter_contacts():
        result.append({"id": u.id, "name": " ".join(x for x in [u.first_name, u.last_name] if x),
                       "username": u.username, "phone": u.phone})
    return result


@app.get("/api/search")
async def search(q: str, user=__import__("fastapi").Depends(owner_auth)):
    if not q.strip():
        return []
    c = await get_client()
    result = []
    async for d in c.iter_dialogs(limit=100):
        async for m in c.iter_messages(d.entity, search=q.strip(), limit=5):
            result.append({"peer": d.id, "chat": d.name, "id": m.id,
                           "text": m.message or "", "date": m.date.isoformat() if m.date else ""})
            if len(result) >= 40:
                return result
    return result


@app.get("/api/chats/{peer}/info")
async def chat_info(peer: int, user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    e = await c.get_entity(peer)
    return {"id": e.id, "title": getattr(e, "title", None),
            "username": getattr(e, "username", None),
            "participants_count": getattr(e, "participants_count", None),
            "about": getattr(e, "about", None),
            "broadcast": bool(getattr(e, "broadcast", False)),
            "megagroup": bool(getattr(e, "megagroup", False))}


@app.get("/api/profile")
async def profile(user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    me = await c.get_me()
    full = await c.get_entity("me")
    return {"id": me.id, "first_name": me.first_name, "last_name": me.last_name,
            "username": me.username, "phone": me.phone, "about": getattr(full, "about", "")}


@app.post("/api/profile")
async def update_profile(body: ProfileBody, user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    await c(UpdateProfileRequest(first_name=body.first_name,
                                 last_name=body.last_name, about=body.about))
    return {"ok": True}


@app.get("/api/participants/{peer}")
async def participants(peer: int, user=__import__("fastapi").Depends(owner_auth)):
    c = await get_client()
    result = []
    async for p in c.iter_participants(peer, limit=100):
        result.append({"id": p.id, "name": " ".join(x for x in [p.first_name, p.last_name] if x),
                       "username": p.username, "bot": bool(p.bot)})
    return result


@app.post("/api/logout")
async def logout(user=__import__("fastapi").Depends(owner_auth)):
    global client
    if client is not None:
        await client.log_out()
        client = None
    return {"ok": True}


@dp.message(CommandStart())
async def start(message: Message):
    if message.from_user.id != OWNER_TG_ID:
        await message.answer("Доступ запрещён.")
        return
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="Открыть клиент", web_app=WebAppInfo(url=WEBAPP_URL))
    ]])
    await message.answer("Личный Telegram Client", reply_markup=kb)


@app.on_event("startup")
async def startup():
    asyncio.create_task(dp.start_polling(bot))


@app.on_event("shutdown")
async def shutdown():
    global client
    if client is not None:
        await client.disconnect()
    await bot.session.close()


HTML = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<meta name="theme-color" content="#101114"><script src="https://telegram.org/js/telegram-web-app.js"></script>
<title>Private Telegram</title>
<style>
:root{color-scheme:dark;--bg:#101114;--panel:#181a20;--panel2:#20232b;--line:#292c35;--text:#f2f3f5;--muted:#9297a3;--accent:#8b9cff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
button,input,textarea{font:inherit}button{border:0;border-radius:12px;padding:12px 14px;background:var(--accent);color:#101114;font-weight:650}
input,textarea{width:100%;background:var(--panel2);border:1px solid var(--line);border-radius:12px;color:var(--text);padding:13px;outline:none}
.top{height:58px;display:flex;align-items:center;justify-content:space-between;padding:0 16px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:3}
.brand{font-weight:750;letter-spacing:.2px}.muted{color:var(--muted);font-size:12px}
.tabs{display:flex;gap:7px;padding:10px 12px;overflow:auto;border-bottom:1px solid var(--line)}
.tabs button{background:var(--panel);color:var(--muted);white-space:nowrap;padding:9px 12px}.tabs button.active{background:#30364b;color:#dce1ff}
main{padding:12px;max-width:760px;margin:auto}.row{display:flex;gap:11px;align-items:center;padding:13px 10px;border-bottom:1px solid var(--line);cursor:pointer}
.avatar{width:43px;height:43px;border-radius:50%;background:#30364b;display:grid;place-items:center;font-weight:700;flex:none}
.grow{flex:1;min-width:0}.title{font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.preview{color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:4px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:14px;margin:10px 0}
.stack{display:grid;gap:10px}.hidden{display:none!important}.toolbar{display:flex;gap:8px;margin:10px 0}.toolbar>*{flex:1}
.messages{display:flex;flex-direction:column;gap:8px;padding:8px 0 16px}.bubble{max-width:86%;padding:10px 12px;border-radius:15px;background:var(--panel2);white-space:pre-wrap;overflow-wrap:anywhere}.bubble.out{align-self:flex-end;background:#303b59}.bubble.in{align-self:flex-start}.time{font-size:10px;color:var(--muted);margin-top:5px}
.chathead{display:flex;align-items:center;gap:10px;padding:8px 0}.sendbar{display:flex;gap:8px;position:sticky;bottom:0;background:var(--bg);padding:10px 0}.sendbar textarea{resize:none;height:46px}.sendbar button{width:58px}
.smallbtn{background:var(--panel2);color:var(--text);padding:9px 11px}.notice{padding:12px;color:var(--muted);text-align:center}.section-title{font-size:19px;font-weight:750;margin:12px 0}
</style></head>
<body>
<header class="top"><div class="brand">private<span style="color:var(--accent)">.</span>telegram</div><div class="muted" id="state">Проверка…</div></header>
<nav class="tabs" id="tabs"><button class="active" data-page="chats">Чаты</button><button data-page="contacts">Контакты</button><button data-page="search">Поиск</button><button data-page="profile">Профиль</button></nav>
<main>
<section id="login" class="hidden"><div class="section-title">Подключение аккаунта</div><div class="card stack"><div class="muted">Введи номер телефона аккаунта, которым владеешь. Код подтверждения останется на сервере.</div><input id="phone" placeholder="+7 900 000-00-00"><button onclick="requestCode()">Получить код</button><input id="code" placeholder="Код из Telegram" class="hidden"><button id="codeBtn" class="hidden" onclick="submitCode()">Подтвердить код</button><input id="password" placeholder="Пароль двухэтапной проверки" class="hidden" type="password"><button id="passBtn" class="hidden" onclick="submitPassword()">Подтвердить пароль</button><div id="loginMsg" class="muted"></div></div></section>
<section id="chats"><div class="toolbar"><input id="dialogFilter" placeholder="Фильтр чатов…" oninput="filterDialogs()"><button class="smallbtn" onclick="loadDialogs()">↻</button></div><div id="dialogList"></div></section>
<section id="conversation" class="hidden"><div class="chathead"><button class="smallbtn" onclick="backChats()">←</button><div class="grow"><div class="title" id="chatTitle">Чат</div><div class="muted" id="chatSub"></div></div><button class="smallbtn" onclick="showChatInfo()">i</button></div><div id="messages" class="messages"></div><div class="sendbar"><textarea id="messageText" placeholder="Сообщение…"></textarea><button onclick="sendMessage()">➤</button></div></section>
<section id="contacts" class="hidden"><div class="section-title">Контакты</div><div id="contactList"></div></section>
<section id="search" class="hidden"><div class="section-title">Поиск по сообщениям</div><div class="toolbar"><input id="searchQuery" placeholder="Что найти?"><button onclick="doSearch()">Найти</button></div><div id="searchResults"></div></section>
<section id="profile" class="hidden"><div class="section-title">Аккаунт</div><div class="card stack" id="profileInfo"></div><div class="section-title">Редактирование профиля</div><div class="card stack"><input id="firstName" placeholder="Имя"><input id="lastName" placeholder="Фамилия"><textarea id="about" placeholder="О себе"></textarea><button onclick="saveProfile()">Сохранить профиль</button></div><button class="smallbtn" onclick="logout()">Отключить аккаунт</button></section>
</main>
<script>
const tg=window.Telegram?.WebApp;tg?.ready();tg?.expand();
const headers={'Content-Type':'application/json','X-Telegram-Init-Data':tg?.initData||''};
let dialogs=[],activePeer=null,activeTitle='';
async function api(url,opts={}){const r=await fetch(url,{...opts,headers:{...headers,...(opts.headers||{})}});let d=await r.json();if(!r.ok)throw Error(d.detail||'Ошибка запроса');return d}
function msg(s){document.getElementById('loginMsg').textContent=s}
function showPage(p){document.querySelectorAll('main>section').forEach(x=>x.classList.add('hidden'));document.getElementById(p).classList.remove('hidden');document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('active',b.dataset.page===p));document.getElementById('conversation').classList.add('hidden')}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{showPage(b.dataset.page);if(b.dataset.page==='contacts')loadContacts();if(b.dataset.page==='profile')loadProfile()});
async function init(){try{const s=await api('/api/status');if(!s.authorized){document.getElementById('tabs').classList.add('hidden');showPage('login');document.getElementById('state').textContent='Не подключён'}else{document.getElementById('login').classList.add('hidden');document.getElementById('state').textContent='Подключён';loadDialogs()}}catch(e){document.getElementById('state').textContent='Ошибка доступа';msg(e.message);showPage('login')}}
async function requestCode(){try{let d=await api('/api/login/phone',{method:'POST',body:JSON.stringify({phone:document.getElementById('phone').value})});msg(d.message);['code','codeBtn'].forEach(x=>document.getElementById(x).classList.remove('hidden'))}catch(e){msg(e.message)}}
async function submitCode(){try{let d=await api('/api/login/code',{method:'POST',body:JSON.stringify({code:document.getElementById('code').value})});if(d.password_required){['password','passBtn'].forEach(x=>document.getElementById(x).classList.remove('hidden'));msg('Нужен пароль двухэтапной проверки')}else location.reload()}catch(e){msg(e.message)}}
async function submitPassword(){try{await api('/api/login/password',{method:'POST',body:JSON.stringify({password:document.getElementById('password').value})});location.reload()}catch(e){msg(e.message)}}
async function loadDialogs(){try{dialogs=await api('/api/dialogs');renderDialogs(dialogs)}catch(e){document.getElementById('dialogList').innerHTML='<div class="notice">'+e.message+'</div>'}}
function renderDialogs(items){let el=document.getElementById('dialogList');el.innerHTML=items.map(d=>`<div class="row" onclick="openChat(${d.id},${JSON.stringify(d.title).replace(/</g,'&lt;')})"><div class="avatar">${esc((d.title||'?').slice(0,1).toUpperCase())}</div><div class="grow"><div class="title">${esc(d.title)}</div><div class="preview">${esc(d.message||'Нет сообщений')}</div></div><div class="muted">${d.unread?d.unread+' new':''}</div></div>`).join('')||'<div class="notice">Диалогов пока нет</div>'}
function filterDialogs(){let q=document.getElementById('dialogFilter').value.toLowerCase();renderDialogs(dialogs.filter(d=>d.title.toLowerCase().includes(q)||d.message.toLowerCase().includes(q)))}
async function openChat(peer,title){activePeer=peer;activeTitle=title;document.getElementById('chats').classList.add('hidden');document.getElementById('tabs').classList.add('hidden');document.getElementById('conversation').classList.remove('hidden');document.getElementById('chatTitle').textContent=title;document.getElementById('chatSub').textContent='Загрузка…';await loadMessages()}
async function loadMessages(){try{let ms=await api('/api/messages/'+activePeer);document.getElementById('chatSub').textContent=ms.length+' сообщений';document.getElementById('messages').innerHTML=ms.map(m=>`<div class="bubble ${m.out?'out':'in'}">${esc(m.text|| (m.media?'[Медиа]':''))}<div class="time">${new Date(m.date).toLocaleString()}</div></div>`).join('');window.scrollTo(0,document.body.scrollHeight)}catch(e){document.getElementById('messages').textContent=e.message}}
async function sendMessage(){let box=document.getElementById('messageText'),text=box.value.trim();if(!text||activePeer===null)return;try{await api('/api/send',{method:'POST',body:JSON.stringify({peer:activePeer,message:text})});box.value='';await loadMessages()}catch(e){alert(e.message)}}
function backChats(){document.getElementById('conversation').classList.add('hidden');document.getElementById('chats').classList.remove('hidden');document.getElementById('tabs').classList.remove('hidden');loadDialogs()}
async function showChatInfo(){try{let d=await api('/api/chats/'+activePeer+'/info');alert([d.title||activeTitle,d.username?'@'+d.username:'',d.participants_count?'Участников: '+d.participants_count:'',d.about||''].filter(Boolean).join('\n'))}catch(e){alert(e.message)}}
async function loadContacts(){try{let a=await api('/api/contacts');document.getElementById('contactList').innerHTML=a.map(x=>`<div class="row"><div class="avatar">${esc((x.name||'?')[0])}</div><div class="grow"><div class="title">${esc(x.name||'Без имени')}</div><div class="preview">${x.username?'@'+esc(x.username):esc(x.phone||'')}</div></div></div>`).join('')||'<div class="notice">Контактов нет</div>'}catch(e){alert(e.message)}}
async function doSearch(){try{let q=document.getElementById('searchQuery').value;let a=await api('/api/search?q='+encodeURIComponent(q));document.getElementById('searchResults').innerHTML=a.map(x=>`<div class="row" onclick="openChat(${x.peer},${JSON.stringify(x.chat)})"><div class="grow"><div class="title">${esc(x.chat)}</div><div class="preview">${esc(x.text)}</div></div></div>`).join('')||'<div class="notice">Ничего не найдено</div>'}catch(e){alert(e.message)}}
async function loadProfile(){try{let p=await api('/api/profile');document.getElementById('profileInfo').innerHTML=`<div class="title">${esc(p.first_name||'')} ${esc(p.last_name||'')}</div><div class="muted">@${esc(p.username||'не задан')} · ID ${p.id}</div><div class="muted">${esc(p.phone||'')}</div>`;firstName.value=p.first_name||'';lastName.value=p.last_name||'';about.value=p.about||''}catch(e){alert(e.message)}}
async function saveProfile(){try{await api('/api/profile',{method:'POST',body:JSON.stringify({first_name:firstName.value,last_name:lastName.value,about:about.value})});alert('Профиль обновлён')}catch(e){alert(e.message)}}
async function logout(){if(!confirm('Отключить аккаунт на этом сервере?'))return;try{await api('/api/logout',{method:'POST'});location.reload()}catch(e){alert(e.message)}}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
init();
</script></body></html>"""


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "3000")))
