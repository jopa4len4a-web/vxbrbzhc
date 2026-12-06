import os
import json
import hmac
import hashlib
import time
import asyncio
from urllib.parse import parse_qsl
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.tl.functions.account import UpdateProfileRequest
from aiogram import Bot, Dispatcher
from aiogram.filters import CommandStart
from aiogram.types import Message, InlineKeyboardMarkup, InlineKeyboardButton, WebAppInfo
import uvicorn

# Обязательные переменные окружения:
# BOT_TOKEN, API_ID, API_HASH, WEBAPP_URL
BOT_TOKEN = os.environ["BOT_TOKEN"]
API_ID = int(os.environ["API_ID"])
API_HASH = os.environ["API_HASH"]
WEBAPP_URL = os.environ["WEBAPP_URL"].rstrip("/")

SESSIONS_DIR = Path(os.getenv("SESSIONS_DIR", "sessions"))
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Multi-user Telegram Client")
bot = Bot(BOT_TOKEN)
dp = Dispatcher()

clients: dict[int, TelegramClient] = {}
clients_lock = asyncio.Lock()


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
        user = json.loads(pairs["user"])
        return user
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(401, "Недействительная авторизация Mini App")


async def user_auth(x_telegram_init_data: str = Header(default="")):
    return verify_init_data(x_telegram_init_data)


def _session_file(tg_user_id: int) -> Path:
    return SESSIONS_DIR / f"{tg_user_id}.json"


async def get_client_for(tg_user_id: int) -> TelegramClient:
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

    sf = _session_file(tg_user_id)
    if not sf.exists():
        raise HTTPException(409, "Сначала подключи Telegram-аккаунт")

    try:
        data = json.loads(sf.read_text(encoding="utf-8"))
    except Exception:
        raise HTTPException(409, "Файл сессии повреждён, подключи заново")

    if int(data.get("api_id", 0)) != API_ID or data.get("api_hash") != API_HASH:
        raise HTTPException(409, "Сессия сохранена с другими API_ID/API_HASH")

    c = TelegramClient(StringSession(data["session"]), API_ID, API_HASH)
    await c.connect()
    if not await c.is_user_authorized():
        await c.disconnect()
        raise HTTPException(409, "Сессия недействительна, подключи заново")

    clients[tg_user_id] = c
    return c


class SessionBody(BaseModel):
    session: str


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

            sf = _session_file(tg_user_id)
            sf.write_text(json.dumps({
                "api_id": API_ID,
                "api_hash": API_HASH,
                "session": raw,
                "telegram_account_id": me.id,
            }), encoding="utf-8")
            try:
                sf.chmod(0o600)
            except OSError:
                pass

            old = clients.pop(tg_user_id, None)
            if old is not None:
                try:
                    await old.disconnect()
                except Exception:
                    pass
            clients[tg_user_id] = candidate

            return {
                "ok": True, "authorized": True, "id": me.id,
                "first_name": me.first_name, "username": me.username,
            }
        except HTTPException:
            await candidate.disconnect()
            raise
        except Exception as e:
            await candidate.disconnect()
            raise HTTPException(400, f"Не удалось подключить сессию: {e}")


@app.get("/api/status")
async def status(user=Depends(user_auth)):
    try:
        c = await get_client_for(int(user["id"]))
        me = await c.get_me()
        return {
            "authorized": True, "id": me.id, "first_name": me.first_name,
            "last_name": me.last_name, "username": me.username,
            "phone": me.phone, "premium": bool(getattr(me, "premium", False)),
        }
    except HTTPException as e:
        if e.status_code == 409:
            return {"authorized": False}
        raise


@app.get("/api/dialogs")
async def dialogs(limit: int = 80, user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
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
async def messages(peer: int, limit: int = 60, user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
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
    try:
        await c.send_read_acknowledge(entity)
    except Exception:
        pass
    return result


@app.post("/api/send")
async def send(body: SendBody, user=Depends(user_auth)):
    if not body.message.strip():
        raise HTTPException(400, "Пустое сообщение")
    c = await get_client_for(int(user["id"]))
    sent = await c.send_message(body.peer, body.message.strip())
    return {"ok": True, "id": sent.id}


@app.post("/api/read")
async def mark_read(body: ReadBody, user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
    await c.send_read_acknowledge(body.peer)
    return {"ok": True}


@app.get("/api/contacts")
async def contacts(user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
    result = []
    async for u in c.iter_contacts():
        result.append({
            "id": u.id,
            "name": " ".join(x for x in [u.first_name, u.last_name] if x),
            "username": u.username, "phone": u.phone,
        })
    return result


@app.get("/api/search")
async def search(q: str, user=Depends(user_auth)):
    if not q.strip():
        return []
    c = await get_client_for(int(user["id"]))
    result = []
    async for d in c.iter_dialogs(limit=100):
        async for m in c.iter_messages(d.entity, search=q.strip(), limit=5):
            result.append({
                "peer": d.id, "chat": d.name, "id": m.id,
                "text": m.message or "",
                "date": m.date.isoformat() if m.date else "",
            })
            if len(result) >= 40:
                return result
    return result


@app.get("/api/chats/{peer}/info")
async def chat_info(peer: int, user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
    e = await c.get_entity(peer)
    return {
        "id": e.id, "title": getattr(e, "title", None),
        "username": getattr(e, "username", None),
        "participants_count": getattr(e, "participants_count", None),
        "about": getattr(e, "about", None),
        "broadcast": bool(getattr(e, "broadcast", False)),
        "megagroup": bool(getattr(e, "megagroup", False)),
    }


@app.get("/api/profile")
async def profile(user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
    me = await c.get_me()
    full = await c.get_entity("me")
    return {
        "id": me.id, "first_name": me.first_name, "last_name": me.last_name,
        "username": me.username, "phone": me.phone,
        "about": getattr(full, "about", ""),
    }


@app.post("/api/profile")
async def update_profile(body: ProfileBody, user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
    await c(UpdateProfileRequest(first_name=body.first_name,
                                 last_name=body.last_name, about=body.about))
    return {"ok": True}


@app.get("/api/participants/{peer}")
async def participants(peer: int, user=Depends(user_auth)):
    c = await get_client_for(int(user["id"]))
    result = []
    async for p in c.iter_participants(peer, limit=100):
        result.append({
            "id": p.id,
            "name": " ".join(x for x in [p.first_name, p.last_name] if x),
            "username": p.username, "bot": bool(p.bot),
        })
    return result


@app.post("/api/logout")
async def logout(user=Depends(user_auth)):
    tg_user_id = int(user["id"])
    c = clients.pop(tg_user_id, None)
    if c is not None:
        try:
            await c.log_out()
        except Exception:
            try:
                await c.disconnect()
            except Exception:
                pass
    sf = _session_file(tg_user_id)
    if sf.exists():
        try:
            sf.unlink()
        except OSError:
            pass
    return {"ok": True}


@dp.message(CommandStart())
async def start(message: Message):
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="Открыть клиент", web_app=WebAppInfo(url=WEBAPP_URL))
    ]])
    await message.answer(
        "Личный Telegram Client\n\nОткрой Mini App и подключи свой аккаунт через Telethon StringSession.",
        reply_markup=kb,
    )


@app.on_event("startup")
async def startup():
    asyncio.create_task(dp.start_polling(bot))


@app.on_event("shutdown")
async def shutdown():
    for c in list(clients.values()):
        try:
            await c.disconnect()
        except Exception:
            pass
    clients.clear()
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
<section id="login" class="hidden"><div class="section-title">Подключение сессии</div><div class="card stack"><div class="muted">Вставь собственную Telethon StringSession. Она отправляется только на сервер по HTTPS и не отображается обратно.</div><textarea id="sessionString" rows="5" placeholder="Вставь StringSession…"></textarea><button onclick="connectSession()">Подключить аккаунт</button><div id="loginMsg" class="muted"></div></div></section>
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

async function api(url,opts={}){
  const r=await fetch(url,{...opts,headers:{...headers,...(opts.headers||{})}});
  let d=await r.json().catch(()=>({detail:'Пустой ответ сервера'}));
  if(!r.ok)throw Error(d.detail||'Ошибка запроса');
  return d;
}
function msg(s){document.getElementById('loginMsg').textContent=s}
function showPage(p){
  document.querySelectorAll('main>section').forEach(x=>x.classList.add('hidden'));
  document.getElementById(p).classList.remove('hidden');
  document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('active',b.dataset.page===p));
  document.getElementById('conversation').classList.add('hidden');
}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{
  showPage(b.dataset.page);
  if(b.dataset.page==='contacts')loadContacts();
  if(b.dataset.page==='profile')loadProfile();
});

async function init(){
  try{
    const s=await api('/api/status');
    if(!s.authorized){
      document.getElementById('tabs').classList.add('hidden');
      showPage('login');
      document.getElementById('state').textContent='Не подключён';
    }else{
      document.getElementById('login').classList.add('hidden');
      document.getElementById('state').textContent='Подключён';
      loadDialogs();
    }
  }catch(e){
    document.getElementById('state').textContent='Ошибка доступа';
    msg(e.message);
    showPage('login');
  }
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
  el.innerHTML=items.map(d=>`
    <div class="row" data-peer="${d.id}">
      <div class="avatar">${esc((d.title||'?').slice(0,1).toUpperCase())}</div>
      <div class="grow">
        <div class="title">${esc(d.title)}</div>
        <div class="preview">${esc(d.message||'Нет сообщений')}</div>
      </div>
      <div class="muted">${d.unread?d.unread+' new':''}</div>
    </div>`).join('');
  el.querySelectorAll('.row').forEach(r=>{
    const id=Number(r.dataset.peer);
    const d=dialogs.find(x=>x.id===id);
    r.onclick=()=>openChat(id, d?d.title:'Чат');
  });
}

function filterDialogs(){
  const q=document.getElementById('dialogFilter').value.toLowerCase();
  renderDialogs(dialogs.filter(d=>
    (d.title||'').toLowerCase().includes(q)||(d.message||'').toLowerCase().includes(q)
  ));
}

async function openChat(peer,title){
  activePeer=peer;activeTitle=title;
  document.getElementById('chats').classList.add('hidden');
  document.getElementById('tabs').classList.add('hidden');
  document.getElementById('conversation').classList.remove('hidden');
  document.getElementById('chatTitle').textContent=title;
  document.getElementById('chatSub').textContent='Загрузка…';
  document.getElementById('messages').innerHTML='';
  await loadMessages();
}

async function loadMessages(){
  try{
    const ms=await api('/api/messages/'+activePeer);
    document.getElementById('chatSub').textContent=ms.length+' сообщений';
    document.getElementById('messages').innerHTML=ms.map(m=>`
      <div class="bubble ${m.out?'out':'in'}">
        ${esc(m.text||(m.media?'[Медиа]':''))}
        <div class="time">${m.date?new Date(m.date).toLocaleString():''}</div>
      </div>`).join('');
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
  }catch(e){alert(e.message)}
}

function backChats(){
  document.getElementById('conversation').classList.add('hidden');
  document.getElementById('chats').classList.remove('hidden');
  document.getElementById('tabs').classList.remove('hidden');
  loadDialogs();
}

async function showChatInfo(){
  try{
    const d=await api('/api/chats/'+activePeer+'/info');
    alert([d.title||activeTitle,
      d.username?'@'+d.username:'',
      d.participants_count?'Участников: '+d.participants_count:'',
      d.about||''].filter(Boolean).join('\n'));
  }catch(e){alert(e.message)}
}

async function loadContacts(){
  try{
    const a=await api('/api/contacts');
    document.getElementById('contactList').innerHTML=a.map(x=>`
      <div class="row">
        <div class="avatar">${esc((x.name||'?')[0]||'?')}</div>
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
      r.onclick=()=>openChat(x.peer, x.chat||'Чат');
    });
  }catch(e){alert(e.message)}
}

async function loadProfile(){
  try{
    const p=await api('/api/profile');
    document.getElementById('profileInfo').innerHTML=`
      <div class="title">${esc(p.first_name||'')} ${esc(p.last_name||'')}</div>
      <div class="muted">@${esc(p.username||'не задан')} · ID ${p.id}</div>
      <div class="muted">${esc(p.phone||'')}</div>`;
    document.getElementById('firstName').value=p.first_name||'';
    document.getElementById('lastName').value=p.last_name||'';
    document.getElementById('about').value=p.about||'';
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

function esc(s){
  return String(s??'').replace(/[&<>"']/g,c=>({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[c]));
}

init();
</script></body></html>"""


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "3000")))
