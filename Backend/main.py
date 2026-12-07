"""Euphoria BioTrack - Phase 1 API (FastAPI + SQLite). Run: uvicorn main:app --reload"""
import csv, io, hashlib, os, re, secrets, sqlite3, time, uuid
from datetime import datetime, timedelta
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Header, Query
from fastapi.responses import StreamingResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles

BASE = Path(__file__).parent
UPLOADS = BASE / "uploads"; UPLOADS.mkdir(exist_ok=True)
DB = BASE / "biotrack.db"
CATEGORIES = ["Birds", "Plants", "Insects", "Mammals", "Reptiles", "Amphibians", "Fungi", "Other"]
METHODS = ["Field observation", "Photograph", "Audio recording", "Camera trap", "Existing database"]
CONFIDENCE = ["High", "Medium", "Low", "Unidentified"]
ROLES = ["observer", "researcher", "coordinator", "admin"]
IMG_EXT, AUDIO_EXT = {".jpg", ".jpeg", ".png", ".webp"}, {".mp3", ".wav", ".m4a", ".ogg", ".flac"}
MAX_IMG, MAX_AUDIO = 8 * 2**20, 25 * 2**20

app = FastAPI(title="Euphoria BioTrack API")

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c

def hash_pw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('observer','researcher','coordinator','admin')), salt TEXT NOT NULL, pw_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS locations(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY, common_name TEXT NOT NULL, scientific_name TEXT,
  category TEXT NOT NULL, location_id INTEGER NOT NULL REFERENCES locations(id), lat REAL, lon REAL,
  observed_at TEXT NOT NULL, method TEXT NOT NULL, duration_min INTEGER, observer_id INTEGER NOT NULL REFERENCES users(id),
  conditions TEXT, notes TEXT, confidence TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'Euphoria BioTrack form',
  status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Verified','Needs Review','Rejected')),
  is_demo INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, survey_id TEXT REFERENCES surveys(id), sensitive INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS media_files(id INTEGER PRIMARY KEY, observation_id TEXT NOT NULL REFERENCES observations(id),
  kind TEXT NOT NULL, filename TEXT NOT NULL, original_name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS verification_records(id INTEGER PRIMARY KEY, observation_id TEXT NOT NULL REFERENCES observations(id),
  verifier_id INTEGER NOT NULL REFERENCES users(id), old_status TEXT, new_status TEXT NOT NULL, old_name TEXT, new_name TEXT,
  scientific_name TEXT, comment TEXT, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS survey_zones(id INTEGER PRIMARY KEY, location_id INTEGER NOT NULL REFERENCES locations(id), name TEXT NOT NULL, UNIQUE(location_id,name));
CREATE TABLE IF NOT EXISTS surveys(id TEXT PRIMARY KEY, name TEXT NOT NULL, location_id INTEGER NOT NULL REFERENCES locations(id),
  zone_id INTEGER REFERENCES survey_zones(id), survey_date TEXT NOT NULL, start_time TEXT NOT NULL, end_time TEXT NOT NULL, method TEXT NOT NULL,
  lead_id INTEGER NOT NULL REFERENCES users(id), duration_min INTEGER NOT NULL, effort_value REAL NOT NULL, effort_unit TEXT NOT NULL,
  conditions TEXT, notes TEXT, is_demo INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, format TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_obs_survey ON observations(survey_id);
CREATE INDEX IF NOT EXISTS ix_obs_status ON observations(status);
CREATE INDEX IF NOT EXISTS ix_obs_cat ON observations(category);
CREATE INDEX IF NOT EXISTS ix_obs_name ON observations(common_name);
"""

UNITS = {"Field observation": "observation-hours", "Photograph": "observation-hours", "Audio recording": "recorder-hours",
         "Camera trap": "camera-nights", "Existing database": "records reviewed"}
DEFAULT_SETTINGS = {"org_name": "Euphoria BioTrack", "allow_signup": "0"}
SESSION_HOURS = 12
fails = {}  # username -> recent failed-login timestamps (simple in-memory rate limit)

@app.on_event("startup")
def init():
    """Starts with an empty database. The first administrator is created in the browser (/api/setup)."""
    with db() as c:
        c.executescript(SCHEMA)
        for k, v in DEFAULT_SETTINGS.items(): c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))

def current_user(authorization: str = Header(None), token: str = Query(None)):
    t = token or (authorization or "").removeprefix("Bearer ").strip()
    with db() as c:
        u = c.execute("SELECT u.*, s.created_at AS session_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?", (t,)).fetchone()
        if u and (not u["active"] or datetime.utcnow() - datetime.fromisoformat(u["session_at"]) > timedelta(hours=SESSION_HOURS)):
            c.execute("DELETE FROM sessions WHERE token=?", (t,)); u = None
    if not u: raise HTTPException(401, "Please sign in again.")
    d = dict(u); d["token"] = t; return d

def need(*roles):
    def dep(u=Depends(current_user)):
        if u["role"] not in roles: raise HTTPException(403, "Your role cannot do this.")
        return u
    return dep

def pw_ok(p):
    if len(p) < 8: raise HTTPException(422, "Password must be at least 8 characters.")

def setting(c, k): return c.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()[0]

def make_user(c, username, name, password, role):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_.-]{3,30}", username): raise HTTPException(422, "Username must be 3 to 30 letters, numbers, dots, dashes or underscores.")
    if not name.strip(): raise HTTPException(422, "Name is required.")
    pw_ok(password)
    if c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone(): raise HTTPException(409, "That username is already taken.")
    salt = secrets.token_hex(8)
    c.execute("INSERT INTO users(username,name,role,salt,pw_hash) VALUES(?,?,?,?,?)", (username, name.strip(), role, salt, hash_pw(password, salt)))

@app.get("/api/status")
def status():
    with db() as c:
        return {"needs_setup": c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0,
                "allow_signup": setting(c, "allow_signup") == "1", "org_name": setting(c, "org_name")}

@app.post("/api/setup", status_code=201)
def setup(name: str = Form(...), username: str = Form(...), password: str = Form(...)):
    with db() as c:
        if c.execute("SELECT COUNT(*) FROM users").fetchone()[0]: raise HTTPException(403, "Setup is already complete.")
        make_user(c, username, name, password, "admin")
    return {"ok": True}

@app.post("/api/register", status_code=201)
def register(name: str = Form(...), username: str = Form(...), password: str = Form(...)):
    with db() as c:
        if setting(c, "allow_signup") != "1": raise HTTPException(403, "Self-registration is off. Ask an administrator for an account.")
        make_user(c, username, name, password, "observer")
    return {"ok": True}

@app.post("/api/login")
def login(username: str = Form(...), password: str = Form(...)):
    key, now = username.strip().lower(), time.time()
    recent = [t for t in fails.get(key, []) if now - t < 600]
    if len(recent) >= 5: raise HTTPException(429, "Too many failed attempts. Try again in 10 minutes.")
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (key,)).fetchone()
        if not u or not u["active"] or not secrets.compare_digest(u["pw_hash"], hash_pw(password, u["salt"])):
            fails[key] = recent + [now]; raise HTTPException(401, "Wrong username or password.")
        fails.pop(key, None); t = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (t, u["id"], datetime.utcnow().isoformat()))
    return {"token": t, "user": {"name": u["name"], "role": u["role"], "username": u["username"]}}

@app.post("/api/logout")
def logout(u=Depends(current_user)):
    with db() as c: c.execute("DELETE FROM sessions WHERE token=?", (u["token"],))
    return {"ok": True}

@app.post("/api/me/password")
def change_password(current_password: str = Form(...), new_password: str = Form(...), u=Depends(current_user)):
    pw_ok(new_password)
    if not secrets.compare_digest(u["pw_hash"], hash_pw(current_password, u["salt"])): raise HTTPException(422, "Current password is incorrect.")
    salt = secrets.token_hex(8)
    with db() as c:
        c.execute("UPDATE users SET salt=?, pw_hash=? WHERE id=?", (salt, hash_pw(new_password, salt), u["id"]))
        c.execute("DELETE FROM sessions WHERE user_id=? AND token!=?", (u["id"], u["token"]))
    return {"ok": True}

@app.get("/api/users")
def list_users(u=Depends(need("admin"))):
    with db() as c: return [dict(r) for r in c.execute("SELECT id,username,name,role,active FROM users ORDER BY name")]

@app.post("/api/users", status_code=201)
def create_user(name: str = Form(...), username: str = Form(...), password: str = Form(...), role: str = Form(...), u=Depends(need("admin"))):
    if role not in ROLES: raise HTTPException(422, "Invalid role.")
    with db() as c: make_user(c, username, name, password, role)
    return {"ok": True}

@app.post("/api/users/{uid}")
def update_user(uid: int, role: str = Form(""), active: str = Form(""), password: str = Form(""), u=Depends(need("admin"))):
    with db() as c:
        t = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not t: raise HTTPException(404, "User not found.")
        new_role = role or t["role"]; new_active = int(active) if active in ("0", "1") else t["active"]
        if new_role not in ROLES: raise HTTPException(422, "Invalid role.")
        if t["role"] == "admin" and (new_role != "admin" or not new_active) and \
           c.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id!=?", (uid,)).fetchone()[0] == 0:
            raise HTTPException(422, "At least one active administrator is required.")
        c.execute("UPDATE users SET role=?, active=? WHERE id=?", (new_role, new_active, uid))
        if password:
            pw_ok(password); salt = secrets.token_hex(8)
            c.execute("UPDATE users SET salt=?, pw_hash=? WHERE id=?", (salt, hash_pw(password, salt), uid))
        if not new_active or new_role != t["role"] or password: c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    return {"ok": True}

@app.get("/api/settings")
def get_settings(u=Depends(need("admin"))):
    with db() as c: return {k: setting(c, k) for k in DEFAULT_SETTINGS}

@app.post("/api/settings")
def save_settings(org_name: str = Form(...), allow_signup: str = Form("0"), u=Depends(need("admin"))):
    if not org_name.strip(): raise HTTPException(422, "Organisation name is required.")
    with db() as c:
        c.execute("UPDATE settings SET value=? WHERE key='org_name'", (org_name.strip(),))
        c.execute("UPDATE settings SET value=? WHERE key='allow_signup'", ("1" if allow_signup == "1" else "0",))
    return {"ok": True}

@app.get("/api/meta")
def meta(): return {"categories": CATEGORIES, "methods": METHODS, "confidence": CONFIDENCE}

def generalise(d, u):
    """Sensitive species: only admins see exact coordinates; everyone else gets ~10 km precision."""
    if d.get("sensitive") and u["role"] != "admin" and d.get("lat") is not None and d.get("lon") is not None:
        d["lat"], d["lon"], d["generalised"] = round(d["lat"], 1), round(d["lon"], 1), True
    return d

def row_to_obs(r, c, u):
    d = dict(r)
    d["media"] = [dict(m) for m in c.execute("SELECT id,kind,filename FROM media_files WHERE observation_id=?", (d["id"],))]
    return generalise(d, u)

@app.get("/api/observations")
def list_obs(q: str = "", category: str = "", status: str = "", sort: str = "newest", u=Depends(current_user)):
    sql = """SELECT o.*, l.name AS location, us.name AS observer, s.name AS survey_name FROM observations o JOIN locations l ON l.id=o.location_id LEFT JOIN surveys s ON s.id=o.survey_id
             JOIN users us ON us.id=o.observer_id WHERE 1=1"""
    p = []
    if q: sql += " AND (o.common_name LIKE ? OR o.scientific_name LIKE ? OR l.name LIKE ?)"; p += [f"%{q}%"] * 3
    if category: sql += " AND o.category=?"; p.append(category)
    if status: sql += " AND o.status=?"; p.append(status)
    sql += {"newest": " ORDER BY o.observed_at DESC", "oldest": " ORDER BY o.observed_at ASC", "name": " ORDER BY o.common_name"}.get(sort, "")
    with db() as c: return [row_to_obs(r, c, u) for r in c.execute(sql, p)]

async def save_file(f: UploadFile, allowed, limit, kind):
    ext = Path(f.filename or "").suffix.lower()
    if ext not in allowed: raise HTTPException(422, f"{kind} must be one of: {', '.join(sorted(allowed))}.")
    data = await f.read()
    if len(data) > limit: raise HTTPException(422, f"{kind} is larger than {limit // 2**20} MB.")
    name = f"{uuid.uuid4().hex}{ext}"; (UPLOADS / name).write_bytes(data)
    return name

@app.post("/api/observations", status_code=201)
async def add_obs(common_name: str = Form(""), scientific_name: str = Form(""), category: str = Form(...), location: str = Form(...),
                  lat: float = Form(None), lon: float = Form(None), observed_at: str = Form(...), method: str = Form(...),
                  duration_min: int = Form(None), conditions: str = Form(""), notes: str = Form(""), confidence: str = Form("Low"), survey_id: str = Form(""), sensitive: str = Form(""),
                  photo: UploadFile = File(None), audio: UploadFile = File(None), u=Depends(need("observer", "researcher", "admin"))):
    if category not in CATEGORIES or method not in METHODS or confidence not in CONFIDENCE: raise HTTPException(422, "Invalid category, method or confidence.")
    if not location.strip(): raise HTTPException(422, "Location name is required.")
    try: datetime.fromisoformat(observed_at)
    except ValueError: raise HTTPException(422, "Observation date and time are invalid.")
    if lat is not None and not (-90 <= lat <= 90 and -180 <= lon <= 180 if lon is not None else False): raise HTTPException(422, "GPS coordinates are out of range.")
    name = common_name.strip() or "Unidentified species"
    if not common_name.strip(): confidence = "Unidentified"
    if survey_id:
        with db() as c0:
            if not c0.execute("SELECT 1 FROM surveys WHERE id=?", (survey_id,)).fetchone(): raise HTTPException(422, "Selected survey does not exist.")
    files = []
    if photo and photo.filename: files.append(("photo", await save_file(photo, IMG_EXT, MAX_IMG, "Photograph"), photo.filename))
    if audio and audio.filename: files.append(("audio", await save_file(audio, AUDIO_EXT, MAX_AUDIO, "Audio"), audio.filename))
    oid = f"OBS-{uuid.uuid4().hex[:8].upper()}"
    with db() as c:
        c.execute("INSERT OR IGNORE INTO locations(name) VALUES(?)", (location.strip(),))
        lid = c.execute("SELECT id FROM locations WHERE name=?", (location.strip(),)).fetchone()[0]
        c.execute("""INSERT INTO observations(id,common_name,scientific_name,category,location_id,lat,lon,observed_at,method,duration_min,
                     observer_id,conditions,notes,confidence,created_at,survey_id,sensitive) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (oid, name, scientific_name.strip(), category, lid, lat, lon, observed_at, method, duration_min, u["id"],
                   conditions, notes, confidence, datetime.utcnow().isoformat(), survey_id or None, 1 if sensitive else 0))
        for k, fn, orig in files: c.execute("INSERT INTO media_files(observation_id,kind,filename,original_name) VALUES(?,?,?,?)", (oid, k, fn, orig))
    return {"id": oid, "status": "Pending"}

@app.post("/api/observations/{oid}/verify")
def verify(oid: str, status: str = Form(...), common_name: str = Form(""), scientific_name: str = Form(""), comment: str = Form(""),
           u=Depends(need("admin"))):
    if status not in ("Verified", "Needs Review", "Rejected", "Pending"): raise HTTPException(422, "Invalid status.")
    with db() as c:
        o = c.execute("SELECT * FROM observations WHERE id=?", (oid,)).fetchone()
        if not o: raise HTTPException(404, "Observation not found.")
        new_name = common_name.strip() or o["common_name"]; sci = scientific_name.strip() or o["scientific_name"]
        c.execute("UPDATE observations SET status=?, common_name=?, scientific_name=? WHERE id=?", (status, new_name, sci, oid))
        c.execute("INSERT INTO verification_records(observation_id,verifier_id,old_status,new_status,old_name,new_name,scientific_name,comment,at) VALUES(?,?,?,?,?,?,?,?,?)",
                  (oid, u["id"], o["status"], status, o["common_name"], new_name, sci, comment, datetime.utcnow().isoformat()))
    return {"ok": True}

@app.get("/api/observations/{oid}/history")
def history(oid: str, u=Depends(current_user)):
    with db() as c:
        return [dict(r) for r in c.execute("""SELECT v.*, us.name AS verifier FROM verification_records v JOIN users us ON us.id=v.verifier_id
                                              WHERE observation_id=? ORDER BY v.id DESC""", (oid,))]

@app.get("/api/stats")
def stats(u=Depends(current_user)):
    own = ""
    with db() as c:
        q = lambda s: c.execute(s.format(w=own, a=own.replace("WHERE", "AND") if own else "")).fetchall()
        return {
            "total": q("SELECT COUNT(*) n FROM observations{w}")[0]["n"],
            # unique species counts only identified records, so observations are never conflated with species
            "unique_species": q("SELECT COUNT(DISTINCT lower(common_name)) n FROM observations WHERE confidence!='Unidentified' AND status!='Rejected' {a}")[0]["n"],
            "verified": q("SELECT COUNT(*) n FROM observations WHERE status='Verified' {a}")[0]["n"],
            "pending": q("SELECT COUNT(*) n FROM observations WHERE status='Pending' {a}")[0]["n"],
            "locations": q("SELECT COUNT(DISTINCT location_id) n FROM observations{w}")[0]["n"],
            "demo_records": q("SELECT COUNT(*) n FROM observations WHERE is_demo=1 {a}")[0]["n"],
            "by_category": [dict(r) for r in q("SELECT category k, COUNT(*) n FROM observations{w} GROUP BY category ORDER BY n DESC")],
            "by_status": [dict(r) for r in q("SELECT status k, COUNT(*) n FROM observations{w} GROUP BY status")],
            "by_location": [dict(r) for r in q("SELECT l.name k, COUNT(*) n FROM observations o JOIN locations l ON l.id=o.location_id" + own.replace("observer_id", "o.observer_id") + " GROUP BY l.name ORDER BY n DESC")],
            "by_month": [dict(r) for r in q("SELECT substr(observed_at,1,7) k, COUNT(*) n FROM observations{w} GROUP BY 1 ORDER BY 1")],
        }

@app.get("/api/export.csv")
def export(u=Depends(current_user)):
    log_report("Observations", "CSV", u["id"])
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["id", "common_name", "scientific_name", "category", "location", "observed_at", "method", "confidence", "status", "demo"])
    with db() as c:
        for r in c.execute("SELECT o.*, l.name loc FROM observations o JOIN locations l ON l.id=o.location_id ORDER BY observed_at DESC"):
            w.writerow([r["id"], r["common_name"], r["scientific_name"], r["category"], r["loc"], r["observed_at"], r["method"], r["confidence"], r["status"], "DEMO DATA" if r["is_demo"] else ""])
    out.seek(0)
    return StreamingResponse(iter([out.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=biotrack_observations.csv"})

@app.get("/api/surveys")
def list_surveys(u=Depends(current_user)):
    with db() as c:
        return [dict(r) for r in c.execute("""SELECT s.*, l.name location, z.name zone, u.name lead,
            (SELECT COUNT(*) FROM observations o WHERE o.survey_id=s.id) obs_count,
            (SELECT COUNT(DISTINCT lower(o.common_name)) FROM observations o WHERE o.survey_id=s.id
               AND o.confidence!='Unidentified' AND o.status!='Rejected') species_count
            FROM surveys s JOIN locations l ON l.id=s.location_id LEFT JOIN survey_zones z ON z.id=s.zone_id
            JOIN users u ON u.id=s.lead_id ORDER BY s.survey_date DESC, s.start_time DESC""")]

@app.get("/api/surveys/summary")
def survey_summary(u=Depends(current_user)):
    """Effort is kept per method and never added across different units."""
    with db() as c:
        return {
            "effort": [dict(r) for r in c.execute("SELECT method, effort_unit unit, ROUND(SUM(effort_value),1) total, COUNT(*) visits FROM surveys GROUP BY method, effort_unit ORDER BY method")],
            "gaps": [dict(r) for r in c.execute("""SELECT l.name, COUNT(DISTINCT s.id) surveys, (SELECT COUNT(*) FROM observations o WHERE o.location_id=l.id) observations
                FROM locations l LEFT JOIN surveys s ON s.location_id=l.id GROUP BY l.id HAVING surveys < 2 ORDER BY surveys, l.name""")],
            "unlinked": c.execute("SELECT COUNT(*) FROM observations WHERE survey_id IS NULL").fetchone()[0],
        }

@app.post("/api/surveys", status_code=201)
def add_survey(name: str = Form(...), location: str = Form(...), zone: str = Form(""), survey_date: str = Form(...),
               start_time: str = Form(...), end_time: str = Form(...), method: str = Form(...), conditions: str = Form(""),
               notes: str = Form(""), effort_value: float = Form(None), u=Depends(need("coordinator", "researcher", "admin"))):
    if not name.strip() or not location.strip(): raise HTTPException(422, "Survey name and location are required.")
    if method not in METHODS: raise HTTPException(422, "Invalid monitoring method.")
    try:
        datetime.fromisoformat(survey_date)
        t = lambda x: int(x[:2]) * 60 + int(x[3:5])
        dur = (t(end_time) - t(start_time)) % 1440
    except (ValueError, IndexError): raise HTTPException(422, "Survey date or times are invalid.")
    if dur == 0: raise HTTPException(422, "End time must differ from start time.")
    unit = UNITS[method]
    if method in ("Camera trap", "Existing database"):
        if not effort_value or effort_value <= 0: raise HTTPException(422, f"Enter the number of {unit} for this method.")
        ev = effort_value
    else: ev = effort_value if effort_value and effort_value > 0 else round(dur / 60, 1)
    sid = f"SRV-{uuid.uuid4().hex[:8].upper()}"
    with db() as c:
        c.execute("INSERT OR IGNORE INTO locations(name) VALUES(?)", (location.strip(),))
        lid = c.execute("SELECT id FROM locations WHERE name=?", (location.strip(),)).fetchone()[0]
        zid = None
        if zone.strip():
            c.execute("INSERT OR IGNORE INTO survey_zones(location_id,name) VALUES(?,?)", (lid, zone.strip()))
            zid = c.execute("SELECT id FROM survey_zones WHERE location_id=? AND name=?", (lid, zone.strip())).fetchone()[0]
        c.execute("INSERT INTO surveys VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)", (sid, name.strip(), lid, zid, survey_date, start_time, end_time,
                  method, u["id"], dur, ev, unit, conditions, notes, datetime.utcnow().isoformat()))
    return {"id": sid}

@app.get("/api/map")
def map_data(category: str = "", method: str = "", date_from: str = "", date_to: str = "", hide_sensitive: bool = False, u=Depends(current_user)):
    sql = """SELECT o.id,o.common_name,o.scientific_name,o.category,o.method,o.observed_at,o.status,o.confidence,o.lat,o.lon,o.sensitive,o.is_demo,
             l.name location, s.name survey_name,
             (SELECT filename FROM media_files m WHERE m.observation_id=o.id AND m.kind='photo' LIMIT 1) photo
             FROM observations o JOIN locations l ON l.id=o.location_id LEFT JOIN surveys s ON s.id=o.survey_id WHERE 1=1"""
    p = []
    if category: sql += " AND o.category=?"; p.append(category)
    if method: sql += " AND o.method=?"; p.append(method)
    if date_from: sql += " AND substr(o.observed_at,1,10)>=?"; p.append(date_from)
    if date_to: sql += " AND substr(o.observed_at,1,10)<=?"; p.append(date_to)
    if hide_sensitive: sql += " AND o.sensitive=0"
    with db() as c: rows = [generalise(dict(r), u) for r in c.execute(sql, p)]
    pts = [r for r in rows if r["lat"] is not None and r["lon"] is not None]
    return {"points": pts, "without_gps": len(rows) - len(pts)}

def log_report(kind, fmt, uid):
    with db() as c: c.execute("INSERT INTO reports(kind,format,user_id,created_at) VALUES(?,?,?,?)", (kind, fmt, uid, datetime.utcnow().isoformat()))

def compute_analytics():
    """Observations, unique species and effort are always reported separately; none is a proxy for another."""
    ident = "confidence!='Unidentified' AND status!='Rejected'"
    with db() as c:
        q = lambda sql: [dict(r) for r in c.execute(sql)]
        one = lambda sql: c.execute(sql).fetchone()[0]
        a = {"total": one("SELECT COUNT(*) FROM observations"),
             "unique_species": one(f"SELECT COUNT(DISTINCT lower(common_name)) FROM observations WHERE {ident}"),
             "verified": one("SELECT COUNT(*) FROM observations WHERE status='Verified'"),
             "pending": one("SELECT COUNT(*) FROM observations WHERE status='Pending'"),
             "unidentified": one("SELECT COUNT(*) FROM observations WHERE confidence='Unidentified'"),
             "surveys": one("SELECT COUNT(*) FROM surveys"), "demo_records": one("SELECT COUNT(*) FROM observations WHERE is_demo=1"),
             "unlinked": one("SELECT COUNT(*) FROM observations WHERE survey_id IS NULL")}
        a["by_category"] = q(f"SELECT category, COUNT(*) observations, COUNT(DISTINCT CASE WHEN {ident} THEN lower(common_name) END) species FROM observations GROUP BY category ORDER BY observations DESC")
        a["by_location"] = q("""SELECT l.name,
            (SELECT COUNT(*) FROM observations o WHERE o.location_id=l.id) observations,
            (SELECT COUNT(DISTINCT lower(o.common_name)) FROM observations o WHERE o.location_id=l.id AND o.confidence!='Unidentified' AND o.status!='Rejected') species,
            (SELECT COUNT(*) FROM observations o WHERE o.location_id=l.id AND o.status='Verified') verified,
            (SELECT COUNT(*) FROM surveys s WHERE s.location_id=l.id) surveys,
            (SELECT COALESCE(ROUND(SUM(s.effort_value),1),0) FROM surveys s WHERE s.location_id=l.id AND s.effort_unit='observation-hours') hours
            FROM locations l ORDER BY observations DESC, l.name""")
        a["trend"] = q(f"SELECT substr(observed_at,1,7) month, COUNT(*) observations, COUNT(DISTINCT CASE WHEN {ident} THEN lower(common_name) END) species FROM observations GROUP BY 1 ORDER BY 1")
        a["by_status"] = q("SELECT status, COUNT(*) n FROM observations GROUP BY status")
        a["by_method"] = q("SELECT method, COUNT(*) observations, SUM(status='Verified') verified FROM observations GROUP BY method ORDER BY observations DESC")
        a["effort"] = q("SELECT method, effort_unit unit, ROUND(SUM(effort_value),1) total, COUNT(*) visits FROM surveys GROUP BY method, effort_unit ORDER BY method")
        gaps = []
        for r in a["by_location"]:
            if r["surveys"] < 2: gaps.append(f"{r['name']}: {r['surveys']} survey(s) recorded. More survey effort is needed before comparing it with other sites.")
            if r["observations"] and not r["verified"]: gaps.append(f"{r['name']}: no verified records yet.")
        missing = [x for x in CATEGORIES if x not in {r["category"] for r in a["by_category"]}]
        if missing: gaps.append(f"No records yet for: {', '.join(missing)}. This reflects effort so far, not absence.")
        if a["unlinked"]: gaps.append(f"{a['unlinked']} observation(s) are not linked to a survey, so their effort cannot be measured.")
        if a["unidentified"]: gaps.append(f"{a['unidentified']} record(s) are unidentified.")
        if a["pending"]: gaps.append(f"{a['pending']} record(s) are awaiting verification.")
        a["gaps"] = gaps
    return a

@app.get("/api/analytics")
def analytics(u=Depends(current_user)): return compute_analytics()

@app.get("/api/reports")
def list_reports(u=Depends(current_user)):
    with db() as c:
        return [dict(r) for r in c.execute("SELECT r.id, r.kind, r.format, r.created_at, us.name AS by FROM reports r JOIN users us ON us.id=r.user_id ORDER BY r.id DESC LIMIT 10")]

@app.get("/api/export_surveys.csv")
def export_surveys(u=Depends(current_user)):
    log_report("Surveys", "CSV", u["id"])
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["id", "name", "location", "zone", "date", "start", "end", "method", "effort", "unit", "lead", "demo"])
    with db() as c:
        for r in c.execute("""SELECT s.*, l.name loc, z.name zone, us.name lead FROM surveys s JOIN locations l ON l.id=s.location_id
                              LEFT JOIN survey_zones z ON z.id=s.zone_id JOIN users us ON us.id=s.lead_id ORDER BY survey_date DESC"""):
            w.writerow([r["id"], r["name"], r["loc"], r["zone"] or "", r["survey_date"], r["start_time"], r["end_time"], r["method"], r["effort_value"], r["effort_unit"], r["lead"], "DEMO DATA" if r["is_demo"] else ""])
    return Response(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=biotrack_surveys.csv"})

@app.get("/api/reports/summary.pdf")
def summary_pdf(u=Depends(current_user)):
    from fpdf import FPDF
    a = compute_analytics(); log_report("Biodiversity summary", "PDF", u["id"])
    L = lambda t: str(t).encode("latin-1", "replace").decode("latin-1")
    pdf = FPDF(); pdf.set_auto_page_break(True, 15); pdf.add_page()
    def h(t): pdf.ln(3); pdf.set_font("Helvetica", "B", 13); pdf.set_text_color(16, 75, 58); pdf.cell(0, 8, L(t), new_x="LMARGIN", new_y="NEXT")
    def p(t): pdf.set_font("Helvetica", "", 10); pdf.set_text_color(40, 40, 40); pdf.multi_cell(0, 5.5, L(t), new_x="LMARGIN", new_y="NEXT")
    def table(head, rows, w):
        pdf.set_font("Helvetica", "B", 9); pdf.set_fill_color(23, 107, 80); pdf.set_text_color(255, 255, 255)
        for t, x in zip(head, w): pdf.cell(x, 7, L(t), fill=True)
        pdf.ln(); pdf.set_font("Helvetica", "", 9); pdf.set_text_color(40, 40, 40)
        for r in rows:
            for t, x in zip(r, w): pdf.cell(x, 6, L(t)[:int(x / 1.9)], border="B")
            pdf.ln()
    pdf.set_font("Helvetica", "B", 20); pdf.set_text_color(16, 75, 58); pdf.cell(0, 10, "Euphoria BioTrack", new_x="LMARGIN", new_y="NEXT")
    p("Biodiversity summary report | Counting What Lives in a Place\nGenerated " + datetime.utcnow().strftime("%d %b %Y %H:%M UTC") + " by " + u["name"])
    if a["demo_records"]: p(f"Note: includes {a['demo_records']} fictional DEMO DATA records.")
    h("Key figures")
    p(f"Observations recorded: {a['total']}\nUnique species names (identified, not rejected): {a['unique_species']}\nVerified observations: {a['verified']}   Pending: {a['pending']}\nSurveys: {a['surveys']}")
    h("Species groups"); table(["Group", "Observations", "Unique species"], [[r["category"], r["observations"], r["species"]] for r in a["by_category"]], [80, 55, 55])
    h("Location comparison"); table(["Location", "Obs.", "Species", "Verified", "Surveys", "Obs-hours"],
        [[r["name"], r["observations"], r["species"], r["verified"], r["surveys"], r["hours"]] for r in a["by_location"]], [70, 20, 25, 25, 25, 25])
    h("Survey effort by method"); table(["Method", "Effort", "Unit", "Visits"], [[r["method"], r["total"], r["unit"], r["visits"]] for r in a["effort"]], [60, 30, 60, 40])
    h("Data gaps and areas needing more surveys")
    for g in a["gaps"] or ["No gaps flagged."]: p("- " + g)
    h("How to read this report")
    p("Observations are not species counts. Unique species counts only identified records that have not been rejected. A species that was not recorded is not proof of absence; low survey effort means weak evidence. Effort is reported per method and is never added across different units.")
    return Response(bytes(pdf.output()), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=biotrack_summary.pdf"})

@app.get("/api/media/{filename}")
def media(filename: str, u=Depends(current_user)):
    p = (UPLOADS / Path(filename).name)
    if not p.exists(): raise HTTPException(404, "File not found.")
    return FileResponse(p)

app.mount("/", StaticFiles(directory=BASE.parent / "Frontend", html=True), name="frontend")
