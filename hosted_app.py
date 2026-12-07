import os, json, hmac, secrets, hashlib, base64, csv, io, unicodedata
from datetime import datetime
from pathlib import Path
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import Flask, request, jsonify, send_from_directory, send_file, session, abort

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get("SECRET_KEY", "")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=True, PERMANENT_SESSION_LIFETIME=__import__('datetime').timedelta(hours=8))
DATABASE_URL = os.environ.get("DATABASE_URL", "")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
DEFAULT = {"Reports": [], "Catalog": {"Groups": [], "Teachers": [], "Directors": ["C.P. IBETH AVILA PEREZ"], "Reasons": ["Interrumpir la clase", "Falta de respeto", "No realizar actividades", "Uso inadecuado del celular", "Incumplimiento del reglamento", "Conducta inapropiada", "Otro"], "Responsible": "C.P. IBETH AVILA PEREZ"}}

def db():
    if not DATABASE_URL: raise RuntimeError("Falta configurar DATABASE_URL.")
    url=DATABASE_URL.replace("postgres://","postgresql://",1)
    return psycopg.connect(url, row_factory=dict_row)

def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return base64.b64encode(salt + digest).decode()

def check_password(password, stored):
    try:
        raw = base64.b64decode(stored); salt, expected = raw[:16], raw[16:]
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000), expected)
    except Exception: return False

def init_db():
    with db() as con:
        # Serialize schema setup when Gunicorn imports this module in parallel workers.
        con.execute("SELECT pg_advisory_xact_lock(504950001)")
        con.execute("CREATE TABLE IF NOT EXISTS app_state (id smallint PRIMARY KEY DEFAULT 1 CHECK (id=1), payload jsonb NOT NULL)")
        con.execute("CREATE TABLE IF NOT EXISTS app_users (id bigserial PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL, role text NOT NULL CHECK(role IN ('admin','usuario')), active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now())")
        con.execute("INSERT INTO app_state(id,payload) VALUES(1,%s) ON CONFLICT(id) DO NOTHING", (json.dumps(DEFAULT, ensure_ascii=False),))
        username, password = os.environ.get("ADMIN_USERNAME", "").strip(), os.environ.get("ADMIN_PASSWORD", "")
        if username and len(password) >= 12:
            con.execute("INSERT INTO app_users(username,password_hash,role) VALUES(%s,%s,'admin') ON CONFLICT(username) DO NOTHING", (username, password_hash(password)))

def require_login(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("uid"): return jsonify(error="Inicia sesión para continuar."), 401
        with db() as con: active=con.execute("SELECT active FROM app_users WHERE id=%s",(session["uid"],)).fetchone()
        if not active or not active["active"]: session.clear(); return jsonify(error="La cuenta está desactivada. Contacta a administración."), 401
        return fn(*a, **kw)
    return wrapped

def require_admin(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("uid"): return jsonify(error="Inicia sesión para continuar."), 401
        if session.get("role") != "admin": return jsonify(error="Esta opción es solo para administración."), 403
        return fn(*a, **kw)
    return wrapped

def read_state():
    with db() as con: return con.execute("SELECT payload FROM app_state WHERE id=1").fetchone()["payload"]

def write_state(state):
    with db() as con: con.execute("UPDATE app_state SET payload=%s WHERE id=1", (json.dumps(state, ensure_ascii=False),))

@app.get("/")
def index(): return send_from_directory(ROOT, "index.html")

@app.get("/logo.png")
def school_logo(): return send_file(ROOT / "logo.png", mimetype="image/png", max_age=86400)

@app.get("/mascota.png")
def mascot_logo(): return send_file(ROOT / "mascota.png", mimetype="image/png", max_age=86400)

@app.get("/assets/<path:name>")
def assets(name): return send_from_directory(ROOT, name)

@app.get("/api/me")
def me():
    if not session.get("uid"): return jsonify(authenticated=False)
    with db() as con:
        user=con.execute("SELECT id,username,role,active FROM app_users WHERE id=%s",(session["uid"],)).fetchone()
    if not user or not user["active"]: session.clear(); return jsonify(authenticated=False)
    return jsonify(authenticated=True,username=user["username"],role=user["role"])

@app.post("/api/login")
def login():
    data=request.get_json(silent=True) or {}; username=str(data.get("username","" )).strip()
    with db() as con: user=con.execute("SELECT * FROM app_users WHERE username=%s",(username,)).fetchone()
    if not user or not user["active"] or not check_password(str(data.get("password","")),user["password_hash"]): return jsonify(error="Usuario o contraseña incorrectos."),403
    session.clear(); session.permanent=True; session["uid"]=user["id"]; session["role"]=user["role"]; session["username"]=user["username"]
    return jsonify(ok=True,username=username,role=user["role"])

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

@app.get("/api/state")
@require_login
def state(): return jsonify(read_state())

@app.get("/api/backup")
@require_admin
def backup(): return app.response_class(json.dumps(read_state(),ensure_ascii=False,indent=2),mimetype="application/json",headers={"Content-Disposition":"attachment; filename=Respaldo_Control_Disciplina.json","Cache-Control":"no-store"})

@app.post("/api/import-excel")
@require_login
def import_excel():
    upload=request.files.get("file")
    if not upload or not upload.filename: return jsonify(error="Selecciona un archivo Excel o CSV."),400
    suffix=Path(upload.filename).suffix.lower()
    try:
        if suffix==".xlsx":
            from openpyxl import load_workbook
            book=load_workbook(upload.stream,read_only=True,data_only=True)
            sheet=book.active
            rows=list(sheet.iter_rows(values_only=True))
            book.close()
        elif suffix==".csv":
            raw=upload.read().decode("utf-8-sig")
            try: dialect=csv.Sniffer().sniff(raw[:4096],delimiters=",;\t")
            except csv.Error: dialect=csv.excel
            rows=list(csv.reader(io.StringIO(raw),dialect))
        else: return jsonify(error="Elige un archivo .xlsx o .csv."),400
        rows=[list(r) for r in rows if any(v is not None and str(v).strip() for v in r)]
        if not rows: return jsonify(error="El archivo no contiene filas con datos."),400
        norm=lambda v:"".join(ch for ch in unicodedata.normalize("NFD",str(v or "").strip().lower()) if unicodedata.category(ch)!="Mn")
        headers=[norm(v) for v in rows[0]]
        pairs=[]
        if "grupo" in headers and "alumno" in headers:
            gi,si=headers.index("grupo"),headers.index("alumno")
            for row in rows[1:]:
                group=str(row[gi] or "").strip() if gi<len(row) else ""
                student=str(row[si] or "").strip() if si<len(row) else ""
                if group and student:pairs.append((group,student))
        else:
            for col,head in enumerate(rows[0]):
                group=str(head or "").strip()
                if not group:continue
                for row in rows[1:]:
                    student=str(row[col] or "").strip() if col<len(row) else ""
                    if student:pairs.append((group,student))
        if not pairs:return jsonify(error="No encontré alumnos. Usa dos columnas con encabezados Grupo y Alumno, o pon cada grupo como encabezado de columna y sus alumnos debajo."),400
        state=read_state(); catalog=state.setdefault("Catalog",{}); groups=catalog.setdefault("Groups",[])
        existing={norm(g.get("Name")):g for g in groups if isinstance(g,dict) and g.get("Name")}
        new_groups=new_students=0
        for group,student in pairs:
            key=norm(group)
            if key not in existing:
                obj={"Name":group,"Students":[]};groups.append(obj);existing[key]=obj;new_groups+=1
            target=existing[key];target.setdefault("Students",[])
            if norm(student) not in {norm(x) for x in target["Students"]}:
                target["Students"].append(student);new_students+=1
        write_state(state)
        return jsonify(ok=True,groups=new_groups,students=new_students,totalPairs=len(pairs))
    except Exception as e:
        return jsonify(error="No se pudo leer el archivo. Verifica que sea un Excel .xlsx válido o un CSV guardado en UTF-8. Detalle: "+str(e)),400

@app.get("/api/users")
@require_admin
def users():
    with db() as con: rows=con.execute("SELECT id,username,role,active,created_at FROM app_users ORDER BY username").fetchall()
    return jsonify([dict(x,created_at=x["created_at"].isoformat()) for x in rows])

@app.post("/api/users")
@require_admin
def user_action():
    d=request.get_json(silent=True) or {}; action=d.get("action")
    try:
        with db() as con:
            if action=="create":
                name=str(d.get("username","")).strip(); pw=str(d.get("password","")); role="admin" if d.get("role")=="admin" else "usuario"
                if len(name)<3 or len(name)>60: return jsonify(error="El usuario debe tener entre 3 y 60 caracteres."),400
                if len(pw)<12: return jsonify(error="La contraseña debe tener al menos 12 caracteres."),400
                con.execute("INSERT INTO app_users(username,password_hash,role) VALUES(%s,%s,%s)",(name,password_hash(pw),role))
            elif action in ("deactivate","activate"):
                uid=int(d.get("id",0))
                if uid==session["uid"] and action=="deactivate": return jsonify(error="No puedes desactivar tu propia cuenta."),400
                res=con.execute("UPDATE app_users SET active=%s WHERE id=%s",(action=="activate",uid))
                if res.rowcount==0:return jsonify(error="No se encontró esa cuenta."),404
            elif action=="password":
                uid=int(d.get("id",0)); pw=str(d.get("password",""))
                if len(pw)<12:return jsonify(error="La contraseña debe tener al menos 12 caracteres."),400
                res=con.execute("UPDATE app_users SET password_hash=%s WHERE id=%s",(password_hash(pw),uid))
                if res.rowcount==0:return jsonify(error="No se encontró esa cuenta."),404
            else:return jsonify(error="Acción no válida."),400
    except psycopg.errors.UniqueViolation: return jsonify(error="Ya existe una cuenta con ese nombre de usuario."),409
    return jsonify(ok=True)

@app.route("/api/<path:route>", methods=["POST"])
@require_login
def mutate(route):
    d=request.get_json(silent=True) or {}
    try:
        state=read_state(); reports=state.setdefault("Reports",[])
        if route=="catalog":
            if session.get("role")!="admin": return jsonify(error="Solo administración puede modificar grupos y listas."),403
            c=d.get("Catalog",d)
            if not isinstance(c.get("Groups",[]),list): raise ValueError("Revisa la lista de grupos.")
            state["Catalog"]=c
            for ch in d.get("Renames",[]):
                old,new,kind=str(ch.get("old","")),str(ch.get("new","")),ch.get("kind"); group=str(ch.get("group",""))
                for r in reports:
                    if kind=="group" and r.get("Grupo")==old:r["Grupo"]=new
                    elif kind=="student" and r.get("Grupo")==group and r.get("Alumno")==old:r["Alumno"]=new
        elif route=="report":
            r=d.get("report",{}); needed=("Alumno","Grupo","Maestro","Motivo","Fecha")
            if any(not str(r.get(k,"")).strip() for k in needed):raise ValueError("Completa alumno, grupo, maestro, motivo y fecha.")
            if r.get("Folio"):
                folio=int(r["Folio"]); old=next((x for x in reports if int(x.get("Folio",0))==folio),None)
                if old is None:raise ValueError("No se encontró el folio para editar.")
                old.update({k:str(r.get(k,"")) for k in ("Fecha","Alumno","Grupo","Maestro","Director","Motivo")})
            else:
                folio=max([int(x.get("Folio",0)) for x in reports]+[0])+1; r["Folio"]=folio
                reports.append({**{k:str(r.get(k,"")) for k in ("Folio","Fecha","Alumno","Grupo","Maestro","Director","Motivo")},"RegistradoPor":session.get("username","")})
            write_state(state); return jsonify(ok=True,folio=folio)
        elif route=="delete":
            folio=int(d.get("folio",0)); before=len(reports); state["Reports"]=[r for r in reports if int(r.get("Folio",0))!=folio]
            if before==len(state["Reports"]):raise ValueError("No se encontró ese reporte.")
        elif route=="restore":
            if session.get("role")!="admin": return jsonify(error="Solo administración puede restaurar respaldos."),403
            b=d.get("backup",{})
            if "Reports" not in b or "Catalog" not in b:raise ValueError("El respaldo no contiene reportes y listas.")
            state=b
        else:return jsonify(error="No encontrado."),404
        write_state(state); return jsonify(ok=True)
    except Exception as e:return jsonify(error=str(e)),400

if __name__ == "__main__":
    if not app.secret_key or len(app.secret_key)<32: raise SystemExit("Configura SECRET_KEY con una clave larga y secreta.")
    init_db()
    from waitress import serve
    serve(app,host="0.0.0.0",port=int(os.environ.get("PORT","8000")),threads=8)
