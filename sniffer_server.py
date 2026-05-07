"""
🔐 NET SNIFFER — Servidor de Licencias
Ejecutar: pip install flask && python sniffer_server.py
Panel admin: http://localhost:5001/admin
"""

from flask import Flask, request, jsonify, render_template_string
from functools import wraps
import json, os, hashlib
from datetime import datetime

app = Flask(__name__)
DB_FILE    = "sniffer_usuarios.json"
ADMIN_KEY  = "SNIFFER_CLAVE_SECRETA_2024"  # ← CAMBIA ESTO

def cargar_db():
    if not os.path.exists(DB_FILE):
        return {}
    with open(DB_FILE) as f:
        return json.load(f)

def guardar_db(data):
    with open(DB_FILE, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

def hash_pass(password):
    return hashlib.sha256(password.encode()).hexdigest()

def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        key = request.headers.get("X-Admin-Key") or request.args.get("key")
        if key != ADMIN_KEY:
            return jsonify({"error": "No autorizado"}), 401
        return f(*args, **kwargs)
    return decorated

@app.route("/login", methods=["POST"])
def login():
    data     = request.json or {}
    usuario  = data.get("usuario", "").strip().lower()
    password = data.get("password", "")
    db       = cargar_db()
    user     = db.get(usuario)
    if not user:
        return jsonify({"ok": False, "msg": "Usuario no encontrado"}), 401
    if not user.get("activo", True):
        return jsonify({"ok": False, "msg": "Cuenta desactivada"}), 403
    if user["password"] != hash_pass(password):
        return jsonify({"ok": False, "msg": "Contraseña incorrecta"}), 401
    db[usuario]["ultimo_acceso"] = datetime.now().isoformat()
    guardar_db(db)
    return jsonify({"ok": True, "msg": f"Bienvenido, {user.get('nombre', usuario)}",
                    "nombre": user.get("nombre", usuario)})

@app.route("/admin/crear", methods=["POST"])
@require_admin
def crear():
    data     = request.json or {}
    usuario  = data.get("usuario", "").strip().lower()
    password = data.get("password", "").strip()
    nombre   = data.get("nombre", usuario)
    if not usuario or not password:
        return jsonify({"error": "Falta usuario o contraseña"}), 400
    db = cargar_db()
    if usuario in db:
        return jsonify({"error": "Usuario ya existe"}), 409
    db[usuario] = {"nombre": nombre, "password": hash_pass(password),
                   "activo": True, "creado": datetime.now().isoformat(), "ultimo_acceso": None}
    guardar_db(db)
    return jsonify({"ok": True, "msg": f"Usuario '{usuario}' creado"})

@app.route("/admin/borrar/<usuario>", methods=["DELETE"])
@require_admin
def borrar(usuario):
    db = cargar_db()
    if usuario not in db:
        return jsonify({"error": "No encontrado"}), 404
    del db[usuario]
    guardar_db(db)
    return jsonify({"ok": True, "msg": f"Usuario '{usuario}' eliminado"})

@app.route("/admin/editar/<usuario>", methods=["PUT"])
@require_admin
def editar(usuario):
    db   = cargar_db()
    if usuario not in db:
        return jsonify({"error": "No encontrado"}), 404
    data = request.json or {}
    if data.get("nombre"):
        db[usuario]["nombre"] = data["nombre"]
    if data.get("password"):
        db[usuario]["password"] = hash_pass(data["password"])
    guardar_db(db)
    return jsonify({"ok": True, "msg": f"Usuario '{usuario}' editado"})

@app.route("/admin/toggle/<usuario>", methods=["PATCH"])
@require_admin
def toggle(usuario):
    db = cargar_db()
    if usuario not in db:
        return jsonify({"error": "No encontrado"}), 404
    db[usuario]["activo"] = not db[usuario]["activo"]
    estado = "activo" if db[usuario]["activo"] else "desactivado"
    guardar_db(db)
    return jsonify({"ok": True, "activo": db[usuario]["activo"], "msg": f"Usuario '{usuario}' {estado}"})

@app.route("/admin/usuarios", methods=["GET"])
@require_admin
def listar():
    db = cargar_db()
    return jsonify([{"usuario": u, "nombre": i.get("nombre"), "activo": i.get("activo"),
                     "creado": i.get("creado"), "ultimo_acceso": i.get("ultimo_acceso")}
                    for u, i in db.items()])

PANEL_HTML = """
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>🔐 Panel Admin — Net Sniffer</title>
<style>
* { box-sizing:border-box; margin:0; padding:0; }
body { background:#050a0e; color:#b0d8e8; font-family:'Courier New',monospace; padding:30px; }
h1 { color:#00f5ff; font-size:1.4rem; margin-bottom:4px; }
.sub { color:#2a4a5a; font-size:0.8rem; margin-bottom:24px; }
.card { background:#0a1520; border:1px solid #0d2233; border-radius:8px; padding:20px; margin-bottom:16px; }
h3 { color:#00f5ff; margin-bottom:12px; font-size:0.95rem; }
label { color:#2a4a5a; font-size:0.75rem; display:block; margin-bottom:3px; }
input { background:#050a0e; border:1px solid #0d2233; color:#b0d8e8; padding:7px 10px;
        border-radius:5px; font-family:monospace; font-size:0.85rem; width:180px; }
input:focus { outline:none; border-color:#00f5ff; }
button { padding:7px 16px; border-radius:5px; border:none; cursor:pointer; font-family:monospace; font-weight:bold; font-size:0.8rem; }
.btn-add  { background:#003322; color:#00ff88; border:1px solid #00ff88; }
.btn-del  { background:#1a0008; color:#ff003c; border:1px solid #ff003c; padding:3px 8px; font-size:0.7rem; }
.btn-tog  { background:#0d2233; color:#b0d8e8; border:1px solid #0d2233; padding:3px 8px; font-size:0.7rem; }
.btn-edit { background:#1a1400; color:#ffee00; border:1px solid #ffee00; padding:3px 8px; font-size:0.7rem; }
table { width:100%; border-collapse:collapse; }
th { color:#2a4a5a; font-size:0.72rem; padding:8px; text-align:left; border-bottom:1px solid #0d2233; }
td { padding:9px 8px; font-size:0.8rem; border-bottom:1px solid #0a1a2a; }
.on { color:#00ff88; } .off { color:#ff003c; }
.msg { padding:8px; border-radius:5px; background:#0a1520; margin-top:10px; display:none; font-size:0.8rem; }
.key-input { width:280px; }
.flex { display:flex; gap:10px; flex-wrap:wrap; align-items:flex-end; }
.actions { display:flex; gap:4px; }
/* Modal editar */
.modal-bg { display:none; position:fixed; top:0;left:0;right:0;bottom:0; background:rgba(0,0,0,0.7); z-index:100; }
.modal { background:#0a1520; border:1px solid #00f5ff; border-radius:8px; padding:24px;
         position:absolute; top:50%; left:50%; transform:translate(-50%,-50%); width:320px; }
.modal h3 { margin-bottom:16px; }
.modal input { width:100%; margin-bottom:12px; }
</style>
</head>
<body>
<h1>🔐 Net Sniffer — Panel de Usuarios</h1>
<p class="sub">Gestiona los usuarios del sniffer</p>

<div class="card">
  <label>ADMIN KEY</label>
  <input class="key-input" type="password" id="adminKey" placeholder="Tu clave secreta">
</div>

<div class="card">
  <h3>➕ Crear usuario</h3>
  <div class="flex">
    <div><label>Usuario</label><input id="nuevoUser" placeholder="ej: cliente1"></div>
    <div><label>Contraseña</label><input id="nuevoPass" type="password" placeholder="••••••••"></div>
    <div><label>Nombre</label><input id="nuevoNombre" placeholder="ej: Juan"></div>
    <button class="btn-add" onclick="crearUsuario()">▶ CREAR</button>
  </div>
  <div class="msg" id="msgCrear"></div>
</div>

<div class="card">
  <h3>👥 Usuarios</h3>
  <button class="btn-tog" onclick="cargarUsuarios()" style="margin-bottom:12px">🔄 Actualizar</button>
  <table>
    <thead><tr><th>Usuario</th><th>Nombre</th><th>Estado</th><th>Creado</th><th>Último acceso</th><th>Acciones</th></tr></thead>
    <tbody id="tabla"><tr><td colspan="6" style="color:#2a4a5a">Haz clic en "Actualizar"</td></tr></tbody>
  </table>
</div>

<!-- Modal editar -->
<div class="modal-bg" id="modalBg">
  <div class="modal">
    <h3>✏️ Editar usuario</h3>
    <input type="hidden" id="editUser">
    <label>Nuevo nombre</label>
    <input id="editNombre" placeholder="Nombre">
    <label>Nueva contraseña (dejar vacío para no cambiar)</label>
    <input id="editPass" type="password" placeholder="••••••••">
    <div class="flex" style="margin-top:8px">
      <button class="btn-add" onclick="guardarEdicion()">💾 GUARDAR</button>
      <button class="btn-tog" onclick="cerrarModal()">CANCELAR</button>
    </div>
    <div class="msg" id="msgEdit"></div>
  </div>
</div>

<script>
const key = () => document.getElementById("adminKey").value;

async function api(method, path, body) {
  const r = await fetch(path, {
    method, headers: {"Content-Type":"application/json","X-Admin-Key": key()},
    body: body ? JSON.stringify(body) : undefined
  });
  return r.json();
}

async function crearUsuario() {
  const u = document.getElementById("nuevoUser").value.trim();
  const p = document.getElementById("nuevoPass").value;
  const n = document.getElementById("nuevoNombre").value.trim();
  const msg = document.getElementById("msgCrear");
  if (!u || !p) { showMsg(msg, "⚠ Completa usuario y contraseña", "#ffee00"); return; }
  const res = await api("POST", "/admin/crear", {usuario:u, password:p, nombre:n||u});
  showMsg(msg, res.ok ? "✅ "+res.msg : "❌ "+res.error, res.ok ? "#00ff88" : "#ff003c");
  if (res.ok) { cargarUsuarios(); document.getElementById("nuevoUser").value=""; document.getElementById("nuevoPass").value=""; document.getElementById("nuevoNombre").value=""; }
}

async function cargarUsuarios() {
  const data = await api("GET", "/admin/usuarios");
  const tbody = document.getElementById("tabla");
  if (!Array.isArray(data)) { tbody.innerHTML=`<tr><td colspan="6" style="color:#ff003c">Error: verifica tu Admin Key</td></tr>`; return; }
  if (!data.length) { tbody.innerHTML=`<tr><td colspan="6" style="color:#2a4a5a">Sin usuarios</td></tr>`; return; }
  tbody.innerHTML = data.map(u => `
    <tr>
      <td style="color:#00f5ff">${u.usuario}</td>
      <td>${u.nombre||"—"}</td>
      <td class="${u.activo?'on':'off'}">${u.activo?"✅ Activo":"⛔ Bloqueado"}</td>
      <td style="color:#2a4a5a;font-size:0.72rem">${u.creado?u.creado.slice(0,10):"—"}</td>
      <td style="color:#2a4a5a;font-size:0.72rem">${u.ultimo_acceso?u.ultimo_acceso.slice(0,16).replace("T"," "):"Nunca"}</td>
      <td><div class="actions">
        <button class="btn-edit" onclick="abrirEditar('${u.usuario}','${u.nombre||''}')">✏️ Editar</button>
        <button class="btn-tog" onclick="toggleUser('${u.usuario}')">${u.activo?"⏸ Bloquear":"▶ Activar"}</button>
        <button class="btn-del" onclick="borrarUser('${u.usuario}')">🗑 Borrar</button>
      </div></td>
    </tr>`).join("");
}

async function borrarUser(u) {
  if (!confirm(`¿Borrar "${u}"?`)) return;
  const res = await api("DELETE", `/admin/borrar/${u}`);
  alert(res.ok ? res.msg : res.error);
  cargarUsuarios();
}

async function toggleUser(u) {
  await api("PATCH", `/admin/toggle/${u}`);
  cargarUsuarios();
}

function abrirEditar(usuario, nombre) {
  document.getElementById("editUser").value = usuario;
  document.getElementById("editNombre").value = nombre;
  document.getElementById("editPass").value = "";
  document.getElementById("modalBg").style.display = "block";
}

function cerrarModal() {
  document.getElementById("modalBg").style.display = "none";
}

async function guardarEdicion() {
  const u = document.getElementById("editUser").value;
  const n = document.getElementById("editNombre").value;
  const p = document.getElementById("editPass").value;
  const body = {};
  if (n) body.nombre = n;
  if (p) body.password = p;
  const res = await api("PUT", `/admin/editar/${u}`, body);
  showMsg(document.getElementById("msgEdit"), res.ok ? "✅ "+res.msg : "❌ "+res.error, res.ok ? "#00ff88" : "#ff003c");
  if (res.ok) { setTimeout(cerrarModal, 1000); cargarUsuarios(); }
}

function showMsg(el, text, color) {
  el.textContent=text; el.style.color=color; el.style.borderLeft=`3px solid ${color}`;
  el.style.display="block";
  setTimeout(()=>el.style.display="none", 4000);
}
</script>
</body>
</html>
"""

@app.route("/admin")
def panel():
    return render_template_string(PANEL_HTML)

if __name__ == "__main__":
    print("🚀 Sniffer Server en http://localhost:5001")
    print("📋 Panel admin: http://localhost:5001/admin")
    print(f"🔑 Admin Key: {ADMIN_KEY}")
    app.run(debug=False, port=5001)
