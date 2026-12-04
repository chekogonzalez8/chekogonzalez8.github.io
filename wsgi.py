import os
from hosted_app import app, init_db

if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError("Configura SECRET_KEY como un valor secreto de al menos 32 caracteres.")
if len(os.environ.get("ADMIN_PASSWORD", "")) < 12:
    raise RuntimeError("Define ADMIN_PASSWORD (mínimo 12 caracteres) para crear la cuenta administradora inicial.")
if not os.environ.get("ADMIN_USERNAME", "").strip():
    raise RuntimeError("Define ADMIN_USERNAME para crear la cuenta administradora inicial.")
init_db()
