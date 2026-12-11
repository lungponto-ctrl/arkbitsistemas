import os
import time
from datetime import date, datetime, timezone
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_sqlalchemy import SQLAlchemy

load_dotenv()

app = Flask(__name__)

# Configurações de segurança e banco
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY não configurada no ambiente.")

fernet_key = os.environ.get("CREDENTIALS_FERNET_KEY")
if not fernet_key:
    raise RuntimeError("CREDENTIALS_FERNET_KEY não configurada no ambiente.")

app.config["SECRET_KEY"] = secret_key
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///arkbit_admin.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_ENV") == "production"

db = SQLAlchemy(app)
ph = PasswordHasher()
fernet = Fernet(fernet_key.encode("utf-8"))

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()

# Controle simples de tentativas de login falhas em memória
LOGIN_ATTEMPTS = {}
MAX_ATTEMPTS = 5
BLOCK_SECONDS = 300


class ClientProject(db.Model):
    __tablename__ = "client_projects"

    id = db.Column(db.Integer, primary_key=True)
    client_name = db.Column(db.String(120), nullable=False, index=True)
    project_name = db.Column(db.String(140), nullable=False)
    hosting_provider = db.Column(db.String(100), nullable=False, index=True)
    access_url = db.Column(db.String(255), nullable=True)
    username = db.Column(db.String(150), nullable=True)
    encrypted_password = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(40), nullable=False, default="Ativo")
    pythonanywhere_expires_at = db.Column(db.Date, nullable=True)
    notes = db.Column(db.Text, nullable=True)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    def set_password(self, plain_password: str | None) -> None:
        if plain_password:
            token = fernet.encrypt(plain_password.encode("utf-8"))
            self.encrypted_password = token.decode("utf-8")
        else:
            self.encrypted_password = None

    def get_password(self) -> str:
        if not self.encrypted_password:
            return ""
        try:
            decrypted = fernet.decrypt(self.encrypted_password.encode("utf-8"))
            return decrypted.decode("utf-8")
        except (InvalidToken, ValueError, TypeError):
            return "[Erro ao descriptografar]"

    def pythonanywhere_days_left(self) -> int | None:
        if not self.pythonanywhere_expires_at:
            return None
        return (self.pythonanywhere_expires_at - date.today()).days


with app.app_context():
    db.create_all()


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("is_admin"):
            flash("Faça login para acessar o painel administrativo.", "warning")
            return redirect(url_for("admin_login", next=request.path))
        return f(*args, **kwargs)

    return decorated_function


def _parse_date(raw_value: str) -> tuple[date | None, bool]:
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return None, True
    try:
        return date.fromisoformat(cleaned), True
    except ValueError:
        return None, False


def _get_client_ip() -> str:
    return (
        request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
        .split(",")[0]
        .strip()
    )


def _is_blocked(ip: str) -> tuple[bool, int]:
    entry = LOGIN_ATTEMPTS.get(ip)
    if not entry:
        return False, 0
    now = time.time()
    if entry["blocked_until"] > now:
        return True, int(entry["blocked_until"] - now)
    return False, 0


def _register_failed_attempt(ip: str) -> None:
    now = time.time()
    entry = LOGIN_ATTEMPTS.get(ip) or {"count": 0, "blocked_until": 0}
    if entry["blocked_until"] > 0 and entry["blocked_until"] <= now:
        entry = {"count": 0, "blocked_until": 0}
    entry["count"] += 1
    if entry["count"] >= MAX_ATTEMPTS:
        entry["blocked_until"] = now + BLOCK_SECONDS
    LOGIN_ATTEMPTS[ip] = entry


def _clear_attempts(ip: str) -> None:
    LOGIN_ATTEMPTS.pop(ip, None)


# --- Rotas públicas existentes ---
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/robots.txt")
def robots_txt():
    return send_from_directory(app.static_folder, "robots.txt", mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    return send_from_directory(app.static_folder, "sitemap.xml", mimetype="application/xml")


@app.route("/google581fe1c16da73c42.html")
def google_verification():
    return send_from_directory(
        app.static_folder, "google581fe1c16da73c42.html", mimetype="text/html"
    )


# --- Rotas do Painel Administrativo Interno ---
@app.route("/painel/login", methods=["GET", "POST"])
def admin_login():
    if session.get("is_admin"):
        return redirect(url_for("admin_dashboard"))

    ip = _get_client_ip()
    blocked, remaining = _is_blocked(ip)

    if request.method == "POST":
        if blocked:
            flash(
                f"Muitas tentativas. Aguarde {remaining}s para tentar novamente.",
                "danger",
            )
            return (
                render_template("admin/login.html", blocked=True, remaining=remaining),
                429,
            )

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not ADMIN_PASSWORD_HASH:
            flash(
                "Hash de senha do administrador não configurado no servidor.", "danger"
            )
            return render_template("admin/login.html"), 500

        try:
            valid_user = username == ADMIN_USERNAME
            ph.verify(ADMIN_PASSWORD_HASH, password)
            if valid_user:
                _clear_attempts(ip)
                session.clear()
                session["is_admin"] = True
                session["admin_user"] = username
                flash("Login realizado com sucesso.", "success")
                next_url = request.args.get("next") or url_for("admin_dashboard")
                if not next_url.startswith("/painel"):
                    next_url = url_for("admin_dashboard")
                return redirect(next_url)
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            pass

        _register_failed_attempt(ip)
        flash("Usuário ou senha inválidos.", "danger")

    return render_template("admin/login.html", blocked=blocked, remaining=remaining)


@app.route("/painel/logout", methods=["POST"])
@login_required
def admin_logout():
    session.clear()
    flash("Sessão encerrada.", "info")
    return redirect(url_for("admin_login"))


@app.route("/painel")
@login_required
def admin_dashboard():
    q = request.args.get("q", "").strip()
    hosting_filter = request.args.get("hosting", "").strip()
    status_filter = request.args.get("status", "").strip()

    query = ClientProject.query

    if q:
        like_pattern = f"%{q}%"
        query = query.filter(
            db.or_(
                ClientProject.client_name.ilike(like_pattern),
                ClientProject.project_name.ilike(like_pattern),
                ClientProject.hosting_provider.ilike(like_pattern),
                ClientProject.username.ilike(like_pattern),
            )
        )

    if hosting_filter:
        query = query.filter(ClientProject.hosting_provider == hosting_filter)

    if status_filter:
        query = query.filter(ClientProject.status == status_filter)

    projects = query.order_by(ClientProject.updated_at.desc()).all()

    hostings = [
        row[0]
        for row in db.session.query(ClientProject.hosting_provider)
        .distinct()
        .order_by(ClientProject.hosting_provider)
        .all()
        if row[0]
    ]

    return render_template(
        "admin/dashboard.html",
        projects=projects,
        hostings=hostings,
        q=q,
        hosting_filter=hosting_filter,
        status_filter=status_filter,
        today=date.today(),
    )


@app.route("/painel/projeto/novo", methods=["GET", "POST"])
@login_required
def create_project():
    if request.method == "POST":
        client_name = request.form.get("client_name", "").strip()
        project_name = request.form.get("project_name", "").strip()
        hosting_provider = request.form.get("hosting_provider", "").strip()
        access_url = request.form.get("access_url", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        status = request.form.get("status", "Ativo").strip() or "Ativo"
        expires_at, valid_date = _parse_date(
            request.form.get("pythonanywhere_expires_at", "")
        )
        notes = request.form.get("notes", "").strip()

        if not valid_date:
            flash("Data de expiração do PythonAnywhere inválida.", "danger")
            return render_template("admin/form.html", project=None, mode="create")

        if not client_name or not project_name or not hosting_provider:
            flash(
                "Cliente, nome do sistema/site e hospedagem são obrigatórios.", "danger"
            )
            return render_template("admin/form.html", project=None, mode="create")

        item = ClientProject(
            client_name=client_name,
            project_name=project_name,
            hosting_provider=hosting_provider,
            access_url=access_url or None,
            username=username or None,
            status=status,
            pythonanywhere_expires_at=expires_at,
            notes=notes or None,
        )
        item.set_password(password)

        db.session.add(item)
        db.session.commit()
        flash("Projeto cadastrado no painel.", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin/form.html", project=None, mode="create")


@app.route("/painel/projeto/<int:project_id>/editar", methods=["GET", "POST"])
@login_required
def edit_project(project_id: int):
    project = ClientProject.query.get_or_404(project_id)

    if request.method == "POST":
        client_name = request.form.get("client_name", "").strip()
        project_name = request.form.get("project_name", "").strip()
        hosting_provider = request.form.get("hosting_provider", "").strip()
        access_url = request.form.get("access_url", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        status = request.form.get("status", "Ativo").strip() or "Ativo"
        expires_at, valid_date = _parse_date(
            request.form.get("pythonanywhere_expires_at", "")
        )
        notes = request.form.get("notes", "").strip()

        if not valid_date:
            flash("Data de expiração do PythonAnywhere inválida.", "danger")
            return render_template("admin/form.html", project=project, mode="edit")

        if not client_name or not project_name or not hosting_provider:
            flash(
                "Cliente, nome do sistema/site e hospedagem são obrigatórios.", "danger"
            )
            return render_template("admin/form.html", project=project, mode="edit")

        project.client_name = client_name
        project.project_name = project_name
        project.hosting_provider = hosting_provider
        project.access_url = access_url or None
        project.username = username or None
        project.status = status
        project.pythonanywhere_expires_at = expires_at
        project.notes = notes or None

        # Só atualiza a senha se o usuário preencher uma nova no campo
        if password:
            project.set_password(password)

        db.session.commit()
        flash("Projeto atualizado.", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin/form.html", project=project, mode="edit")


@app.route("/painel/projeto/<int:project_id>/excluir", methods=["POST"])
@login_required
def delete_project(project_id: int):
    project = ClientProject.query.get_or_404(project_id)
    db.session.delete(project)
    db.session.commit()
    flash("Registro removido.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/painel/projeto/<int:project_id>/senha", methods=["POST"])
@login_required
def reveal_password(project_id: int):
    project = ClientProject.query.get_or_404(project_id)
    return jsonify({"password": project.get_password()})

@app.route('/exportar-backup-seguro/<chave>')
def exportar_backup_seguro(chave):
    if chave != '30515657Lu.':
        return 'Acesso negado', 403

    from flask import jsonify

    dados_backup = {}
    for tabela_nome, tabela in db.metadata.tables.items():
        registros = db.session.execute(tabela.select()).mappings().all()
        linhas = []
        for row in registros:
            item = {}
            for coluna, valor in row.items():
                if hasattr(valor, 'isoformat'):
                    item[coluna] = valor.isoformat()
                else:
                    item[coluna] = valor
            linhas.append(item)
        dados_backup[tabela_nome] = linhas

    resposta = jsonify(dados_backup)
    resposta.headers['Content-Disposition'] = 'attachment; filename=backup_meubolso_railway.json'
    return resposta


if __name__ == "__main__":
    app.run(debug=True)