"""Каршеринг — учебная защищённая информационная система (Flask + PostgreSQL).

Автор: Завдовьев Александр Дмитриевич, группа ИБ-51.
Тема: Разработка защищенной ИС в сфере «Каршеринг (веб-интерфейс)».

Карта машин, поминутный тариф, история поездок.
Защита: Argon2id, серверные сессии, CSRF, AES-256-GCM для геоданных в bytea.
"""
import math
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import click
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from flask import (Flask, abort, current_app, g, jsonify, make_response,
                   redirect, render_template, request, url_for)
from flask_sqlalchemy import SQLAlchemy
from itsdangerous import BadSignature, URLSafeSerializer
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import BYTEA, UUID as PGUUID

load_dotenv()

db = SQLAlchemy()
ph = PasswordHasher()  # Argon2id по умолчанию
DUMMY_HASH = ph.hash("dummy-password-for-timing")

SESSION_TTL = timedelta(hours=2)
COOKIE_NAME = "sid"
COMMENT_LIMIT = 500


def create_app():
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
        "DATABASE_URL", "postgresql+psycopg2://carshare:carshare_dev@127.0.0.1:5432/carshare")
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET", "dev-secret-change-me")
    app.config["DATA_KEY"] = bytes.fromhex(os.environ.get(
        "DATA_KEY", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"))
    app.config["DEV_HTTP"] = os.environ.get("DEV_HTTP", "0") == "1"
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    db.init_app(app)
    register_routes(app)
    register_cli(app)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/") or g.get("user") is not None:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    return app


# ---------------------------------------------------------------- модели
class User(db.Model):
    __tablename__ = "app_user"
    id = db.Column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    login = db.Column(db.String(64), unique=True, nullable=False)
    pwd_hash = db.Column(db.Text, nullable=False)
    role = db.Column(db.String(16), nullable=False, default="client")
    phone_enc = db.Column(BYTEA, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), server_default=func.now())


class LoginSession(db.Model):
    __tablename__ = "login_session"
    id = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(PGUUID(as_uuid=True), db.ForeignKey("app_user.id"), nullable=False)
    csrf_token = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    user = db.relationship("User")


class Car(db.Model):
    __tablename__ = "car"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    car_class = db.Column(db.String(16), nullable=False)  # econom | comfort
    rate_per_min = db.Column(db.Numeric(8, 2), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="available")
    location_enc = db.Column(BYTEA, nullable=False)  # AES-GCM(lat,lon)
    key_version = db.Column(db.Integer, nullable=False, default=1)


class Ride(db.Model):
    __tablename__ = "ride"
    id = db.Column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(PGUUID(as_uuid=True), db.ForeignKey("app_user.id"), nullable=False)
    car_id = db.Column(db.Integer, db.ForeignKey("car.id"), nullable=False)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False)
    ended_at = db.Column(db.DateTime(timezone=True), nullable=True)
    minutes = db.Column(db.Integer, nullable=True)
    cost = db.Column(db.Numeric(12, 2), nullable=True)
    status = db.Column(db.String(16), nullable=False, default="active")
    start_geo_enc = db.Column(BYTEA, nullable=False)
    end_geo_enc = db.Column(BYTEA, nullable=True)
    comment = db.Column(db.String(COMMENT_LIMIT), nullable=False, default="")
    key_version = db.Column(db.Integer, nullable=False, default=1)
    user = db.relationship("User")
    car = db.relationship("Car")


class Audit(db.Model):
    __tablename__ = "audit"
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime(timezone=True), server_default=func.now())
    actor_id = db.Column(PGUUID(as_uuid=True), db.ForeignKey("app_user.id"), nullable=True)
    action = db.Column(db.String(64), nullable=False)
    object_id = db.Column(db.String(64), nullable=False, default="")
    detail = db.Column(db.String(200), nullable=False, default="")


# ---------------------------------------------------------------- крипто
def seal(raw: bytes, context: bytes) -> bytes:
    """AES-256-GCM: nonce(12) || ciphertext || tag(16)."""
    aes = AESGCM(current_app.config["DATA_KEY"])
    nonce = secrets.token_bytes(12)
    return nonce + aes.encrypt(nonce, raw, context)


def unseal(blob: bytes, context: bytes) -> bytes:
    aes = AESGCM(current_app.config["DATA_KEY"])
    return aes.decrypt(blob[:12], blob[12:], context)


def geo_ctx(kind: str, ident) -> bytes:
    if isinstance(ident, uuid.UUID):
        return f"{kind}:v1".encode() + ident.bytes
    return f"{kind}:v1".encode() + str(ident).encode()


def pack_geo(lat: float, lon: float, kind: str, ident) -> bytes:
    return seal(f"{lat:.6f},{lon:.6f}".encode(), geo_ctx(kind, ident))


def unpack_geo(blob: bytes, kind: str, ident):
    lat, lon = unseal(blob, geo_ctx(kind, ident)).decode().split(",")
    return float(lat), float(lon)


def audit(action: str, object_id="", detail="", actor=None):
    actor = actor if actor is not None else g.get("user")
    db.session.add(Audit(actor_id=actor.id if actor else None,
                         action=action, object_id=str(object_id), detail=detail[:200]))


# ---------------------------------------------------------------- сессии
def signer():
    return URLSafeSerializer(current_app.config["SECRET_KEY"], salt="sid")


def current_user():
    raw = request.cookies.get(COOKIE_NAME)
    if not raw:
        return None
    try:
        sid = signer().loads(raw)
    except BadSignature:
        return None
    sess = db.session.get(LoginSession, sid)
    if sess is None or sess.expires_at < datetime.now(timezone.utc):
        return None
    g.sess = sess
    return sess.user


def issue_session(resp, user):
    sid = secrets.token_hex(32)
    db.session.add(LoginSession(id=sid, user_id=user.id,
                                csrf_token=secrets.token_hex(16),
                                expires_at=datetime.now(timezone.utc) + SESSION_TTL))
    db.session.commit()
    resp.set_cookie(COOKIE_NAME, signer().dumps(sid), max_age=int(SESSION_TTL.total_seconds()),
                    httponly=True, secure=not current_app.config["DEV_HTTP"], samesite="Lax")
    return resp


def require_role(*roles):
    user = g.get("user")
    if user is None:
        abort(401)
    if user.role not in roles:
        audit("access_denied", request.path, f"role={user.role}")
        db.session.commit()
        abort(403)
    return user


def check_csrf():
    token = request.form.get("csrf_token", "")
    sess = g.get("sess")
    if sess is None or not secrets.compare_digest(token, sess.csrf_token):
        audit("csrf_rejected", request.path)
        db.session.commit()
        abort(400)


def ride_or_404(ride_id, user):
    ride = db.session.get(Ride, ride_id)
    if ride is None:
        abort(404)
    if user.role == "client" and ride.user_id != user.id:
        audit("ride_foreign", ride_id, "owner check failed")
        db.session.commit()
        abort(404)
    return ride


# ---------------------------------------------------------------- тариф
def ride_cost(started_at: datetime, ended_at: datetime, rate: Decimal):
    seconds = (ended_at - started_at).total_seconds()
    minutes = max(1, math.ceil(seconds / 60))
    return minutes, (Decimal(minutes) * rate).quantize(Decimal("0.01"))


# ---------------------------------------------------------------- маршруты
def register_routes(app):
    @app.before_request
    def load_user():
        g.user = current_user()

    @app.context_processor
    def inject():
        sess = g.get("sess")
        return dict(user=g.get("user"), csrf_token=sess.csrf_token if sess else "")

    @app.errorhandler(400)
    def e400(_):
        return render_template("error.html", code=400,
                               text="Запрос отклонён: отсутствует или неверен CSRF-токен."), 400

    @app.errorhandler(401)
    def e401(_):
        return render_template("error.html", code=401,
                               text="Требуется вход в систему."), 401

    @app.errorhandler(403)
    def e403(_):
        return render_template("error.html", code=403,
                               text="Недостаточно прав для этого действия."), 403

    @app.errorhandler(404)
    def e404(_):
        return render_template("error.html", code=404,
                               text="Объект не найден или недоступен."), 404

    @app.errorhandler(409)
    def e409(_):
        return render_template("error.html", code=409,
                               text="Машина уже занята другой поездкой."), 409

    @app.errorhandler(503)
    def e503(_):
        return render_template("error.html", code=503,
                               text="Нарушена целостность геоданных. Событие передано администратору."), 503

    @app.get("/")
    def index():
        cars = db.session.scalars(select(Car).order_by(Car.id)).all()
        points = []
        if g.user is not None and g.user.role in ("client", "staff"):
            for c in cars:
                try:
                    lat, lon = unpack_geo(c.location_enc, "car", c.id)
                except InvalidTag:
                    audit("geo_invalid", f"car:{c.id}", "map read")
                    db.session.commit()
                    abort(503)
                points.append(dict(car=c, x=map_x(lon), y=map_y(lat)))
        return render_template("index.html", cars=cars, points=points)

    @app.post("/register")
    def register():
        login = request.form.get("login", "").strip()
        password = request.form.get("password", "")
        phone = request.form.get("phone", "").strip()
        if not (3 <= len(login) <= 64) or len(password) < 8:
            abort(400)
        if db.session.scalar(select(User).where(User.login == login)) is not None:
            abort(409)
        user = User(login=login, pwd_hash=ph.hash(password), role="client")
        db.session.add(user)
        db.session.flush()
        if phone:
            user.phone_enc = seal(phone.encode(), geo_ctx("phone", user.id))
        audit("register", user.id, "role=client", actor=user)
        db.session.commit()
        return issue_session(make_response(redirect(url_for("index"))), user)

    @app.post("/login")
    def login():
        login = request.form.get("login", "").strip()
        password = request.form.get("password", "")
        user = db.session.scalar(select(User).where(User.login == login))
        try:
            ph.verify(user.pwd_hash if user else DUMMY_HASH, password)
        except VerifyMismatchError:
            audit("login_fail", login[:64], "bad credentials")
            db.session.commit()
            abort(401)
        if user is None:
            abort(401)
        if ph.check_needs_rehash(user.pwd_hash):
            user.pwd_hash = ph.hash(password)
        audit("login_ok", user.id, actor=user)
        db.session.commit()
        return issue_session(make_response(redirect(url_for("index"))), user)

    @app.post("/logout")
    def logout():
        check_csrf()
        sess = g.get("sess")
        if sess is not None:
            db.session.delete(sess)
            db.session.commit()
        resp = make_response(redirect(url_for("index")))
        resp.delete_cookie(COOKIE_NAME)
        return resp

    @app.post("/rides/start")
    def ride_start():
        user = require_role("client")
        check_csrf()
        try:
            car_id = int(request.form.get("car_id", ""))
        except ValueError:
            abort(400)
        car = db.session.scalar(select(Car).where(Car.id == car_id).with_for_update())
        if car is None:
            abort(404)
        if car.status != "available":
            audit("car_busy", car.id, "start rejected")
            db.session.commit()
            abort(409)
        try:
            lat, lon = unpack_geo(car.location_enc, "car", car.id)
        except InvalidTag:
            audit("geo_invalid", f"car:{car.id}", "ride start")
            db.session.commit()
            abort(503)
        comment = request.form.get("comment", "")[:COMMENT_LIMIT]
        rid = uuid.uuid4()
        ride = Ride(id=rid, user_id=user.id, car_id=car.id,
                    started_at=datetime.now(timezone.utc), comment=comment,
                    start_geo_enc=pack_geo(lat, lon, "ride-start", rid))
        db.session.add(ride)
        car.status = "busy"
        audit("ride_start", ride.id, f"car={car.id}")
        db.session.commit()
        return redirect(url_for("ride_card", ride_id=ride.id))

    @app.get("/rides")
    def rides_list():
        user = require_role("client", "staff")
        stmt = select(Ride).order_by(Ride.started_at.desc(), Ride.id)
        if user.role == "client":
            stmt = stmt.where(Ride.user_id == user.id)
        page = max(1, request.args.get("page", 1, type=int))
        rows = db.session.scalars(stmt.limit(50).offset((page - 1) * 50)).all()
        return render_template("rides.html", rides=rows, page=page)

    @app.get("/rides/<uuid:ride_id>")
    def ride_card(ride_id):
        user = require_role("client", "staff")
        ride = ride_or_404(ride_id, user)
        try:
            start = unpack_geo(ride.start_geo_enc, "ride-start", ride.id)
            end = unpack_geo(ride.end_geo_enc, "ride-end", ride.id) if ride.end_geo_enc else None
        except InvalidTag:
            audit("geo_invalid", ride.id, "card read")
            db.session.commit()
            abort(503)
        return render_template("ride.html", ride=ride, start=start, end=end)

    @app.post("/rides/<uuid:ride_id>/finish")
    def ride_finish(ride_id):
        user = require_role("client")
        check_csrf()
        ride = ride_or_404(ride_id, user)
        if ride.status != "active" or ride.user_id != user.id:
            abort(409)
        car = db.session.scalar(select(Car).where(Car.id == ride.car_id).with_for_update())
        now = datetime.now(timezone.utc)
        minutes, cost = ride_cost(ride.started_at, now, car.rate_per_min)
        try:
            lat, lon = unpack_geo(car.location_enc, "car", car.id)
        except InvalidTag:
            audit("geo_invalid", f"car:{car.id}", "ride finish")
            db.session.commit()
            abort(503)
        # учебная модель: точка завершения смещается от точки старта детерминированно
        shift = (ride.id.int % 100) / 10000.0
        ride.end_geo_enc = pack_geo(lat + shift, lon - shift, "ride-end", ride.id)
        ride.ended_at, ride.minutes, ride.cost, ride.status = now, minutes, cost, "completed"
        car.status = "available"
        audit("ride_finish", ride.id, f"minutes={minutes} cost={cost}")
        db.session.commit()
        return redirect(url_for("ride_card", ride_id=ride.id))

    @app.post("/rides/<uuid:ride_id>/cancel")
    def ride_cancel(ride_id):
        user = require_role("client", "staff")
        check_csrf()
        ride = ride_or_404(ride_id, user)
        if ride.status != "active":
            abort(409)
        if user.role == "client" and ride.user_id != user.id:
            abort(404)
        car = db.session.get(Car, ride.car_id)
        ride.status, ride.ended_at, ride.minutes, ride.cost = \
            "cancelled", datetime.now(timezone.utc), 0, Decimal("0.00")
        car.status = "available"
        audit("ride_cancel", ride.id)
        db.session.commit()
        return redirect(url_for("ride_card", ride_id=ride.id))

    @app.post("/cars/<int:car_id>/move")
    def car_move(car_id):
        require_role("staff")
        check_csrf()
        car = db.session.scalar(select(Car).where(Car.id == car_id).with_for_update())
        if car is None:
            abort(404)
        try:
            lat = float(request.form.get("lat", ""))
            lon = float(request.form.get("lon", ""))
        except ValueError:
            abort(400)
        if not (51.5 <= lat <= 52.0 and 35.9 <= lon <= 36.5):
            abort(400)
        car.location_enc = pack_geo(lat, lon, "car", car.id)
        status = request.form.get("status", car.status)
        if status in ("available", "service") and car.status != "busy":
            car.status = status
        audit("car_move", car.id, f"status={car.status}")
        db.session.commit()
        return redirect(url_for("index"))

    @app.get("/api/cars")
    def api_cars():
        user = g.get("user")
        if user is None or user.role not in ("client", "staff"):
            return jsonify(error="authentication required"), 401
        cars = db.session.scalars(select(Car).order_by(Car.id)).all()
        data = []
        for c in cars:
            try:
                lat, lon = unpack_geo(c.location_enc, "car", c.id)
            except InvalidTag:
                audit("geo_invalid", f"car:{c.id}", "api read")
                db.session.commit()
                return jsonify(error="integrity failure"), 503
            data.append(dict(id=c.id, name=c.name, car_class=c.car_class,
                             rate=str(c.rate_per_min), status=c.status, lat=lat, lon=lon))
        return jsonify(cars=data)

    @app.get("/audit")
    def audit_view():
        require_role("admin")
        rows = db.session.scalars(select(Audit).order_by(Audit.ts.desc(), Audit.id.desc())
                                  .limit(200)).all()
        return render_template("audit.html", rows=rows)

    @app.get("/analytics")
    def analytics():
        require_role("staff", "admin")
        d1 = request.args.get("d1", "2026-10-01")
        d2 = request.args.get("d2", "2026-11-15")
        cls = request.args.get("cls", "")
        status = request.args.get("status", "")
        where = ["day BETWEEN :d1 AND :d2"]
        params = {"d1": d1, "d2": d2}
        if cls in ("econom", "comfort"):
            where.append("car_class = :cls")
            params["cls"] = cls
        if status in ("completed", "cancelled", "active"):
            where.append("status = :status")
            params["status"] = status
        cond = " AND ".join(where)
        rows = db.session.execute(db.text(
            f"SELECT day, SUM(rides) AS rides FROM ride_daily WHERE {cond} "
            "GROUP BY day ORDER BY day"), params).all()
        totals = db.session.execute(db.text(
            f"SELECT COALESCE(SUM(rides),0), COALESCE(SUM(minutes_sum),0), "
            f"COALESCE(SUM(cost_sum),0) FROM ride_daily WHERE {cond}"), params).one()
        return render_template("analytics.html", rows=rows, totals=totals,
                               d1=d1, d2=d2, cls=cls, status=status)


# карта: перевод координат Курска в поле SVG 600x400
def map_x(lon):
    return round((lon - 36.10) / 0.20 * 600, 1)


def map_y(lat):
    return round((51.80 - lat) / 0.14 * 400, 1)


# ---------------------------------------------------------------- CLI
def register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        db.create_all()
        db.session.execute(db.text("""
            CREATE OR REPLACE VIEW ride_daily AS
            SELECT (started_at AT TIME ZONE 'UTC')::date AS day,
                   c.car_class, r.status,
                   COUNT(*) AS rides,
                   COALESCE(SUM(r.minutes), 0) AS minutes_sum,
                   COALESCE(SUM(r.cost), 0) AS cost_sum
            FROM ride r JOIN car c ON c.id = r.car_id
            GROUP BY 1, 2, 3
        """))
        if db.session.scalar(select(func.count()).select_from(Car)) == 0:
            fleet = [("Kia Rio", "econom", "9.00", 51.730, 36.190),
                     ("Hyundai Solaris", "econom", "9.00", 51.742, 36.183),
                     ("VW Polo", "econom", "9.00", 51.725, 36.205),
                     ("Kia K5", "comfort", "14.00", 51.738, 36.212),
                     ("Toyota Camry", "comfort", "14.00", 51.748, 36.196),
                     ("Geely Tugella", "comfort", "14.00", 51.722, 36.176)]
            for name, cls, rate, lat, lon in fleet:
                car = Car(name=name, car_class=cls, rate_per_min=Decimal(rate),
                          location_enc=seal(b"init", b"car:init"))
                db.session.add(car)
                db.session.flush()  # получаем id для AAD, транзакция ещё не завершена
                car.location_enc = pack_geo(lat, lon, "car", car.id)
        db.session.commit()
        click.echo("init-db: таблицы, представление ride_daily и парк созданы")

    @app.cli.command("create-user")
    @click.argument("login")
    @click.argument("role", type=click.Choice(["client", "staff", "admin"]))
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def create_user(login, role, password):
        user = User(login=login, pwd_hash=ph.hash(password), role=role)
        db.session.add(user)
        db.session.commit()
        click.echo(f"create-user: {login} ({role})")

    @app.cli.command("seed")
    def seed_cmd():
        from seed import seed_rides
        n = seed_rides(db, User, Car, Ride, ph, pack_geo)
        click.echo(f"seed: добавлено {n} поездок")

    @app.cli.command("export-analytics")
    @click.argument("path")
    def export_analytics(path):
        import csv
        rows = db.session.execute(db.text(
            "SELECT day, car_class, status, rides, minutes_sum, cost_sum "
            "FROM ride_daily ORDER BY day, car_class, status")).all()
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["day", "car_class", "status", "rides", "minutes_sum", "cost_sum"])
            w.writerows(rows)
        total = sum(r.rides for r in rows)
        click.echo(f"export-analytics: {len(rows)} групп, {total} поездок -> {path}")


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
