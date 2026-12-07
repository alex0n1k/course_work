"""Каршеринг — учебная защищённая информационная система (Flask + PostgreSQL).

Автор: Завдовьев Александр Дмитриевич, группа ИБ-51.
Тема: Разработка защищенной ИС в сфере «Каршеринг (веб-интерфейс)».

Этап 1: проектирование архитектуры, модели базы данных в PostgreSQL и витрины ride_daily.
"""
import os
import uuid

import click
from dotenv import load_dotenv
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import BYTEA, UUID as PGUUID

load_dotenv()

db = SQLAlchemy()
COMMENT_LIMIT = 500


def create_app():
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
        "DATABASE_URL", "postgresql+psycopg2://carshare:carshare_dev@127.0.0.1:5432/carshare")
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET", "dev-secret-change-me")
    app.config["DEV_HTTP"] = os.environ.get("DEV_HTTP", "0") == "1"
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    db.init_app(app)
    register_cli(app)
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
    location_enc = db.Column(BYTEA, nullable=False)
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
        db.session.commit()
        click.echo("init-db: таблицы и представление ride_daily созданы")


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
