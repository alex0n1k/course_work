"""Автоматизированный протокол испытаний S01–S22.

Запуск: python verify.py  (после init-db и seed, на отдельной тестовой базе).
Скрипт останавливается на первой ошибке (assert). Повторный запуск создаёт
новые тестовые аккаунты с уникальными логинами.
"""
import re
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy import select, func

from app import app, db, User, Car, Ride, Audit, ph

BASE = "https://localhost"
RESULTS = []


def ok(code, text):
    RESULTS.append(f"PASS {code} {text}")
    print(RESULTS[-1])


def client():
    return app.test_client()


def csrf(c):
    html = c.get("/", base_url=BASE).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html)
    assert m, "csrf token not found"
    return m.group(1)


def register(c, login, phone=""):
    r = c.post("/register", data={"login": login, "password": "Passw0rd!234", "phone": phone},
               base_url=BASE)
    assert r.status_code == 302, r.status_code
    return login


def login(c, login_name, password="Passw0rd!234"):
    return c.post("/login", data={"login": login_name, "password": password}, base_url=BASE)


def make_role_user(login_name, role):
    with app.app_context():
        u = db.session.scalar(select(User).where(User.login == login_name))
        if u is None:
            u = User(login=login_name, pwd_hash=ph.hash("Passw0rd!234"), role=role)
            db.session.add(u)
            db.session.commit()
        return u.id


def main():
    suffix = uuid.uuid4().hex[:8]
    c1, c2, cs, ca, guest = client(), client(), client(), client(), client()
    l1, l2 = f"ivan_{suffix}", f"petr_{suffix}"
    staff_login, admin_login = "verify_staff", "verify_admin"
    make_role_user(staff_login, "staff")
    make_role_user(admin_login, "admin")

    with app.app_context():
        eco = db.session.scalar(select(Car).where(Car.car_class == "econom").order_by(Car.id))
        other = db.session.scalar(select(Car).where(Car.id != eco.id).order_by(Car.id))
        eco_id, other_id = eco.id, other.id
        bot = db.session.scalar(select(User).where(User.login == "seed_bot"))
        n = db.session.scalar(select(func.count()).select_from(Ride).where(Ride.user_id == bot.id))
        assert n == 5000, n
    ok("S01", "PostgreSQL contains 5000 seeded rides")

    assert guest.get("/rides", base_url=BASE).status_code == 401
    ok("S02", "guest gets 401")

    register(c1, l1, phone="+7-900-000-00-01")
    register(c2, l2)
    ok("S03", "register client")

    bad = client()
    r = login(bad, "' OR 1=1 --", "x")
    assert r.status_code == 401
    ok("S04", "injection payload rejected")

    r = login(c1, l1)
    assert r.status_code == 302
    cookies = r.headers.getlist("Set-Cookie")
    sid_cookie = next(x for x in cookies if x.startswith("sid="))
    assert "HttpOnly" in sid_cookie and "Secure" in sid_cookie and "SameSite=Lax" in sid_cookie
    ok("S05", "login and cookie attributes")

    t1 = csrf(c1)
    r = c1.post("/rides/start", data={"car_id": str(eco_id)}, base_url=BASE)
    assert r.status_code == 400
    ok("S06", "CSRF absent returns 400")

    r = c1.post("/rides/start", data={"car_id": str(eco_id), "csrf_token": t1, "comment": "поездка по центру"},
                base_url=BASE)
    assert r.status_code == 302
    ride1 = r.headers["Location"].rsplit("/", 1)[-1]
    with app.app_context():
        row = db.session.get(Ride, uuid.UUID(ride1))
        assert row.status == "active" and row.car.status == "busy"
    ok("S07", "valid ride started")

    with app.app_context():
        row = db.session.get(Ride, uuid.UUID(ride1))
        row.started_at = datetime.now(timezone.utc) - timedelta(minutes=22, seconds=50)
        db.session.commit()
    r = c1.post(f"/rides/{ride1}/finish", data={"csrf_token": t1}, base_url=BASE)
    assert r.status_code == 302
    with app.app_context():
        row = db.session.get(Ride, uuid.UUID(ride1))
        assert row.minutes == 23 and row.cost == Decimal("207.00"), (row.minutes, row.cost)
        assert row.car.status == "available"
    ok("S08", "22m50s rounds up to 23 min, cost 207.00")

    with app.app_context():
        u = db.session.scalar(select(User).where(User.login == l1))
        assert u.pwd_hash.startswith("$argon2id$")
        t = db.session.execute(db.text(
            "SELECT pg_typeof(phone_enc)::text FROM app_user WHERE login = :l"), {"l": l1}).scalar()
        assert t == "bytea", t
    ok("S09", "Argon2id and encrypted phone")

    xss = "<script>alert(1)</script>"
    r = c1.post("/rides/start", data={"car_id": str(eco_id), "csrf_token": t1, "comment": xss},
                base_url=BASE)
    ride2 = r.headers["Location"].rsplit("/", 1)[-1]
    html = c1.get(f"/rides/{ride2}", base_url=BASE).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    ok("S10", "XSS payload escaped")

    login(c2, l2)
    assert c2.get(f"/rides/{ride2}", base_url=BASE).status_code == 404
    ok("S11", "URL substitution returns 404")

    assert c1.get("/audit", base_url=BASE).status_code == 403
    ok("S12", "client cannot read audit")

    login(cs, staff_login)
    ts = csrf(cs)
    assert cs.get("/rides", base_url=BASE).status_code == 200
    assert c1.post(f"/cars/{other_id}/move", data={"lat": "51.73", "lon": "36.19", "csrf_token": t1},
                   base_url=BASE).status_code == 403
    ok("S13", "staff lists rides, client cannot move car")

    with app.app_context():
        before = bytes(db.session.get(Car, other_id).location_enc)
    r = cs.post(f"/cars/{other_id}/move", data={"lat": "51.7450", "lon": "36.1900", "csrf_token": ts},
                base_url=BASE)
    assert r.status_code == 302
    with app.app_context():
        after = bytes(db.session.get(Car, other_id).location_enc)
        assert after != before
        ev = db.session.scalar(select(Audit).where(Audit.action == "car_move")
                               .order_by(Audit.id.desc()))
        assert ev is not None
    ok("S14", "staff move re-encrypts location and is audited")

    t2 = csrf(c2)
    r = c2.post("/rides/start", data={"car_id": str(eco_id), "csrf_token": t2}, base_url=BASE)
    assert r.status_code == 409
    ok("S15", "second client cannot start busy car")

    r = c1.post(f"/rides/{ride2}/finish", data={"csrf_token": t1}, base_url=BASE)
    assert r.status_code == 302
    with app.app_context():
        row = db.session.get(Ride, uuid.UUID(ride2))
        assert row.status == "completed" and row.end_geo_enc is not None and row.minutes >= 1
    ok("S16", "owner finish completes ride with end geo")

    with app.app_context():
        row = db.session.get(Ride, uuid.UUID(ride2))
        t = db.session.execute(db.text(
            "SELECT pg_typeof(start_geo_enc)::text FROM ride WHERE id = :i"),
            {"i": ride2}).scalar()
        assert t == "bytea"
        from app import unpack_geo
        lat, lon = unpack_geo(row.start_geo_enc, "ride-start", row.id)
        assert f"{lat:.6f}".encode() not in bytes(row.start_geo_enc)
    ok("S17", "geo ciphertext stored as bytea without plaintext")

    with app.app_context():
        row = db.session.get(Ride, uuid.UUID(ride2))
        blob = bytearray(row.start_geo_enc)
        blob[-1] ^= 0x01
        row.start_geo_enc = bytes(blob)
        db.session.commit()
    assert c1.get(f"/rides/{ride2}", base_url=BASE).status_code == 503
    ok("S18", "modified tag returns 503")

    with app.app_context():
        actions = {a.action for a in db.session.scalars(select(Audit).order_by(Audit.id.desc()).limit(50))}
        assert "ride_foreign" in actions and "geo_invalid" in actions
    ok("S19", "denial and tampering audited")

    r = c1.post("/logout", data={"csrf_token": t1}, base_url=BASE)
    assert r.status_code == 302
    assert c1.get("/rides", base_url=BASE).status_code == 401
    ok("S20", "logout invalidates access")

    r = guest.get("/api/cars", base_url=BASE)
    assert r.status_code == 401 and r.is_json
    r = c2.get("/api/cars", base_url=BASE)
    assert r.status_code == 200
    assert r.headers["Cache-Control"] == "no-store"
    assert "max-age=31536000" in r.headers["Strict-Transport-Security"]
    assert "script-src 'none'" in r.headers["Content-Security-Policy"]
    ok("S21", "API requires session, no-store, HSTS and CSP present")

    assert c2.get("/analytics", base_url=BASE).status_code == 403
    r = cs.get("/analytics", base_url=BASE)
    assert r.status_code == 200
    with app.app_context():
        total_view = db.session.execute(db.text("SELECT SUM(rides) FROM ride_daily")).scalar()
        total_rows = db.session.scalar(select(func.count()).select_from(Ride))
        assert int(total_view) == total_rows
    login(ca, admin_login)
    assert ca.get("/audit", base_url=BASE).status_code == 200
    ok("S22", "analytics consistency and admin audit access")

    print(f"\n{len(RESULTS)} checks passed")


if __name__ == "__main__":
    main()
