"""Генератор синтетической выборки: 5000 поездок за 01.10–15.11.2026."""
import random
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

SEED_LOGIN = "seed_bot"
SEED_VALUE = 20261117
TARGET = 5000


def seed_rides(db, User, Car, Ride, ph, pack_geo):
    from sqlalchemy import select
    bot = db.session.scalar(select(User).where(User.login == SEED_LOGIN))
    if bot is None:
        bot = User(login=SEED_LOGIN, pwd_hash=ph.hash(uuid.uuid4().hex), role="client")
        db.session.add(bot)
        db.session.commit()
    else:
        return 0  # повторное заполнение запрещено
    cars = db.session.scalars(select(Car).order_by(Car.id)).all()
    rng = random.Random(SEED_VALUE)
    start_day = datetime(2026, 10, 1, tzinfo=timezone.utc)
    days = 46  # 01.10 .. 15.11 включительно
    batch = []
    for i in range(TARGET):
        car = rng.choice(cars)
        day = start_day + timedelta(days=rng.randrange(days),
                                    hours=rng.randrange(7, 23), minutes=rng.randrange(60))
        minutes = rng.randint(5, 90)
        cancelled = rng.random() < 0.15
        lat = 51.70 + rng.random() * 0.08
        lon = 36.12 + rng.random() * 0.14
        ride = Ride(id=uuid.uuid4(), user_id=bot.id, car_id=car.id, started_at=day,
                    comment="синтетическая запись генератора")
        if cancelled:
            ride.status = "cancelled"
            ride.ended_at = day + timedelta(minutes=2)
            ride.minutes, ride.cost = 0, Decimal("0.00")
        else:
            ride.status = "completed"
            ride.ended_at = day + timedelta(minutes=minutes)
            ride.minutes = minutes
            ride.cost = (Decimal(minutes) * car.rate_per_min).quantize(Decimal("0.01"))
        ride.start_geo_enc = pack_geo(lat, lon, "ride-start", ride.id)
        if not cancelled:
            ride.end_geo_enc = pack_geo(lat + rng.random() * 0.03,
                                        lon + rng.random() * 0.03, "ride-end", ride.id)
        batch.append(ride)
        if len(batch) == 500:
            db.session.add_all(batch)
            db.session.commit()
            batch = []
    if batch:
        db.session.add_all(batch)
        db.session.commit()
    return TARGET
