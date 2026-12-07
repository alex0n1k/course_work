# Проектирование (неделя 1)

## Роли и матрица доступа
Гость — каталог; клиент — карта и свои поездки; сотрудник — парк и все поездки;
администратор — журнал и аналитика. Проверка в два шага: роль по сессии, затем владелец объекта.

## Схема БД
- app_user(id UUID, login UNIQUE, pwd_hash, role, phone_enc BYTEA)
- login_session(id, user_id, csrf_token, expires_at)
- car(id, name, car_class, rate_per_min, status, location_enc BYTEA, key_version)
- ride(id UUID, user_id, car_id, started_at, ended_at, minutes, cost, status,
       start_geo_enc BYTEA, end_geo_enc BYTEA, comment, key_version)
- audit(id, ts, actor_id NULL, action, object_id, detail)
- ride_daily — представление: day, car_class, status, rides, minutes_sum, cost_sum

## Состояния
ride: active -> completed | cancelled; car: available <-> busy | service.
Старт блокирует строку car (SELECT FOR UPDATE), второй клиент получает 409.

## Тариф
M = max(1, ceil(T/60)); C = M * R. Эконом 9 ₽/мин, комфорт 14 ₽/мин.
