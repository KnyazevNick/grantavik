# Grantavik

**Grantavik** — внутренний сервис для управления заявками на доступ к корпоративным ресурсам: VPN, репозиториям, базам данных и рабочим системам.

Сервис помогает узнать, кому и на какой срок нужен доступ, кто его согласовал и был ли он отозван. Бэкенд доступен через FastAPI и Swagger UI. Веб-интерфейс — следующий этап разработки.

## Как проходит заявка

1. Сотрудник запрашивает доступ к ресурсу.
2. **Manager** проверяет, нужен ли доступ для работы.
3. **Resource Owner** решает, допустимо ли дать доступ к его ресурсу.
4. **IT Admin** выдаёт доступ во внешней системе и подтверждает выдачу в Grantavik. Срок доступа отсчитывается с этого подтверждения.

Если менеджер подаёт заявку за своего прямого подчинённого, она сразу поступает владельцу ресурса, а решение менеджера сохраняется в истории. При отказе фиксируется причина, и заявка закрывается.

Grantavik хранит сроки и историю решений и фиксирует подтверждение отзыва. Права во внешних системах IT Admin выдаёт и отзывает вручную.

## Что уже работает

- Вход по логину и паролю, смена временного пароля и получение профиля с ролями.
- Создание учётных записей, назначение ролей, менеджеров и владельцев ресурсов.
- Подача заявки на себя или менеджером за своего подчинённого, очереди согласования и история решений.
- Учёт выданного доступа, его срока и отзыва. Срок по умолчанию — 90 дней, максимум — 365 дней.
- Списки менеджеров и подчинённых для выбора пользователя, название ресурса и логин получателя в очередях и списке для отзыва.

Снятие ролей будет реализовано позже. Полномочия и открытые вопросы описаны в [требованиях](docs/requirements.md).

## Стек

Python 3.12, FastAPI, PostgreSQL, SQLAlchemy, Alembic и Pydantic. Серверная часть — одно приложение с разделением на модули.

## Локальный запуск

Нужны Python 3.12, запущенный PostgreSQL и клиент `psql`. Команды выполняются из корня репозитория после клонирования.

### 1. Установить зависимости

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 2. Создать локальную базу и настроить окружение

Открой `psql` от имени администратора PostgreSQL. На Linux с локальной учётной записью `postgres` это можно сделать так: `sudo -u postgres psql`.

Если базы и роли ещё нет, выполни в `psql`:

```sql
CREATE ROLE grantavik_app WITH LOGIN;
\password grantavik_app
CREATE DATABASE grantavik_db OWNER grantavik_app;
\q
```

Создай `.env` в корне проекта. Подставь пароль, заданный через `\password`, и два разных случайных значения для секретов:

```dotenv
GRANTAVIK_DB_HOST=localhost
GRANTAVIK_DB_PORT=5432
GRANTAVIK_DB_NAME=grantavik_db
GRANTAVIK_DB_USER=grantavik_app
GRANTAVIK_DB_PASSWORD=your-database-password
GRANTAVIK_JWT_SECRET=your-generated-jwt-secret
GRANTAVIK_BOOTSTRAP_SECRET=your-generated-bootstrap-secret
```

Для генерации каждого секрета выполни `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Минимальная длина JWT-секрета — 32 символа. Файл `.env` исключён из Git.

### 3. Применить миграции и добавить роли

```bash
python -m alembic upgrade head
psql -h localhost -U grantavik_app -d grantavik_db
```

Миграции создают таблицы. В пустой базе роли нужно заполнить отдельно:

```sql
INSERT INTO roles (name)
VALUES ('employee'), ('manager'), ('resource_owner'), ('it_admin'), ('global_head')
ON CONFLICT (name) DO NOTHING;
\q
```

### 4. Создать первого Global Head

Один раз запусти команду в терминале. Она попросит логин, новый пароль и значение `GRANTAVIK_BOOTSTRAP_SECRET` из `.env`:

```bash
python -c '
from getpass import getpass

from app.users.schemas import UserLogin
from app.users.services import create_globalhead

user = UserLogin(
    username=input("Логин Global Head: "),
    password=getpass("Пароль Global Head: "),
)
created = create_globalhead(user, getpass("Секрет первичной настройки: "))
print(f"Создан Global Head: {created.username} (id={created.id})")
'
```

### 5. Запустить сервер

```bash
python -m uvicorn app.main:grantavik --reload
```

Открой [Swagger UI](http://127.0.0.1:8000/docs). Для проверки входа вызови `POST /auth/login` с логином и паролем Global Head. В Swagger нажми **Authorize**, вставь полученный `access_token` и вызови `GET /auth/me`: в ответе должна быть роль `global_head`.

## Проверка основного сценария

1. Через `POST /users` создай сотрудника, менеджера, владельца ресурса и IT Admin. Для новых учётных записей сначала смени временные пароли через `POST /auth/change-temporary-password`. Пока пароль временный, вход вернёт `403` с сообщением `password change required`.
2. Назначь сотруднику менеджера через `PATCH /users/{user_id}/manager` и создай ресурс с владельцем через `POST /resources`.
3. Под сотрудником подай заявку через `POST /access/request/myself`. Под менеджером, владельцем и IT Admin по очереди проверь свою группу в `GET /access/request/pending` и выполни действие текущего этапа с обоснованием.
4. После подтверждения выдачи проверь доступ сотрудника в `GET /access/grants/me` и историю в `GET /access/request/{request_id}/decisions`. Затем отзови доступ через `PATCH /access/revoke/{access_id}` под выдавшим IT Admin или Global Head.
