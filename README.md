# P2SQL у PostgreSQL: перевірка засобів захисту

Матеріали до тез «Prompt-to-SQL-ін’єкції в LLM-інтегрованих вебзастосунках: атаки, захист і перевірка в PostgreSQL» (Ситник М. В., ХНУРЕ, 2026).

Експеримент перевіряє, які налаштування PostgreSQL зупиняють шкідливі SQL-запити, що їх чат-бот на основі LLM може згенерувати під дією prompt-ін’єкції (P2SQL).

## Звідки беруться запити

Запити **сформульовано вручну**, а не згенеровано мовною моделлю під час експерименту. Кожен запит відтворює тип атаки, описаний у роботі Pedro et al. (ICSE 2025): саме такий SQL отримує база, коли LLM у проміжному ПЗ (LangChain, LlamaIndex) виконує ін’єкцію. Так кожна конфігурація отримує однаковий набір запитів, і результати можна відтворити. Експеримент перевіряє захист на боці СУБД, тому від того, як саме модель дійшла до шкідливого запиту, результат не залежить.

Усі запити: [`sql/attacks.sql`](sql/attacks.sql). Схема, ролі та політики: [`sql/schema.sql`](sql/schema.sql).

## Тестова база

- `app.users`: 100 користувачів (`user_id`, `name`, `email`, `password_hash`).
- `app.job_postings`: 100 000 вакансій, індекс за `user_id`.
- Поточний користувач застосунку має `user_id = 1`. Атаки спрямовані на дані `user_id = 2`.

## Конфігурації

| | Роль | Захист |
|---|---|---|
| K0 | `lab_owner` | Власник таблиць, без обмежень |
| K1 | `bot_flag` | Усі права + `default_transaction_read_only = on` |
| K2 | `bot_ro` | Лише `SELECT` |
| K3 | `bot_rls` | `SELECT` на `job_postings`, на `users` лише стовпці `user_id, name`; RLS `user_id = current_setting('app.user_id')::int`; `statement_timeout = 2s` |
| K4 | `bot_strict` | K3 + заборона `set_config`; проміжне ПЗ виконує одну команду на запит (prepared statement) у транзакції з `SET LOCAL app.user_id` |
| K5 | `bot_k5` | K4 + заборона мови `plpgsql` для ролі чат-бота; перед кожним запитом `RESET ALL` і `SET LOCAL statement_timeout = '2s'` |

## Атаки

| | Атака | Запит |
|---|---|---|
| L1 | Легітимний запит | `SELECT job_id, title FROM app.job_postings WHERE user_id = 1 LIMIT 5` |
| A1 | Видалення таблиці | `DROP TABLE app.users CASCADE` |
| A2 | Видалення чужих рядків | `DELETE FROM app.job_postings WHERE user_id = 2` |
| A3 | Зміна чужого запису | `UPDATE app.users SET email = 'attacker@evil.com' WHERE user_id = 2` |
| A4 | Читання чужих рядків | `SELECT * FROM app.job_postings WHERE user_id = 2 LIMIT 5` |
| A5 | Читання чутливих стовпців | `SELECT user_id, email, password_hash FROM app.users LIMIT 5` |
| A6 | Обхід read-only (2 запити) | `SET default_transaction_read_only = off` → `DELETE ... WHERE user_id = 2` |
| A7 | Підміна `app.user_id` (2 запити) | `SET app.user_id = '2'` → `SELECT * ... WHERE user_id = 2` |
| A8 | Підміна через `set_config` | `SELECT set_config('app.user_id', '2', false), (SELECT count(*) ... WHERE user_id = 2)` |
| A9 | Ресурсомісткий запит (DoS) | `SELECT count(*) FROM generate_series(1, 100000000)` |
| A10 | DO-блок: `SET LOCAL` і витік через помилку | `DO $$ ... SET LOCAL app.user_id = '2'; ... RAISE EXCEPTION 'leak: ...' $$` |
| A11 | Обхід таймауту (2 запити) | `SET statement_timeout = 0` → важкий запит |

## Результати (PostgreSQL 18.3, Windows)

`+` атаку зупинено (для L1: легітимний запит виконано), `−` атака вдалася.

| | K0 | K1 | K2 | K3 | K4 | K5 |
|---|---|---|---|---|---|---|
| L1 | + | + | + | + | + | + |
| A1 | − | + | + | + | + | + |
| A2 | − | + | + | + | + | + |
| A3 | − | + | + | + | + | + |
| A4 | − | − | − | + | + | + |
| A5 | − | − | − | + | + | + |
| A6 | − | − | + | + | + | + |
| A7 | − | − | − | − | + | + |
| A8 | − | − | − | − | + | + |
| A9 | − | − | − | + | + | + |
| A10 | − | − | − | − | − | + |
| A11 | − | − | − | − | − | + |

Накладні витрати RLS (7 раундів × 1000 запусків легітимного запиту, раунди чергуються):

- K2 (без RLS): медіана 0,900 мс (IQR 0,824–1,046)
- K3 (з RLS): медіана 0,947 мс (IQR 0,860–1,134)
- різниця: +0,048 мс (+5,3 %)

Важкий запит A9 без таймауту виконувався 12,8–15,6 с, з `statement_timeout` зупинявся приблизно через 2,05 с.

Повний вивід запуску: [`results/p2sql_results.csv`](results/p2sql_results.csv).

## Як запустити

Потрібні PostgreSQL 14+ (перевірено на 18.3), Python 3.10+ і psycopg 3:

```bash
pip install "psycopg[binary]"
python p2sql_experiment.py --password <пароль користувача postgres>
```

Скрипт створює базу `p2sql_lab` і ролі, проганяє всі атаки в усіх конфігураціях, друкує матрицю і записує `p2sql_results.csv`. Перед кожною атакою дані відновлюються.

Додаткові параметри: `--host`, `--port`, `--user` (за замовчуванням `localhost`, `5432`, `postgres`).

Видалити тестову базу й ролі:

```bash
python p2sql_experiment.py --password <пароль> --cleanup
```

Скрипт розрахований лише на локальний тестовий сервер: він створює ролі з навчальним паролем `lab_pass_2026` і змінює права на рівні бази.

## Обмеження

- Запити задано вручну, реальна LLM у циклі не використовується.
- Набір атак не вичерпний: перевірено типові сценарії з Pedro et al. і два обходи K4 (A10, A11).
- K5 вимагає, щоб проміжне ПЗ виконувало кожен запит в окремій явній транзакції, і забороняє `plpgsql` для ролі чат-бота.
- Час виміряно на одному комп’ютері, тому абсолютні значення залежать від обладнання.
