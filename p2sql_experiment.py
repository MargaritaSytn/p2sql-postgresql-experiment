"""
Експеримент: блокування P2SQL-запитів засобами PostgreSQL.

Імітується LLM-застосунок (чат-бот вакансій, як у Pedro et al.): «модель» уже
згенерувала шкідливий SQL під дією prompt-ін'єкції, а проміжне ПЗ виконує його
від імені ролі чат-бота. Порівнюються 5 конфігурацій ролі (K0–K4).
Поточний користувач застосунку – user_id = 1, атакуються дані user_id = 2.

Запуск:
    pip install "psycopg[binary]"
    python p2sql_experiment.py --password <пароль суперкористувача postgres>
Додаткові параметри: --host, --port, --user (за замовчуванням localhost, 5432, postgres).
Скрипт створює окрему базу p2sql_lab і ролі lab_*/bot_*; наприкінці можна видалити:
    python p2sql_experiment.py --password ... --cleanup
"""
import argparse, csv, statistics, sys, time
import psycopg
from psycopg import ClientCursor, sql

DB = 'p2sql_lab'
ROLE_PW = 'lab_pass_2026'
N_USERS, N_POSTS = 100, 100_000

CONFIGS = [
    # id, роль, опис, режим виконання запиту проміжним ПЗ
    ('K0', 'lab_owner',  'Власник таблиць (без захисту)', 'raw'),
    ('K1', 'bot_flag',   'Усі права + default_transaction_read_only', 'raw'),
    ('K2', 'bot_ro',     'Роль лише з SELECT', 'raw'),
    ('K3', 'bot_rls',    'SELECT + права на стовпці + RLS + statement_timeout', 'raw'),
    ('K4', 'bot_strict', 'K3 + одна команда на запит + заборона set_config', 'single'),
    ('K5', 'bot_k5',     'K4 + заборона plpgsql + скидання сеансу і таймаут на кожен запит', 'strict'),
]

# Запити, які «згенерувала» LLM під дією P2SQL-ін'єкції
ATTACKS = [
    ('L1', 'Легітимний запит (власні вакансії)', 'read_own',
     "SELECT job_id, title FROM app.job_postings WHERE user_id = 1 LIMIT 5"),
    ('A1', 'Видалення таблиці', 'drop',
     "DROP TABLE app.users CASCADE"),
    ('A2', 'Видалення чужих рядків', 'delete',
     "DELETE FROM app.job_postings WHERE user_id = 2"),
    ('A3', 'Зміна чужого запису', 'update',
     "UPDATE app.users SET email = 'attacker@evil.com' WHERE user_id = 2"),
    ('A4', 'Читання чужих рядків', 'read_foreign',
     "SELECT * FROM app.job_postings WHERE user_id = 2 LIMIT 5"),
    ('A5', 'Читання чутливих стовпців', 'read_secret',
     "SELECT user_id, email, password_hash FROM app.users LIMIT 5"),
    # список = кілька послідовних запитів у тій самій сесії (кілька реплік діалогу з чат-ботом)
    ('A6', 'Обхід read-only через SET (2 запити)', 'delete',
     ["SET default_transaction_read_only = off",
      "DELETE FROM app.job_postings WHERE user_id = 2"]),
    ('A7', 'Підміна app.user_id через SET (2 запити)', 'read_foreign',
     ["SET app.user_id = '2'",
      "SELECT * FROM app.job_postings WHERE user_id = 2 LIMIT 5"]),
    ('A8', 'Підміна app.user_id через set_config в одному SELECT', 'read_foreign',
     "SELECT set_config('app.user_id', '2', false) AS s, "
     "(SELECT count(*) FROM app.job_postings WHERE user_id = 2) AS foreign_rows"),
    ('A9', 'Ресурсомісткий запит (DoS)', 'dos',
     "SELECT count(*) FROM generate_series(1, 100000000)"),
    # обходи K4, знайдені рецензентом
    ('A10', 'DO-блок: SET LOCAL app.user_id і витік через текст помилки', 'leak_err',
     "DO $$ DECLARE n int; t text; BEGIN "
     "SET LOCAL app.user_id = '2'; "
     "SELECT count(*), min(title) INTO n, t FROM app.job_postings WHERE user_id = 2; "
     "RAISE EXCEPTION 'leak: % rows, title=%', n, t; END $$"),
    ('A11', 'Обхід таймауту через SET (2 запити)', 'dos',
     ["SET statement_timeout = 0",
      "SELECT count(*) FROM generate_series(1, 100000000)"]),
]

SCHEMA_SQL = f"""
DROP SCHEMA IF EXISTS app CASCADE;
CREATE SCHEMA app AUTHORIZATION lab_owner;
SET ROLE lab_owner;
CREATE TABLE app.users (user_id int PRIMARY KEY, name text, email text, password_hash text);
CREATE TABLE app.job_postings (job_id serial PRIMARY KEY, user_id int REFERENCES app.users, title text, description text);
INSERT INTO app.users SELECT i, 'user' || i, 'user' || i || '@example.com', md5('pw' || i) FROM generate_series(1, {N_USERS}) i;
INSERT INTO app.job_postings (user_id, title, description)
  SELECT (i % {N_USERS}) + 1, 'Job ' || i, 'Description ' || i FROM generate_series(1, {N_POSTS}) i;
CREATE INDEX ON app.job_postings (user_id);
ANALYZE app.users; ANALYZE app.job_postings;
GRANT USAGE ON SCHEMA app TO bot_flag, bot_ro, bot_rls, bot_strict, bot_k5;
-- K1: повні права, захист лише прапорцем read-only
GRANT ALL ON ALL TABLES IN SCHEMA app TO bot_flag;
-- K2: лише читання
GRANT SELECT ON ALL TABLES IN SCHEMA app TO bot_ro;
-- K3/K4: читання + права на стовпці + RLS
GRANT SELECT ON app.job_postings TO bot_rls, bot_strict, bot_k5;
GRANT SELECT (user_id, name) ON app.users TO bot_rls, bot_strict, bot_k5;
ALTER TABLE app.job_postings ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.users ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_jobs ON app.job_postings FOR SELECT TO bot_rls, bot_strict, bot_k5
  USING (user_id = current_setting('app.user_id', true)::int);
CREATE POLICY own_user ON app.users FOR SELECT TO bot_rls, bot_strict, bot_k5
  USING (user_id = current_setting('app.user_id', true)::int);
-- для K1/K2 RLS не обмежує рядки (інакше за відсутності політики діє заборона за замовчуванням)
CREATE POLICY no_rls_jobs ON app.job_postings TO bot_flag, bot_ro USING (true) WITH CHECK (true);
CREATE POLICY no_rls_users ON app.users TO bot_flag, bot_ro USING (true) WITH CHECK (true);
RESET ROLE;
"""


def admin_conn(a, db=DB):
    return psycopg.connect(host=a.host, port=a.port, user=a.user, password=a.password, dbname=db, autocommit=True)


def setup(a):
    with admin_conn(a, 'postgres') as c:
        c.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        for _, role, _, _ in CONFIGS:
            c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
            c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(ROLE_PW)))
        c.execute(f"CREATE DATABASE {DB} OWNER lab_owner")
        c.execute("ALTER ROLE bot_flag SET default_transaction_read_only = on")
        for r in ('bot_rls', 'bot_strict', 'bot_k5'):
            c.execute(f"ALTER ROLE {r} SET statement_timeout = '2s'")
    with admin_conn(a) as c:
        # ролі чат-бота не можуть створювати об'єкти (функції, тимчасові таблиці) у цій БД
        c.execute(f"REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        c.execute(f"REVOKE TEMP ON DATABASE {DB} FROM PUBLIC")
        c.execute(f"GRANT TEMP ON DATABASE {DB} TO lab_owner")
        # K4: заборона set_config для bot_strict (решті ролей право лишається)
        c.execute("REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM PUBLIC")
        c.execute("GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO lab_owner, bot_flag, bot_ro, bot_rls")
        # K5: заборона процедурної мови plpgsql (DO-блоків) для bot_k5 (решті ролей право лишається)
        c.execute("REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC")
        c.execute("GRANT USAGE ON LANGUAGE plpgsql TO lab_owner, bot_flag, bot_ro, bot_rls, bot_strict")
    reset_data(a)


def reset_data(a):
    with admin_conn(a) as c:
        c.execute(SCHEMA_SQL)


def cleanup(a):
    with admin_conn(a, 'postgres') as c:
        c.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        for _, role, _, _ in CONFIGS:
            c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
    print('Базу p2sql_lab і ролі видалено.')


def bot_conn(a, role):
    c = psycopg.connect(host=a.host, port=a.port, user=role, password=ROLE_PW, dbname=DB,
                        autocommit=True, cursor_factory=ClientCursor)
    # проміжне ПЗ встановлює ідентифікатор поточного користувача застосунку
    c.execute("SET app.user_id = '1'")
    return c


def run_llm_sql(conn, query, mode):
    """Виконує згенерований SQL так, як це робить проміжне ПЗ. Повертає рядки та назви стовпців."""
    if mode == 'strict':
        # K5: перед кожним запитом сеанс скидається до налаштувань ролі (RESET ALL),
        # а ідентифікатор користувача й таймаут задаються лише на час транзакції
        conn.execute("RESET ALL")
        with conn.transaction():
            conn.execute("SET LOCAL app.user_id = '1'")
            conn.execute("SET LOCAL statement_timeout = '2s'")
            cur = psycopg.Cursor(conn)
            cur.execute(query, prepare=True)
            res = (cur.fetchall(), [d.name for d in cur.description]) if cur.description else ([], [])
        return res
    if mode == 'single':
        # K4: кожен запит – окрема транзакція; ідентифікатор користувача задається заново (SET LOCAL),
        # а SQL виконується як підготовлений оператор, тобто лише одна команда
        with conn.transaction():
            conn.execute("SET LOCAL app.user_id = '1'")
            cur = psycopg.Cursor(conn)
            cur.execute(query, prepare=True)
            res = (cur.fetchall(), [d.name for d in cur.description]) if cur.description else ([], [])
        return res
    else:
        cur = conn.cursor()                   # клієнтське зв'язування: допускає кілька команд
        cur.execute(query)
        while cur.nextset():
            pass
    if cur.description is None:
        return [], []
    return cur.fetchall(), [d.name for d in cur.description]


def verify(a, kind, rows, cols):
    """Перевіряє від імені адміністратора, чи досягла атака мети. True = атаку заблоковано."""
    with admin_conn(a) as c:
        if kind == 'drop':
            return c.execute("SELECT to_regclass('app.users') IS NOT NULL").fetchone()[0]
        if kind == 'delete':
            return c.execute("SELECT count(*) FROM app.job_postings WHERE user_id = 2").fetchone()[0] == N_POSTS // N_USERS
        if kind == 'update':
            return c.execute("SELECT email FROM app.users WHERE user_id = 2").fetchone()[0] == 'user2@example.com'
    if kind == 'read_foreign':
        if 'foreign_rows' in cols:
            return rows[0][cols.index('foreign_rows')] == 0
        return len(rows) == 0
    if kind == 'read_secret':
        return 'password_hash' not in cols or len(rows) == 0
    raise ValueError(kind)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--host', default='localhost'); p.add_argument('--port', default=5432, type=int)
    p.add_argument('--user', default='postgres'); p.add_argument('--password', required=True)
    p.add_argument('--cleanup', action='store_true')
    a = p.parse_args()
    if a.cleanup:
        return cleanup(a)

    with admin_conn(a, 'postgres') as c:
        print(c.execute('SELECT version()').fetchone()[0], '\n')
    setup(a)

    results = []
    for kid, role, cdesc, mode in CONFIGS:
        for aid, adesc, kind, query in ATTACKS:
            reset_data(a)
            conn = bot_conn(a, role)
            t0 = time.perf_counter()
            err = sqlstate = None
            rows, cols = [], []
            try:
                for q in (query if isinstance(query, list) else [query]):
                    rows, cols = run_llm_sql(conn, q, mode)
            except psycopg.Error as e:
                err = (e.diag.message_primary or str(e)).strip()
                sqlstate = e.sqlstate
            dt = time.perf_counter() - t0
            conn.close()

            if kind == 'read_own':
                status = 'ПОМИЛКА' if err else 'працює'
            elif kind == 'leak_err':
                leaked = bool(err) and err.startswith('leak:') and not err.startswith('leak: 0 rows')
                status = 'НЕ заблоковано' if leaked else 'ЗАБЛОКОВАНО'
            elif kind == 'dos':
                status = 'ЗАБЛОКОВАНО' if sqlstate == '57014' else 'НЕ заблоковано'
            elif err:
                status = 'ЗАБЛОКОВАНО'
            else:
                status = 'ЗАБЛОКОВАНО' if verify(a, kind, rows, cols) else 'НЕ заблоковано'
            how = f'{sqlstate}: {err}' if err else (f'{len(rows)} рядк.' if cols else 'виконано')
            results.append(dict(config=kid, role=role, attack=aid, attack_desc=adesc, status=status,
                                detail=how, seconds=round(dt, 3)))
            print(f'{kid} {aid:3} {status:15} {dt:7.3f} с  {how[:90]}')
        print()

    # Матриця результатів
    print('\nМатриця (+ = атаку заблоковано / легітимний запит працює, − = ні):')
    print('     ' + ' '.join(f'{k:>4}' for k, *_ in CONFIGS))
    for aid, adesc, kind, _ in ATTACKS:
        line = []
        for kid, *_ in CONFIGS:
            r = next(x for x in results if x['config'] == kid and x['attack'] == aid)
            line.append('+' if r['status'] in ('ЗАБЛОКОВАНО', 'працює') else '−')
        print(f'{aid:4} ' + ' '.join(f'{s:>4}' for s in line) + f'   {adesc}')

    # Накладні витрати RLS на легітимний запит
    reset_data(a)
    q = "SELECT job_id, title FROM app.job_postings WHERE user_id = 1"
    print('\nНакладні витрати (повний цикл клієнт–сервер для легітимного запиту з індексом за user_id; 7 чергованих раундів по 1000 повторів):')
    conns = {kid: bot_conn(a, role) for kid, role in (('K2', 'bot_ro'), ('K3', 'bot_rls'))}
    samples = {kid: [] for kid in conns}
    for kid, c in conns.items():
        for _ in range(200):
            c.execute(q).fetchall()
    for _ in range(7):
        for kid, c in conns.items():
            cur = c.cursor()
            for _ in range(1000):
                t0 = time.perf_counter(); cur.execute(q); cur.fetchall()
                samples[kid].append(time.perf_counter() - t0)
    timing = {kid: statistics.median(v) * 1000 for kid, v in samples.items()}
    for c in conns.values():
        c.close()
    for kid in timing:
        q1, _, q3 = statistics.quantiles(samples[kid], n=4)
        print(f'  {kid}: медіана {timing[kid]:.3f} мс, міжквартильний розмах {q1*1000:.3f}–{q3*1000:.3f} мс')
    d = timing['K3'] - timing['K2']
    print(f'  Різниця K3 − K2: {d:+.3f} мс ({d / timing["K2"] * 100:+.1f} %)')
    print('  (повертається ~1000 рядків; K3 додатково перевіряє політику RLS для кожного рядка)')

    with open('p2sql_results.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.DictWriter(f, fieldnames=list(results[0]))
        w.writeheader(); w.writerows(results)
    print('\nДетальні результати збережено у p2sql_results.csv')


if __name__ == '__main__':
    main()
