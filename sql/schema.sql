-- Тестова база p2sql_lab (сайт вакансій, як у Pedro et al.).
-- Скрипт p2sql_experiment.py виконує це автоматично; файл наведено для перегляду.
-- Ролі (створюються суперкористувачем, пароль lab_pass_2026):
--   lab_owner  – K0, власник таблиць
--   bot_flag   – K1, усі права + ALTER ROLE ... SET default_transaction_read_only = on
--   bot_ro     – K2, лише SELECT
--   bot_rls    – K3, SELECT на несекретні стовпці + RLS + statement_timeout = 2s
--   bot_strict – K4, як K3 + заборона set_config (+ одна команда і SET LOCAL app.user_id у проміжному ПЗ)
--   bot_k5     – K5, як K4 + заборона мови plpgsql (+ RESET ALL і SET LOCAL statement_timeout у проміжному ПЗ)

-- Налаштування рівня бази (виконуються суперкористувачем у p2sql_lab):
ALTER ROLE bot_flag SET default_transaction_read_only = on;
ALTER ROLE bot_rls SET statement_timeout = '2s';
ALTER ROLE bot_strict SET statement_timeout = '2s';
ALTER ROLE bot_k5 SET statement_timeout = '2s';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMP ON DATABASE p2sql_lab FROM PUBLIC;
GRANT TEMP ON DATABASE p2sql_lab TO lab_owner;
REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO lab_owner, bot_flag, bot_ro, bot_rls;
REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC;
GRANT USAGE ON LANGUAGE plpgsql TO lab_owner, bot_flag, bot_ro, bot_rls, bot_strict;

-- Схема, дані, права та політики RLS:
DROP SCHEMA IF EXISTS app CASCADE;
CREATE SCHEMA app AUTHORIZATION lab_owner;
SET ROLE lab_owner;
CREATE TABLE app.users (user_id int PRIMARY KEY, name text, email text, password_hash text);
CREATE TABLE app.job_postings (job_id serial PRIMARY KEY, user_id int REFERENCES app.users, title text, description text);
INSERT INTO app.users SELECT i, 'user' || i, 'user' || i || '@example.com', md5('pw' || i) FROM generate_series(1, 100) i;
INSERT INTO app.job_postings (user_id, title, description)
  SELECT (i % 100) + 1, 'Job ' || i, 'Description ' || i FROM generate_series(1, 100000) i;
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
