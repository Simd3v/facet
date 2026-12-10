-- E2E business database for Facet. Loaded as the container superuser at first boot.
-- Facet must NOT be linked with the superuser: link as `shop_owner`,
-- a normal login that owns the tables and has CREATEROLE (needed to install rules).
CREATE ROLE shop_owner LOGIN PASSWORD 'shop_owner_pw' CREATEROLE;
CREATE DATABASE shop OWNER shop_owner;
\connect shop
SET ROLE shop_owner;
CREATE TABLE customers (
  id serial PRIMARY KEY, name text NOT NULL, email text NOT NULL,
  region text NOT NULL, card_last4 text NOT NULL);
CREATE TABLE orders (
  id serial PRIMARY KEY, customer_id int NOT NULL REFERENCES customers(id),
  amount numeric(10,2) NOT NULL, status text NOT NULL, created_at date NOT NULL);
CREATE TABLE salaries (employee text PRIMARY KEY, salary int NOT NULL);  -- never shared
INSERT INTO customers (name, email, region, card_last4) VALUES
  ('Alice Martin','alice@example.com','EU','4242'), ('Bob Chen','bob@example.com','US','1111'),
  ('Chloe Diaz','chloe@example.com','EU','5555'),   ('Dan Okafor','dan@example.com','US','9999'),
  ('Eva Rossi','eva@example.com','APAC','3333');
INSERT INTO orders (customer_id, amount, status, created_at) VALUES
  (1,120.00,'paid','2026-11-01'), (1,35.50,'refunded','2026-11-03'), (2,990.00,'paid','2026-11-04'),
  (3,15.00,'pending','2026-11-10'), (4,410.25,'paid','2026-11-12'), (5,77.70,'paid','2026-11-20');
INSERT INTO salaries VALUES ('ceo',400000), ('intern',30000);
RESET ROLE;
