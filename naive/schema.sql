-- INTENTIONALLY INSECURE SCHEMA for the naive/ demo. Never use this in the real app.
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS coupons;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    email    TEXT UNIQUE,
    username TEXT,
    password TEXT,          -- PLAINTEXT on purpose (secure app uses salted scrypt)
    role     TEXT DEFAULT 'user',
    credit   INTEGER DEFAULT 10000
);

CREATE TABLE products (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT,
    description TEXT,
    price       INTEGER,    -- cents
    stock       INTEGER
);

CREATE TABLE coupons (
    code    TEXT PRIMARY KEY,
    percent INTEGER,
    uses    INTEGER
);

CREATE TABLE orders (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    total   INTEGER,
    items   TEXT
);
