CREATE DATABASE IF NOT EXISTS sqli_lab
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE sqli_lab;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(80) NOT NULL UNIQUE,
  password_plain VARCHAR(255) NOT NULL,
  password_hash VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  description TEXT NOT NULL,
  price DECIMAL(10, 2) NOT NULL
);

INSERT INTO users (username, password_plain, password_hash) VALUES
  ('demo', 'password', FROM_BASE64('JDJ5JDEwJFB3VXd4eXhMOTcySm0xOHUxTjBUQXVMdDE3ZXoveTdwWVM5bWdLMjh3RnRpVWNFejJkV24y')),
  ('alice', 'password', FROM_BASE64('JDJ5JDEwJFB3VXd4eXhMOTcySm0xOHUxTjBUQXVMdDE3ZXoveTdwWVM5bWdLMjh3RnRpVWNFejJkV24y'))
ON DUPLICATE KEY UPDATE
  password_plain = VALUES(password_plain),
  password_hash = VALUES(password_hash);

INSERT INTO products (name, description, price) VALUES
  ('Clavier', 'Clavier de laboratoire', 29.90),
  ('Souris', 'Souris de laboratoire', 14.50),
  ('Ecran', 'Ecran de laboratoire', 159.00)
ON DUPLICATE KEY UPDATE
  description = VALUES(description),
  price = VALUES(price);

CREATE USER IF NOT EXISTS 'vulnerable_app'@'%' IDENTIFIED BY 'vulnerable_local';
CREATE USER IF NOT EXISTS 'secure_app'@'%' IDENTIFIED BY 'secure_local';

GRANT SELECT ON sqli_lab.* TO 'vulnerable_app'@'%';
GRANT SELECT (id, username, password_hash) ON sqli_lab.users TO 'secure_app'@'%';
GRANT SELECT (name, description, price) ON sqli_lab.products TO 'secure_app'@'%';

FLUSH PRIVILEGES;
