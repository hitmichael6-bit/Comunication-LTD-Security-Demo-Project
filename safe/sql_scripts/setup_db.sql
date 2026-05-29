-- setup_db.sql
-- Run this once before starting the safe version.
-- Creates the comunication_ltd database and all its tables.

CREATE DATABASE IF NOT EXISTS comunication_ltd;
USE comunication_ltd;

-- passwords stored as bcrypt hashes, never plain text
-- failed_attempts + lockout_until handle the 15-min lockout feature
CREATE TABLE IF NOT EXISTS users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(50)  UNIQUE NOT NULL,
    email           VARCHAR(100) UNIQUE NOT NULL,
    password        VARCHAR(255) NOT NULL,
    failed_attempts INT          NOT NULL DEFAULT 0,
    lockout_until   DATETIME     DEFAULT NULL,
    created_at      TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
);

-- stores last N hashed passwords per user to prevent reuse
-- N is set in password_config.json
CREATE TABLE IF NOT EXISTS password_history (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT          NOT NULL,
    password   VARCHAR(255) NOT NULL,
    created_at TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- customers added via the system screen
CREATE TABLE IF NOT EXISTS customers (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    name       VARCHAR(100) NOT NULL,
    email      VARCHAR(100) NOT NULL,
    package    VARCHAR(50),
    sector     VARCHAR(50),
    created_at TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
);

-- one-time SHA-1 tokens for the forgot-password flow
-- expiry is enforced in code (15 minutes)
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT          NOT NULL,
    token      VARCHAR(255) NOT NULL,
    created_at TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
