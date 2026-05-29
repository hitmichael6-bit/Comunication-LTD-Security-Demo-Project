-- setup_vulnerable_db.sql
-- Run this once before starting the vulnerable version.
-- Creates comunication_ltd_vulnerable with all required tables.

CREATE DATABASE IF NOT EXISTS comunication_ltd_vulnerable;
USE comunication_ltd_vulnerable;

-- NOTE: in this app the 'password' column holds plain text.
-- Same schema as the safe version - the difference is what the app writes into it.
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

-- stores previous passwords to prevent reuse - also plain text here
CREATE TABLE IF NOT EXISTS password_history (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT NOT NULL,
    password   VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- the 'name' column can hold injected HTML, which enables VULN-4 (stored XSS)
CREATE TABLE IF NOT EXISTS customers (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    name       VARCHAR(100) NOT NULL,
    email      VARCHAR(100) NOT NULL,
    package    VARCHAR(50),
    sector     VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- one-time SHA-1 tokens for the forgot-password flow
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT NOT NULL,
    token      VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
