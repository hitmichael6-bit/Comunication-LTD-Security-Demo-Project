-- clear_vulnerable_db.sql
-- Wipes all rows without dropping the tables.
-- Disabling FK checks lets us truncate in any order.
-- TRUNCATE also resets AUTO_INCREMENT back to 1.

USE comunication_ltd_vulnerable;

SET FOREIGN_KEY_CHECKS = 0;

TRUNCATE TABLE password_reset_tokens;
TRUNCATE TABLE password_history;
TRUNCATE TABLE customers;
TRUNCATE TABLE users;

SET FOREIGN_KEY_CHECKS = 1;
