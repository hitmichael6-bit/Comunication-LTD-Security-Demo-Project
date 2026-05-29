// same as safe/db.js - DB name comes from .env (comunication_ltd_vulnerable)

import { createPool } from 'mysql2';
import 'dotenv/config';

const pool = createPool({
    host:     process.env.DB_HOST,
    user:     process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10
});

export default pool.promise();
