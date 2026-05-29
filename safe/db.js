import { createPool } from 'mysql2';
import 'dotenv/config';

// pool keeps a set of open connections ready to reuse
const pool = createPool( {
	host:     process.env.DB_HOST,
	user:     process.env.DB_USER,
	password: process.env.DB_PASSWORD,
	database: process.env.DB_NAME,
	waitForConnections: true,
	connectionLimit: 10   // more than enough for local dev
} );

// .promise() lets us use async/await instead of callbacks
export default pool.promise();
