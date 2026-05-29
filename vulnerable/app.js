// VULNERABLE VERSION - intentionally insecure, for demo only
// DO NOT deploy this anywhere real.
//
// Vulnerabilities present:
//   VULN-1: SQL injection on login
//   VULN-2: SQL injection on register
//   VULN-3: passwords stored as plain text
//   VULN-4: stored XSS on the system screen
//
// Runs on port 3001 (safe version is on 3000)

import express from 'express';
import session from 'express-session';
import 'dotenv/config';

import authRoutes from './routes/auth.js';
import systemRoutes from './routes/system.js';

const app = express();

app.set('view engine', 'ejs');
app.set('views', './views');

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public'));

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false }
}));

app.use('/', authRoutes);
app.use('/', systemRoutes);

// redirect root to login
app.get('/', (_req, res) => {
    res.redirect('/login');
});

const PORT = process.env.PORT || 3001;

app.listen(PORT, '127.0.0.1', () => {
    console.log(
        `[VULNERABLE] Server running on`
        + ` http://127.0.0.1:${PORT}`
    );
});
