# Comunication LTD — Security Demo Project

This project is a side-by-side comparison of a secure and an insecure version of the same web app. Both versions do exactly the same thing, but the vulnerable one has intentional security flaws that can be exploited. The idea is to see the attacks working in practice and then look at how the secure version prevents them.

- **safe/** — properly secured implementation (port 3000)
- **vulnerable/** — intentionally broken version (port 3001)

---

## What the app does

It's an internal staff portal for a fictional company called Comunication LTD. You can register an account, log in, add customers to a database, and change or reset your password.

---

## Vulnerabilities in the vulnerable version

| ID | What it is | How to trigger it |
|----|-----------|-------------------|
| VULN-1 | SQL Injection — login | Enter `' OR '1'='1' --` as the username |
| VULN-2 | SQL Injection — register | Craft a username with embedded SQL |
| VULN-3 | Passwords stored as plain text | Dump the DB — all passwords visible immediately |
| VULN-4 | Stored XSS — system screen | Enter `<script>alert(1)</script>` as a customer name |

The safe version fixes all four: parameterized queries, bcrypt hashing (12 rounds), and EJS auto-escaping.

---

## Requirements

- Node.js 18+
- npm 9+
- MySQL 8.0+ (make sure the service is running before you start)

---

## First-time setup — do these steps in order

### 1. Install dependencies for the safe version

```powershell
cd d:\Misc\computer_security_project\safe
npm install
```

### 2. Install dependencies for the vulnerable version

```powershell
cd d:\Misc\computer_security_project\vulnerable
npm install
```

### 3. Create the safe database

```powershell
cd d:\Misc\computer_security_project\safe
mysql -u root -p < sql_scripts/setup_db.sql
```

Enter your MySQL password when prompted. This creates the `comunication_ltd` database.

### 4. Create the vulnerable database

```powershell
cd d:\Misc\computer_security_project\vulnerable
mysql -u root -p < sql_scripts/setup_vulnerable_db.sql
```

This creates a separate `comunication_ltd_vulnerable` database so the two apps never share data.

### 5. Check the .env files

Both apps already have `.env` files configured. The only thing to verify is that `DB_PASSWORD` matches your MySQL root password:

- [safe/.env](safe/.env) — database `comunication_ltd`, port 3000
- [vulnerable/.env](vulnerable/.env) — database `comunication_ltd_vulnerable`, port 3001

Default value is `root1234`. If yours is different, update both files before running.

---

## Running the apps

Open two separate terminals.

**Terminal 1 — safe version:**
```powershell
cd d:\Misc\computer_security_project\safe
node app.js
```

**Terminal 2 — vulnerable version:**
```powershell
cd d:\Misc\computer_security_project\vulnerable
node app.js
```

Then open a browser:
- Safe: `http://localhost:3000`
- Vulnerable: `http://localhost:3001`

Both apps only accept connections from localhost (`127.0.0.1`).

---

## Resetting the databases

Run these to wipe all rows and start fresh (useful between demos):

```powershell
mysql -u root -p < d:\Misc\computer_security_project\safe\sql_scripts\clear_db.sql
mysql -u root -p < d:\Misc\computer_security_project\vulnerable\sql_scripts\clear_vulnerable_db.sql
```

After clearing, re-run the setup scripts from steps 3 and 4 to recreate the tables.

---

## Project structure

```
computer_security_project/
├── README.md
├── safe/
│   ├── app.js                    entry point, port 3000
│   ├── db.js                     MySQL connection pool
│   ├── .env                      DB credentials, email config, session secret
│   ├── package.json
│   ├── password_config.json      password policy settings
│   ├── routes/
│   │   ├── auth.js               login, register, logout, password reset
│   │   └── system.js             customer screen (login required)
│   ├── utils/
│   │   └── passwordValidator.js  enforces password policy rules
│   ├── views/                    EJS templates
│   └── sql_scripts/
│       ├── setup_db.sql          creates comunication_ltd
│       └── clear_db.sql          wipes all rows
│
└── vulnerable/
    ├── app.js                    entry point, port 3001
    ├── db.js
    ├── .env
    ├── package.json
    ├── password_config.json
    ├── routes/
    │   ├── auth.js               same routes but with SQL injection + plain text passwords
    │   └── system.js             same routes but with XSS-vulnerable output
    ├── utils/
    │   └── passwordValidator.js
    ├── views/
    └── sql_scripts/
        ├── setup_vulnerable_db.sql
        └── clear_vulnerable_db.sql
```

---

## Password policy

Both versions enforce the same rules (configured in `password_config.json`):
- Minimum 10 characters
- At least one uppercase letter, one lowercase, one number, one special character
- Cannot reuse any of the last 3 passwords
- Cannot be a common dictionary word (password, qwerty, letmein, etc.)

---

## Notes

- Don't expose the vulnerable version to any network — it's intentionally exploitable.
- The password reset feature sends a real email via Gmail SMTP. If the app password expires, generate a new one in your Google account settings and update `EMAIL_PASS` in both `.env` files.
- Both apps use ES Modules (`"type": "module"`), so Node.js 14.8+ is required and they must be started with `node app.js`.
