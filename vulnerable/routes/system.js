// VULNERABLE VERSION - routes/system.js
//
// [VULN-4] STORED XSS - POST /system
//   The customer name is saved to the DB with no HTML sanitization.
//   The second half of the vulnerability is in views/system.ejs,
//   which uses <%- %> (unescaped output) instead of <%= %>.
//
//   Attack: enter <script>alert('XSS')</script> in the Full Name field.
//   The script runs immediately on submit, and again for every logged-in
//   user who loads the page - that's what makes it "Stored" XSS.
//   In a real attack you could steal session cookies, redirect users, etc.
//
//   Secure fix: change <%- newCustomer %> to <%= newCustomer %> in system.ejs.
//   EJS then HTML-encodes the output so < becomes &lt; and the tag is never executed.

import express from 'express';
import db from '../db.js';

const router = express.Router();

// redirect unauthenticated users to login
function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.redirect('/login');
    }
    next();
}

// GET /system
router.get('/system', requireLogin, async (_req, res) => {
    res.render('system', {
        error: null,
        newCustomer: null
    });
});

// POST /system
router.post('/system', requireLogin, async (req, res) => {

    const { name, email, package: pkg, sector }
        = req.body;

    // [VULN-4] name stored as-is - if it contains HTML or JS it goes in verbatim
    try {
        await db.query(
            'INSERT INTO customers'
            + ' (name, email, package, sector)'
            + ' VALUES (?, ?, ?, ?)',
            [name, email, pkg, sector]
        );

        res.render('system', {
            error: null,
            newCustomer: name
        });

    } catch (err) {
        console.error(err);
        res.render('system', {
            error: 'Failed to add customer. Please try again.',
            newCustomer: null
        });
    }
});

export default router;
