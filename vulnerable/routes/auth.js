// VULNERABLE VERSION - routes/auth.js
// DO NOT use this code in production.
//
// Vulnerabilities in this file:
//
// [VULN-1] SQL INJECTION - POST /login
//   Both username and password are concatenated directly into the SQL string.
//   Payload: username = ' OR '1'='1' --
//   The query becomes: WHERE username = '' OR '1'='1' --' AND password = '...'
//   '1'='1' is always true, -- comments out the rest, all rows are returned.
//   The attacker logs in as the first user in the DB with no valid credentials.
//   Secure fix: WHERE username = ? then verify with bcrypt.compare()
//
// [VULN-2] SQL INJECTION - POST /register
//   INSERT is built by string concatenation.
//   Payload (username field): x'),('hacker','h@x.com','pass')--
//   Injects a second account with a known password into the users table.
//   Secure fix: hash the password with bcrypt.hash(), use parameterized query (?)
//
// [VULN-3] PLAIN TEXT PASSWORDS
//   Passwords are stored and compared as raw strings - no hashing, no salting.
//   A DB dump exposes every password instantly with no cracking needed.
//   This also makes VULN-1 a complete zero-knowledge auth bypass.
//
// See safe/routes/auth.js for the fixed version.

import express from 'express';
import db from '../db.js';

// bcrypt intentionally NOT imported - that absence is VULN-3
import {
    validatePassword,
    historyLimit,
    maxLoginAttempts
} from '../utils/passwordValidator.js';

import nodemailer from 'nodemailer';
import crypto from 'crypto';

const transporter = nodemailer.createTransport( {
    host: process.env.EMAIL_HOST,
    port: Number( process.env.EMAIL_PORT ),
    secure: true,
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    },
    connectionTimeout: 5000,
    greetingTimeout: 5000
} );

const router = express.Router();

// redirect logged-in users away from guest-only pages
const guestOnly = ( req, res, next ) => {
    if ( req.session.user ) {
        return res.render( 'already-logged-in' );
    }
    next();
};

// GET /login
router.get( '/login', guestOnly, ( _req, res ) => {
    res.render( 'login', { error: null } );
} );

// GET /register
router.get( '/register', guestOnly, ( _req, res ) => {
    res.render( 'register', { error: null, success: null } );
} );

// POST /register - contains [VULN-2] and [VULN-3]
router.post( '/register', guestOnly, async ( req, res ) => {

    const { username, email, password, confirmPassword }
        = req.body;

    if ( password !== confirmPassword ) {
        return res.render( 'register', {
            error: 'Passwords do not match.',
            success: null
        } );
    }

    const validation = validatePassword( password );
    if ( !validation.valid ) {
        return res.render( 'register', {
            error: validation.message,
            success: null
        } );
    }

    try {
        const [ existing ] = await db.query(
            'SELECT id FROM users'
            + ' WHERE username = ? OR email = ?',
            [ username, email ]
        );

        if ( existing.length > 0 ) {
            return res.render( 'register', {
                error: 'Username or email already exists.',
                success: null
            } );
        }

        // [VULN-2] string concatenation - a crafted username can inject extra SQL rows
        // [VULN-3] password stored as plain text, no hashing at all
        const insertQuery =
            `INSERT INTO users (username, email, password)`
            + ` VALUES`
            + ` ('${ username }', '${ email }', '${ password }')`;

        const [ result ] = await db.query( insertQuery );

        await db.query(
            'INSERT INTO password_history'
            + ' (user_id, password) VALUES (?, ?)',
            [ result.insertId, password ]
        );

        res.render( 'register', {
            error: null,
            success: 'Account created! You can now log in.'
        } );

    } catch ( err ) {
        console.error( err );
        res.render( 'register', {
            error: 'Something went wrong. Please try again.',
            success: null
        } );
    }
} );

// POST /login - contains [VULN-1] and [VULN-3]
// lockout is DB-backed (same as secure version)
router.post( '/login', guestOnly, async ( req, res ) => {

    const { username, password } = req.body;

    try {
        // [VULN-1] both fields concatenated directly into the SQL query
        const loginQuery =
            `SELECT * FROM users`
            + ` WHERE username = '${ username }'`
            + ` AND password = '${ password }'`;

        const [ rows ] = await db.query( loginQuery );

        if ( rows.length === 0 ) {
            // find user by username alone to update the attempt counter
            const [ userRows ] = await db.query(
                'SELECT * FROM users WHERE username = ?',
                [ username ]
            );
            if ( userRows.length > 0 ) {
                const u = userRows[ 0 ];
                const newCount = ( u.failed_attempts || 0 ) + 1;
                if ( newCount >= maxLoginAttempts ) {
                    await db.query(
                        'UPDATE users SET'
                        + ' failed_attempts = ?,'
                        + ' lockout_until = DATE_ADD('
                        + ' NOW(), INTERVAL 15 MINUTE)'
                        + ' WHERE id = ?',
                        [ newCount, u.id ]
                    );
                    return res.render( 'login', {
                        error: 'Too many failed attempts.'
                            + ' Account locked for 15 minutes.'
                    } );
                }
                await db.query(
                    'UPDATE users SET failed_attempts = ?'
                    + ' WHERE id = ?',
                    [ newCount, u.id ]
                );
                const remaining = maxLoginAttempts - newCount;
                return res.render( 'login', {
                    error: `Invalid username or password.`
                        + ` ${ remaining } attempt(s) remaining.`
                } );
            }
            return res.render( 'login', {
                error: 'Invalid username or password.'
            } );
        }

        const user = rows[ 0 ];

        if ( user.lockout_until
            && new Date() < new Date( user.lockout_until )
        ) {
            const msLeft = new Date( user.lockout_until )
                - new Date();
            const minsLeft = Math.ceil( msLeft / 60000 );
            return res.render( 'login', {
                error: `Account locked. Try again in`
                    + ` ${ minsLeft } minute(s).`
            } );
        }

        // login succeeded - reset attempt counter
        await db.query(
            'UPDATE users SET'
            + ' failed_attempts = 0,'
            + ' lockout_until = NULL'
            + ' WHERE id = ?',
            [ user.id ]
        );

        req.session.user = {
            id: user.id,
            username: user.username
        };
        res.redirect( '/system' );

    } catch ( err ) {
        console.error( err );
        res.render( 'login', {
            error: 'Something went wrong. Please try again.'
        } );
    }
} );

// GET /change-password
router.get( '/change-password', ( req, res ) => {
    if ( !req.session.user ) return res.redirect( '/login' );
    res.render( 'change-password', {
        error: null,
        success: null
    } );
} );

// POST /change-password - contains [VULN-3]: plain text comparison and storage
router.post( '/change-password', async ( req, res ) => {
    if ( !req.session.user ) return res.redirect( '/login' );

    const { currentPassword, newPassword, confirmNewPassword }
        = req.body;

    if ( newPassword !== confirmNewPassword ) {
        return res.render( 'change-password', {
            error: 'New passwords do not match.',
            success: null
        } );
    }

    const validation = validatePassword( newPassword );
    if ( !validation.valid ) {
        return res.render( 'change-password', {
            error: validation.message,
            success: null
        } );
    }

    try {
        const [ rows ] = await db.query(
            'SELECT * FROM users WHERE id = ?',
            [ req.session.user.id ]
        );
        const user = rows[ 0 ];

        // [VULN-3] plain string comparison instead of bcrypt.compare()
        if ( currentPassword !== user.password ) {
            return res.render( 'change-password', {
                error: 'Current password is incorrect.',
                success: null
            } );
        }

        const [ history ] = await db.query(
            'SELECT password FROM password_history'
            + ' WHERE user_id = ?'
            + ' ORDER BY created_at DESC LIMIT ?',
            [ req.session.user.id, historyLimit ]
        );

        for ( const entry of history ) {
            if ( newPassword === entry.password ) {
                return res.render( 'change-password', {
                    error: `You cannot reuse any of your`
                        + ` last ${ historyLimit } passwords.`,
                    success: null
                } );
            }
        }

        // [VULN-3] stored as plain text
        await db.query(
            'UPDATE users SET password = ? WHERE id = ?',
            [ newPassword, req.session.user.id ]
        );

        await db.query(
            'INSERT INTO password_history'
            + ' (user_id, password) VALUES (?, ?)',
            [ req.session.user.id, newPassword ]
        );

        res.render( 'change-password', {
            error: null,
            success: 'Password changed successfully!'
        } );

    } catch ( err ) {
        console.error( err );
        res.render( 'change-password', {
            error: 'Something went wrong. Please try again.',
            success: null
        } );
    }
} );

// GET /logout
router.get( '/logout', ( req, res ) => {
    req.session.destroy();
    res.redirect( '/login' );
} );

// GET /forgot-password
router.get( '/forgot-password', guestOnly, ( _req, res ) => {
    res.render( 'forgot-password', {
        error: null,
        success: null
    } );
} );

// POST /forgot-password
router.post( '/forgot-password', guestOnly, async ( req, res ) => {
    const { username } = req.body;

    try {
        const [ rows ] = await db.query(
            'SELECT * FROM users WHERE username = ?',
            [ username ]
        );

        if ( rows.length === 0 ) {
            return res.render( 'forgot-password', {
                error: null,
                success: 'If that username exists, a reset'
                    + ' code has been sent to its email.'
            } );
        }

        const user = rows[ 0 ];

        const rawToken = crypto
            .randomBytes( 32 ).toString( 'hex' );
        const sha1Token = crypto
            .createHash( 'sha1' )
            .update( rawToken )
            .digest( 'hex' );

        await db.query(
            'DELETE FROM password_reset_tokens'
            + ' WHERE user_id = ?',
            [ user.id ]
        );

        await db.query(
            'INSERT INTO password_reset_tokens'
            + ' (user_id, token) VALUES (?, ?)',
            [ user.id, sha1Token ]
        );

        await transporter.sendMail( {
            from: '"Comunication LTD" <noreply@comunication.ltd>',
            to: user.email,
            subject: 'Password Reset Code',
            text: `Your password reset code is: ${ sha1Token }`
                + `\n\nEnter this on the reset page.`
                + `\n\nThis code expires in 15 minutes.`
        } );

        res.render( 'forgot-password', {
            error: null,
            success: 'If that username exists, a reset'
                + ' code has been sent to its email.'
        } );

    } catch ( err ) {
        console.error( err );
        res.render( 'forgot-password', {
            error: 'Something went wrong. Please try again.',
            success: null
        } );
    }
} );

// GET /reset-password
router.get( '/reset-password', guestOnly, ( _req, res ) => {
    res.render( 'reset-password', {
        error: null,
        success: null
    } );
} );

// POST /reset-password - contains [VULN-3]: plain text comparison and storage
router.post( '/reset-password', guestOnly, async ( req, res ) => {
    const { token, newPassword, confirmNewPassword }
        = req.body;

    if ( newPassword !== confirmNewPassword ) {
        return res.render( 'reset-password', {
            error: 'Passwords do not match.',
            success: null
        } );
    }

    const validation = validatePassword( newPassword );
    if ( !validation.valid ) {
        return res.render( 'reset-password', {
            error: validation.message,
            success: null
        } );
    }

    try {
        const [ rows ] = await db.query(
            'SELECT * FROM password_reset_tokens'
            + ' WHERE token = ?',
            [ token ]
        );

        if ( rows.length === 0 ) {
            return res.render( 'reset-password', {
                error: 'Invalid or expired reset code.',
                success: null
            } );
        }

        const resetEntry = rows[ 0 ];

        // token expires after 15 minutes
        const ageMs = Date.now()
            - new Date( resetEntry.created_at ).getTime();

        if ( ageMs > 15 * 60 * 1000 ) {
            await db.query(
                'DELETE FROM password_reset_tokens'
                + ' WHERE token = ?',
                [ token ]
            );
            return res.render( 'reset-password', {
                error: 'Invalid or expired reset code.',
                success: null
            } );
        }

        const [ history ] = await db.query(
            'SELECT password FROM password_history'
            + ' WHERE user_id = ?'
            + ' ORDER BY created_at DESC LIMIT ?',
            [ resetEntry.user_id, historyLimit ]
        );

        for ( const entry of history ) {
            if ( newPassword === entry.password ) {
                return res.render( 'reset-password', {
                    error: `You cannot reuse any of your`
                        + ` last ${ historyLimit } passwords.`,
                    success: null
                } );
            }
        }

        // [VULN-3] stored as plain text
        await db.query(
            'UPDATE users SET password = ? WHERE id = ?',
            [ newPassword, resetEntry.user_id ]
        );

        await db.query(
            'INSERT INTO password_history'
            + ' (user_id, password) VALUES (?, ?)',
            [ resetEntry.user_id, newPassword ]
        );

        await db.query(
            'DELETE FROM password_reset_tokens'
            + ' WHERE token = ?',
            [ token ]
        );

        res.render( 'reset-password', {
            error: null,
            success: 'Password reset! You can now log in.'
        } );

    } catch ( err ) {
        console.error( err );
        res.render( 'reset-password', {
            error: 'Something went wrong. Please try again.',
            success: null
        } );
    }
} );

export default router;
