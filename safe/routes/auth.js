import express from 'express';
import db from '../db.js';
import bcrypt from 'bcryptjs';
import {
	validatePassword,
	historyLimit,
	maxLoginAttempts
} from '../utils/passwordValidator.js';
import nodemailer from 'nodemailer';
import crypto from 'crypto';

// email transporter - credentials come from .env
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

// POST /register
router.post( '/register', guestOnly, async ( req, res ) => {

	const { username, email, password, confirmPassword } = req.body;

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
		// check if username or email already taken
		// parameterized query (?) prevents SQL injection
		const [ existing ] = await db.query(
			'SELECT id FROM users WHERE username = ? OR email = ?',
			[ username, email ]
		);

		if ( existing.length > 0 ) {
			return res.render( 'register', {
				error: 'Username or email already exists.',
				success: null
			} );
		}

		// 12 salt rounds - good balance between security and speed
		const hashedPassword = await bcrypt.hash( password, 12 );

		const [ result ] = await db.query(
			'INSERT INTO users (username, email, password)'
			+ ' VALUES (?, ?, ?)',
			[ username, email, hashedPassword ]
		);

		// save to history so we can block password reuse later
		await db.query(
			'INSERT INTO password_history (user_id, password)'
			+ ' VALUES (?, ?)',
			[ result.insertId, hashedPassword ]
		);

		res.render( 'register', {
			error: null,
			success: 'Account created successfully! You can now log in.'
		} );

	} catch ( err ) {
		console.error( err );
		res.render( 'register', {
			error: 'Something went wrong. Please try again.',
			success: null
		} );
	}
} );

// POST /login
// lockout is stored in the DB so it survives browser restarts
router.post( '/login', guestOnly, async ( req, res ) => {

	const { username, password } = req.body;

	try {
		// parameterized query (?) prevents SQL injection
		const [ rows ] = await db.query(
			'SELECT * FROM users WHERE username = ?',
			[ username ]
		);

		// vague error - don't tell the attacker which field was wrong
		if ( rows.length === 0 ) {
			return res.render( 'login', {
				error: 'Invalid username or password.'
			} );
		}

		const user = rows[ 0 ];

		// check if account is currently locked out
		if ( user.lockout_until
			&& new Date() < new Date( user.lockout_until )
		) {
			const msLeft = new Date( user.lockout_until ) - new Date();
			const minsLeft = Math.ceil( msLeft / 60000 );
			return res.render( 'login', {
				error: `Account locked. Try again in`
					+ ` ${ minsLeft } minute(s).`
			} );
		}

		const passwordMatch = await bcrypt.compare(
			password,
			user.password
		);

		if ( !passwordMatch ) {
			const newCount = ( user.failed_attempts || 0 ) + 1;

			if ( newCount >= maxLoginAttempts ) {
				// DATE_ADD runs in MySQL to avoid timezone issues between Node and DB
				await db.query(
					'UPDATE users SET'
					+ ' failed_attempts = ?,'
					+ ' lockout_until ='
					+ ' DATE_ADD(NOW(), INTERVAL 15 MINUTE)'
					+ ' WHERE id = ?',
					[ newCount, user.id ]
				);
				return res.render( 'login', {
					error: 'Too many failed attempts.'
						+ ' Account locked for 15 minutes.'
				} );
			}

			await db.query(
				'UPDATE users SET failed_attempts = ?'
				+ ' WHERE id = ?',
				[ newCount, user.id ]
			);
			const remaining = maxLoginAttempts - newCount;
			return res.render( 'login', {
				error: `Invalid username or password.`
					+ ` ${ remaining } attempt(s) remaining.`
			} );
		}

		// reset counter on success so a real user isn't permanently blocked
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
	res.render( 'change-password', { error: null, success: null } );
} );

// POST /change-password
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

		const match = await bcrypt.compare(
			currentPassword,
			user.password
		);
		if ( !match ) {
			return res.render( 'change-password', {
				error: 'Current password is incorrect.',
				success: null
			} );
		}

		// check last N passwords to prevent reuse
		const [ history ] = await db.query(
			'SELECT password FROM password_history'
			+ ' WHERE user_id = ?'
			+ ' ORDER BY created_at DESC LIMIT ?',
			[ req.session.user.id, historyLimit ]
		);

		for ( const entry of history ) {
			const reused = await bcrypt.compare(
				newPassword,
				entry.password
			);
			if ( reused ) {
				return res.render( 'change-password', {
					error: `You cannot reuse any of your`
						+ ` last ${ historyLimit } passwords.`,
					success: null
				} );
			}
		}

		const hashedNew = await bcrypt.hash( newPassword, 12 );

		await db.query(
			'UPDATE users SET password = ? WHERE id = ?',
			[ hashedNew, req.session.user.id ]
		);

		await db.query(
			'INSERT INTO password_history (user_id, password)'
			+ ' VALUES (?, ?)',
			[ req.session.user.id, hashedNew ]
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
	res.render( 'forgot-password', { error: null, success: null } );
} );

// POST /forgot-password - generates a SHA-1 token and emails it
router.post( '/forgot-password', guestOnly, async ( req, res ) => {
	const { username } = req.body;

	try {
		const [ rows ] = await db.query(
			'SELECT * FROM users WHERE username = ?',
			[ username ]
		);

		// same response whether user exists or not - prevents username enumeration
		if ( rows.length === 0 ) {
			return res.render( 'forgot-password', {
				error: null,
				success: 'If that username exists, a reset code'
					+ ' has been sent to its email.'
			} );
		}

		const user = rows[ 0 ];

		const rawToken = crypto.randomBytes( 32 ).toString( 'hex' );
		const sha1Token = crypto
			.createHash( 'sha1' )
			.update( rawToken )
			.digest( 'hex' );

		// delete any existing token first so there's only one active at a time
		await db.query(
			'DELETE FROM password_reset_tokens WHERE user_id = ?',
			[ user.id ]
		);

		await db.query(
			'INSERT INTO password_reset_tokens (user_id, token)'
			+ ' VALUES (?, ?)',
			[ user.id, sha1Token ]
		);

		await transporter.sendMail( {
			from: '"Comunication LTD" <noreply@comunication.ltd>',
			to: user.email,
			subject: 'Password Reset Code',
			text: `Your password reset code is: ${ sha1Token }`
				+ `\n\nEnter this code on the reset page.`
				+ `\n\nThis code expires in 15 minutes.`
		} );

		res.render( 'forgot-password', {
			error: null,
			success: 'If that username exists, a reset code'
				+ ' has been sent to its email.'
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
	res.render( 'reset-password', { error: null, success: null } );
} );

// POST /reset-password
router.post( '/reset-password', guestOnly, async ( req, res ) => {
	const { token, newPassword, confirmNewPassword } = req.body;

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
			'SELECT * FROM password_reset_tokens WHERE token = ?',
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
				'DELETE FROM password_reset_tokens WHERE token = ?',
				[ token ]
			);
			return res.render( 'reset-password', {
				error: 'Invalid or expired reset code.',
				success: null
			} );
		}

		// check last N passwords to prevent reuse
		const [ history ] = await db.query(
			'SELECT password FROM password_history'
			+ ' WHERE user_id = ?'
			+ ' ORDER BY created_at DESC LIMIT ?',
			[ resetEntry.user_id, historyLimit ]
		);

		for ( const entry of history ) {
			const reused = await bcrypt.compare(
				newPassword,
				entry.password
			);
			if ( reused ) {
				return res.render( 'reset-password', {
					error: `You cannot reuse any of your`
						+ ` last ${ historyLimit } passwords.`,
					success: null
				} );
			}
		}

		const hashedNew = await bcrypt.hash( newPassword, 12 );

		await db.query(
			'UPDATE users SET password = ? WHERE id = ?',
			[ hashedNew, resetEntry.user_id ]
		);

		await db.query(
			'INSERT INTO password_history (user_id, password)'
			+ ' VALUES (?, ?)',
			[ resetEntry.user_id, hashedNew ]
		);

		// delete token so it can't be reused
		await db.query(
			'DELETE FROM password_reset_tokens WHERE token = ?',
			[ token ]
		);

		res.render( 'reset-password', {
			error: null,
			success: 'Password reset successfully! You can now log in.'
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
