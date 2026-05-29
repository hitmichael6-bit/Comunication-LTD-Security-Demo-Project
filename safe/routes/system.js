import express from 'express';
import db from '../db.js';

const router = express.Router();

// redirect unauthenticated users to login
function requireLogin( req, res, next ) {
    if ( !req.session.user ) {
        return res.redirect( '/login' );
    }
    next();
}

// GET /system
router.get( '/system', requireLogin, async ( _req, res ) => {
    res.render( 'system', {
        error: null,
        newCustomer: null
    } );
} );

// POST /system - save new customer to DB
router.post( '/system', requireLogin, async ( req, res ) => {

    // 'package' is a reserved word in JS, so we alias it
    const { name, email, package: pkg, sector } = req.body;

    try {
        // parameterized query (?) prevents SQL injection
        await db.query(
            'INSERT INTO customers'
            + ' (name, email, package, sector)'
            + ' VALUES (?, ?, ?, ?)',
            [ name, email, pkg, sector ]
        );

        res.render( 'system', {
            error: null,
            newCustomer: name
        } );

    } catch ( err ) {
        console.error( err );
        res.render( 'system', {
            error: 'Failed to add customer. Please try again.',
            newCustomer: null
        } );
    }
} );

export default router;
