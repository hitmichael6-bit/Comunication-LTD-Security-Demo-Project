import express from 'express';
import session from 'express-session';
import 'dotenv/config';

import authRoutes from './routes/auth.js';
import systemRoutes from './routes/system.js';

const app = express();

app.set( 'view engine', 'ejs' );
app.set( 'views', './views' );

app.use( express.urlencoded( { extended: true } ) );
app.use( express.json() );
app.use( express.static( 'public' ) );

// session keeps the logged-in user's data across requests
app.use( session( {
	secret: process.env.SESSION_SECRET,
	resave: false,
	saveUninitialized: false,
	cookie: {
		// secure: false so the cookie works over plain HTTP (no HTTPS locally)
		secure: false
	}
} ) );

app.use( '/', authRoutes );
app.use( '/', systemRoutes );

// redirect root to login
app.get( '/', ( _req, res ) => {
	res.redirect( '/login' );
} );

const PORT = process.env.PORT || 3000;

app.listen( PORT, '127.0.0.1', () => {
	console.log( `Server running on http://127.0.0.1:${ PORT }` );
} );
