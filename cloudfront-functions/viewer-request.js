/* global __CONFIG__, __HANDLER__ */
/* eslint-disable @typescript-eslint/no-require-imports, @typescript-eslint/no-unused-vars */
import cf from 'cloudfront';

// cognito-at-edge for CloudFront Functions (cloudfront-js-2.0, viewer request).
// cloudfront-functions/build.js generates one function per Authenticator handler from this
// template: it replaces __CONFIG__ with the settings and keeps only the code they need.
//   // @if <name>... / // @end   kept when one of the names is on: a handler (handle,
//                                handleSignIn...) or a feature (csrf, log, secret...)
//   log(<level>, ...)            kept when logLevel is at or below the level, with pino's
//                                numbers: 10 trace, 20 debug, 30 info, 40 warn, 50 error
//
// Rules of the runtime: at most one cf.fetch per invocation, and none after WebCrypto
// generated random values (verifying a signature is fine). So only login() uses random
// values, after any call, and a path that needs a second call redirects to itself first.
// Cognito unreachable -> 503 on the paths that need it (fail closed).
//
// KeyValueStore: 'jwk.<kid>' = { "n": ..., "e": ... }, the user pool's public keys, and
// 'nonceSigningSecret' with csrfProtection, and 'userPoolAppSecret' for an app client that
// has a secret.

const C = __CONFIG__;
const BASE = 'CognitoIdentityServiceProvider.' + C.client;

// ctx: r request, q its query string, h host, c cookies, n now in seconds, spent when the
// JWKS took the network call

// @if log
// Same shape as the pino entries of the Lambda@Edge version. Never log a token, a code, a
// PKCE verifier or a cookie value: names only.
function log(level, msg, fields) {
	console.log(
		JSON.stringify(
			Object.assign({ level: level, time: Date.now(), msg: msg }, fields),
		),
	);
}
// @end

function b64url(bytes) {
	return Buffer.from(bytes).toString('base64url');
}

function json(part) {
	return JSON.parse(Buffer.from(part, 'base64url').toString());
}

// { header, payload, parts }, or null when malformed. No signature check.
function decode(token) {
	const parts = (token || '').split('.');
	try {
		return {
			header: json(parts[0]) || {},
			payload: json(parts[1]) || {},
			parts: parts,
		};
	} catch (_e) {
		return null;
	}
}

// Every claim except exp. Cognito has two issuer names for a user pool, cognito-idp.<region>
// and issuer-cognito-idp.<region>.
function claimsOk(p) {
	return (
		String(p.iss).replace('//issuer-', '//') === C.issuer &&
		p.token_use === C.use &&
		(C.use === 'id' ? p.aud : p.client_id) === C.client
	);
}

// RS256 signature check: true, false, or null when there is no key for the kid. The key
// comes from KVS or, with canFetch, from the user pool's JWKS (throws when unreachable).
async function signatureOk(ctx, d, canFetch) {
	const kid = d.header.kid;
	if (d.header.alg !== 'RS256' || !kid) return false;
	let jwk;
	try {
		const value = await cf.kvs().get('jwk.' + kid);
		jwk = JSON.parse(value);
	} catch (_e) {
		jwk = null;
	}
	if (!jwk && canFetch) {
		log(20, 'Key not in KeyValueStore, fetching the JWKS', { kid: kid });
		ctx.spent = true;
		const res = await cf.fetch('/' + C.pool + '/.well-known/jwks.json', {
			originId: C.jwksOrigin,
			includeBody: true,
		});
		if (!res.ok) throw new Error('JWKS returned ' + res.status);
		const body = await res.json();
		jwk = body.keys.find((k) => k.kid === kid);
	}
	if (!jwk) return null;
	try {
		const subtle = require('webcrypto').subtle;
		const alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
		const key = await subtle.importKey(
			'jwk',
			{ kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
			alg,
			false,
			['verify'],
		);
		const valid = await subtle.verify(
			alg,
			key,
			Buffer.from(d.parts[2], 'base64url'),
			Buffer.from(d.parts[0] + '.' + d.parts[1]),
		);
		return valid === true;
	} catch (_e) {
		return false;
	}
}

// Same encoding of the username in cookie names as src/util/cookie.ts.
function encodeName(name) {
	return name
		.replace(/[^!#$&'()*+.0-9A-Z^_`a-z|~-]+/g, encodeURIComponent)
		.replace(/[()]/g, (s) => (s === '(' ? '%28' : '%29'));
}

function expiry(token) {
	const d = decode(token);
	return (d && d.payload.exp) || 0;
}

// The token cookies. A browser can send several with one name (set with another Domain or
// Path before a settings change) or for several users: take the token that expires last, and
// the refresh token of the last signed-in user.
function readTokens(ctx) {
	const last = ctx.c[BASE + '.LastAuthUser'];
	// Its value may leave characters as they are that are encoded in a cookie name
	const user = last && last.value.split('%').map(encodeName).join('%');
	const tokens = {};
	for (const name in ctx.c) {
		const m = /^(.+)\.(idToken|accessToken|refreshToken)$/.exec(
			name.slice(BASE.length + 1),
		);
		if (m && name.startsWith(BASE + '.'))
			(ctx.c[name].multiValue || [ctx.c[name]]).forEach((c) => {
				const old = tokens[m[2]];
				// Decodes only when there are several: it costs compute on every request
				if (
					!old ||
					(m[2] === C.use + 'Token'
						? expiry(c.value) > expiry(old)
						: m[1] === user)
				)
					tokens[m[2]] = c.value;
			});
	}
	log(20, 'Found tokens in cookie', { tokenNames: Object.keys(tokens) });
	return tokens;
}

// Set-Cookie attributes of a token cookie. C.cookie is [days, attributes]; the build
// resolves cookieSettingsOverrides to the same pair per cookie type.
function attributes(ctx, name, expired) {
	const s = C.overrides[name.slice(name.lastIndexOf('.') + 1)] || C.cookie;
	const domain = C.domain === null ? ctx.h : C.domain;
	return (
		s[1] +
		(domain && '; Domain=' + domain) +
		'; Max-Age=' +
		(expired ? 0 : Math.round(s[0] * 86400))
	);
}

// The cookies of one login attempt. __Host- keeps other subdomains from planting them.
function loginCookies(ctx, cookies, values) {
	for (const name in values)
		cookies['__Host-' + BASE + '.' + name] = {
			value: values[name],
			attributes:
				'Secure; HttpOnly; Path=/; SameSite=Lax; ' +
				(values[name] ? 'Max-Age=600' : 'Max-Age=0'),
		};
	return cookies;
}

function clearLogin(ctx, cookies) {
	const values = { nonce: '', pkce: '' };
	// @if csrf
	values.nonceHmac = '';
	// @end
	return loginCookies(ctx, cookies, values);
}

function clearTokens(ctx, suffix) {
	const out = {};
	for (const name in ctx.c)
		if (name.startsWith(BASE + '.') && name.endsWith(suffix))
			out[name] = { value: '', attributes: attributes(ctx, name, true) };
	return out;
}

function redirect(location, cookies) {
	return {
		statusCode: 302,
		headers: {
			location: { value: location },
			'cache-control': { value: 'no-store' },
		},
		cookies: cookies || {},
	};
}

// Error details are for the logs only.
function page(status, body) {
	return {
		statusCode: status,
		headers: { 'cache-control': { value: 'no-store' } },
		body: body,
	};
}

// The path the viewer asked for, with its query string.
function here(ctx) {
	const qs = ctx.r.rawQueryString();
	return ctx.r.uri + (qs ? '?' + qs : '');
}

// Only same-site paths: never an open redirect.
function site(ctx, path) {
	// eslint-disable-next-line no-control-regex
	const ok = /^\/(?![/\\])[^\x00-\x1f\x7f]*$/.test(path);
	return 'https://' + ctx.h + (ok ? path : '/');
}

// @if logout handleSignIn handleRefreshToken handleSignOut
// The redirect_uri parameter, a URL or a path of this host. Default: the home page.
function redirectParam(ctx) {
	const origin = 'https://' + ctx.h;
	let path;
	try {
		path = decodeURIComponent(ctx.q.redirect_uri.value);
	} catch (_e) {
		path = '/';
	}
	return site(ctx, path.startsWith(origin) ? path.slice(origin.length) : path);
}
// @end

function form(fields) {
	return Object.keys(fields)
		.map((name) => name + '=' + encodeURIComponent(fields[name]))
		.join('&');
}

// @if csrf
async function sign(nonce) {
	const secret = await cf.kvs().get('nonceSigningSecret');
	return require('crypto')
		.createHmac('sha256', secret)
		.update(nonce)
		.digest('base64url')
		.slice(0, 16);
}
// @end

// No valid session: 302 to the hosted UI. The nonce and the PKCE verifier are random, so
// this path makes no network call afterwards.
async function login(ctx, cookies) {
	const random = (n) =>
		b64url(require('webcrypto').getRandomValues(new Uint8Array(n)));
	const values = { nonce: ctx.n + 'T' + random(12), pkce: random(32) };
	// @if csrf
	values.nonceHmac = await sign(values.nonce);
	// @end
	log(20, 'Redirecting to Cognito');
	return redirect(
		'https://' +
			C.authDomain +
			'/oauth2/authorize?' +
			form({
				redirect_uri: 'https://' + ctx.h + C.callback,
				response_type: 'code',
				client_id: C.client,
				state: b64url(
					JSON.stringify({ nonce: values.nonce, redirect_uri: here(ctx) }),
				),
				code_challenge: require('crypto')
					.createHash('sha256')
					.update(values.pkce)
					.digest('base64url'),
				code_challenge_method: 'S256',
			}),
		loginCookies(ctx, cookies || {}, values),
	);
}

// @if handle handleParseAuth handleRefreshToken handleSignOut
// The one network call to Cognito. Resolves to the response, or null when Cognito cannot
// answer now.
async function cognito(path, fields) {
	fields.client_id = C.client;
	log(20, 'Calling Cognito', { path: path, grant: fields.grant_type });
	try {
		// @if secret
		const secret = await cf.kvs().get('userPoolAppSecret');
		const basic = Buffer.from(C.client + ':' + secret).toString('base64');
		// @end
		const res = await cf.fetch(path, {
			originId: C.cognitoOrigin,
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				// @if secret
				authorization: 'Basic ' + basic,
				// @end
			},
			body: form(fields),
			includeBody: true,
		});
		const text = await res.text();
		const body = text.charAt(0) === '{' ? JSON.parse(text) : {};
		if (!res.ok)
			log(50, 'Cognito refused the request', {
				path: path,
				status: res.status,
				oauthError: body.error,
			});
		// Throttling and server errors say nothing about the code or the token
		if (res.status === 429 || res.status > 499) return null;
		return { ok: res.ok, body: body };
	} catch (e) {
		log(50, 'Unable to reach Cognito', {
			path: path,
			err: String(e),
		});
		return null;
	}
}
// @end

// @if handle handleParseAuth handleRefreshToken
// Tokens Cognito just issued over this function's own call: set the cookies, 302 back.
// They are authentic (TLS to the token endpoint); the signature is still checked when the
// key is in KVS. With an unknown kid it cannot be (a second call), so the next request
// fetches the JWKS and verifies the cookie before any content is served.
async function signedIn(ctx, body, location) {
	const d = decode(C.use === 'id' ? body.id_token : body.access_token);
	let ok = false;
	if (d && claimsOk(d.payload)) ok = await signatureOk(ctx, d, false);
	if (ok === false) {
		log(50, 'Issued token does not verify');
		return page(502, 'Bad Gateway');
	}
	const user = d.payload['cognito:username'] || d.payload.username;
	const cookies = {};
	const set = (name, value) => {
		if (value)
			cookies[BASE + '.' + name] = {
				value: value,
				attributes: attributes(ctx, name),
			};
	};
	const prefix = encodeName(user) + '.';
	set(prefix + 'accessToken', body.access_token);
	set(prefix + 'idToken', body.id_token);
	set(prefix + 'refreshToken', body.refresh_token);
	set(
		prefix + 'tokenScopesString',
		encodeURIComponent(
			'phone email profile openid aws.cognito.signin.user.admin',
		),
	);
	set('LastAuthUser', encodeName(user));
	log(20, 'Setting cookies', {
		cookieNames: Object.keys(cookies),
	});
	return redirect(location, clearLogin(ctx, cookies));
}
// @end

// @if handle handleParseAuth
// Checks that this browser started the login that ends here. Returns the page to go back
// to, or throws.
async function checkState(ctx, get) {
	const state = json(ctx.q.state.value);
	const nonce = get('nonce');
	if (!nonce || state.nonce !== nonce) throw new Error('Nonce mismatch');
	// @if csrf
	const expected = await sign(nonce);
	const actual = get('nonceHmac');
	let diff = expected.length ^ actual.length;
	for (let i = 0; i < expected.length; i++)
		diff |= expected.charCodeAt(i) ^ actual.charCodeAt(i);
	if (diff) throw new Error('Nonce signature mismatch');
	const age = ctx.n - parseInt(nonce, 10);
	if (!(age >= -60 && age <= 86400)) throw new Error('Nonce is expired');
	// @end
	return state.redirect_uri;
}

async function handleParseAuth(ctx) {
	// A name sent twice is refused: a browser keeps one __Host- cookie per name.
	const get = (name) => {
		const c = ctx.c['__Host-' + BASE + '.' + name];
		return c && !c.multiValue ? c.value : '';
	};
	let back;
	try {
		back = await checkState(ctx, get);
		if (!ctx.q.code || !get('pkce')) throw new Error('No code or pkce cookie');
	} catch (e) {
		log(20, 'Not exchanging the code for tokens', { err: e.message });
		return page(400, 'Bad Request');
	}
	const res = await cognito('/oauth2/token', {
		grant_type: 'authorization_code',
		code: ctx.q.code.value,
		redirect_uri: 'https://' + ctx.h + C.callback,
		code_verifier: get('pkce'),
	});
	if (!res) return page(503, 'auth_unavailable');
	return res.ok
		? signedIn(ctx, res.body, site(ctx, back))
		: page(400, 'Bad Request');
}
// @end

// @if handle handleRefreshToken
async function refresh(ctx, tokens, location) {
	const res = await cognito('/oauth2/token', {
		grant_type: 'refresh_token',
		refresh_token: tokens.refreshToken,
	});
	if (!res) return page(503, 'auth_unavailable');
	// A refresh token Cognito rejects (expired, revoked): start over at the hosted UI.
	return res.ok
		? signedIn(ctx, res.body, location)
		: login(ctx, clearTokens(ctx, ''));
}
// @end

// @if logout handleSignOut
// Cookies are cleared even when the revocation fails, as in the Lambda@Edge version.
async function signOut(ctx, tokens) {
	log(30, 'Signing out');
	if (tokens.refreshToken)
		await cognito('/oauth2/revoke', { token: tokens.refreshToken });
	const location = C.logoutRedirect || redirectParam(ctx);
	return redirect(location, clearLogin(ctx, clearTokens(ctx, '')));
}
// @end

// @if handle handleSignIn
// Whether the token is valid. Throws when the JWKS is needed and unreachable.
async function check(ctx, token) {
	const d = decode(token);
	if (!d || !claimsOk(d.payload) || !(d.payload.exp > ctx.n)) return false;
	const ok = await signatureOk(ctx, d, true);
	if (ok)
		log(30, 'Token verified', {
			path: ctx.r.uri,
			username: d.payload['cognito:username'] || d.payload.username,
			sub: d.payload.sub,
		});
	else log(30, 'Token verification failed');
	return ok;
}
// @end

// @if handle
async function handle(ctx) {
	const uri = ctx.r.uri;
	if (C.callback && uri === C.callback) return handleParseAuth(ctx);
	const tokens = readTokens(ctx);
	// @if logout
	if (uri.startsWith(C.logoutUri)) return signOut(ctx, tokens);
	// @end
	const ok = await check(ctx, tokens[C.use + 'Token']);
	if (ok) return ctx.r;
	const code = !C.callback && ctx.q.state && (ctx.q.code || ctx.q.error);
	// The JWKS took the call: drop the bad token and come back for the next one.
	if (ctx.spent && (tokens.refreshToken || code))
		return redirect(site(ctx, here(ctx)), clearTokens(ctx, C.use + 'Token'));
	// Before the refresh: a refresh token that Cognito rejects must not cost a new login.
	if (code) return handleParseAuth(ctx);
	return tokens.refreshToken
		? refresh(ctx, tokens, site(ctx, here(ctx)))
		: login(ctx);
}
// @end

// @if handleSignIn
async function handleSignIn(ctx) {
	const tokens = readTokens(ctx);
	const ok = await check(ctx, tokens[C.use + 'Token']);
	return ok ? redirect(redirectParam(ctx)) : login(ctx);
}
// @end

// @if handleRefreshToken
// The refresh token is what authorizes this, and Cognito checks it: the id token may be
// expired.
async function handleRefreshToken(ctx) {
	const tokens = readTokens(ctx);
	return tokens.refreshToken
		? refresh(ctx, tokens, redirectParam(ctx))
		: login(ctx);
}
// @end

// @if handleSignOut
async function handleSignOut(ctx) {
	return signOut(ctx, readTokens(ctx));
}
// @end

// Called by CloudFront.
async function handler(event) {
	const r = event.request;
	log(20, 'Handling event', {
		path: r.uri,
		cookieNames: Object.keys(r.cookies),
	});
	const ctx = {
		r: r,
		q: r.querystring,
		h: r.headers.host.value,
		c: r.cookies,
		n: Math.floor(Date.now() / 1000),
	};
	try {
		const result = await __HANDLER__(ctx);
		return result;
	} catch (e) {
		// The JWKS, or the KeyValueStore: fail closed.
		log(50, 'Unable to check the request', {
			err: String(e),
		});
		return page(503, 'keys_unavailable');
	}
}
