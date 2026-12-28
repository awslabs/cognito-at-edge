/* eslint-disable @typescript-eslint/no-require-imports */
'use strict';

// Generates the CloudFront Functions code from viewer-request.js and the settings of the
// Lambda@Edge Authenticator, plus the IDs of the origins the function calls.
//   node cloudfront-functions/build.js settings.json [handler] > function.js
//   node cloudfront-functions/build.js settings.json --kvs     > kvs.json
// The output is one file for runtime cloudfront-js-2.0, with only the code that the handler
// and the settings need, to stay under the 10 KB function size limit.

const fs = require('fs');
const path = require('path');

const MAX_FUNCTION_BYTES = 10240;
const TEMPLATE = path.join(__dirname, 'viewer-request.js');

const HANDLERS = [
	'handle',
	'handleSignIn',
	'handleParseAuth',
	'handleRefreshToken',
	'handleSignOut',
];

// pino's level numbers
const LOG_LEVELS = {
	trace: 10,
	debug: 20,
	info: 30,
	warn: 40,
	error: 50,
	fatal: 60,
	silent: Infinity,
};

// A setting is a [check, description] pair, or an object of settings.
const isString = (value) => typeof value === 'string';
// Values that end up in a Set-Cookie header
const isCookieAttribute = (value) =>
	isString(value) && /^[!-:<-~]*$/.test(value);
const oneOf = (...values) => [(v) => values.includes(v), values.join(' || ')];
const STRING = [isString, 'a string'];
const NON_EMPTY = [(v) => isString(v) && v !== '', 'a non-empty string'];
const BOOLEAN = [(v) => typeof v === 'boolean', 'a boolean'];
const DAYS = [(v) => typeof v === 'number' && v > 0, 'a positive number'];
const COOKIE_PATH = [
	(v) => isCookieAttribute(v) && v.startsWith('/'),
	'a path starting with "/"',
];
const SAME_SITE = oneOf('Strict', 'Lax', 'None');
const COOKIE = {
	expirationDays: DAYS,
	path: COOKIE_PATH,
	httpOnly: BOOLEAN,
	sameSite: SAME_SITE,
};

// Every parameter the build accepts. The first group is AuthenticatorParams (src/index.ts),
// same names and types; the second has no Lambda@Edge counterpart. A parameter that is not
// listed fails the build.
const PARAMS = {
	region: NON_EMPTY,
	userPoolId: NON_EMPTY,
	userPoolAppId: NON_EMPTY,
	userPoolAppSecret: NON_EMPTY,
	userPoolDomain: [
		(v) => NON_EMPTY[0](v) && !v.includes('/'),
		'a host name, without "https://"',
	],
	cookieExpirationDays: DAYS,
	disableCookieDomain: BOOLEAN,
	httpOnly: BOOLEAN,
	sameSite: SAME_SITE,
	logLevel: oneOf(...Object.keys(LOG_LEVELS)),
	cookiePath: COOKIE_PATH,
	cookieDomain: [isCookieAttribute, 'a string without spaces or ";"'],
	cookieSettingsOverrides: {
		idToken: COOKIE,
		accessToken: COOKIE,
		refreshToken: COOKIE,
	},
	logoutConfiguration: {
		logoutUri: [
			(v) => isString(v) && /^\/\w+/.test(v),
			'a valid non-empty string starting with "/"',
		],
		logoutRedirectUri: STRING,
	},
	parseAuthPath: STRING,
	csrfProtection: { nonceSigningSecret: NON_EMPTY },

	// CloudFront Functions only
	cognitoOriginId: NON_EMPTY,
	jwksOriginId: NON_EMPTY,
	tokenUse: oneOf('id', 'access'),
};
const REQUIRED = [
	'region',
	'userPoolId',
	'userPoolAppId',
	'userPoolDomain',
	'cognitoOriginId',
	'jwksOriginId',
	'logoutConfiguration.logoutUri',
	'csrfProtection.nonceSigningSecret',
];

function fail(message) {
	throw new Error(message);
}

/** Checks a value against its settings in PARAMS, unknown and missing names included. */
function check(value, rule, name) {
	if (Array.isArray(rule)) {
		if (!rule[0](value)) fail(`Expected ${name} to be ${rule[1]}`);
		return;
	}
	if (typeof value !== 'object' || value === null || Array.isArray(value))
		fail(`Expected ${name} to be an object`);
	Object.keys({ ...rule, ...value }).forEach((key) => {
		const full = `${name}.${key}`;
		if (!Object.hasOwn(rule, key))
			fail(`${full} is not a setting of cognito-at-edge`);
		if (value[key] !== undefined || REQUIRED.includes(full.slice(7)))
			check(value[key], rule[key], full);
	});
}

function cookieAttributes({ path: cookiePath, httpOnly, sameSite }) {
	return [
		'Secure',
		`Path=${cookiePath}`,
		...(httpOnly ? ['HttpOnly'] : []),
		...(sameSite ? [`SameSite=${sameSite}`] : []),
	].join('; ');
}

// The settings as the function reads them. Never holds a secret: anyone who can read the
// function's code could read it.
function functionConfig(params) {
	const cookie = {
		expirationDays: params.cookieExpirationDays || 365,
		path: params.cookiePath || '/',
		httpOnly: params.httpOnly,
		sameSite: params.sameSite,
	};
	const toPair = (settings) => [
		settings.expirationDays,
		cookieAttributes(settings),
	];
	const defined = (settings) =>
		Object.fromEntries(
			Object.entries(settings || {}).filter(([, value]) => value !== undefined),
		);
	const overrides = Object.entries(params.cookieSettingsOverrides || {}).map(
		([type, settings]) => [type, toPair({ ...cookie, ...defined(settings) })],
	);
	const parseAuthPath = (params.parseAuthPath || '').replace(/^\//, '');
	const logout = params.logoutConfiguration || {};
	return {
		issuer: `https://cognito-idp.${params.region}.amazonaws.com/${params.userPoolId}`,
		pool: params.userPoolId,
		client: params.userPoolAppId,
		authDomain: params.userPoolDomain,
		cognitoOrigin: params.cognitoOriginId,
		jwksOrigin: params.jwksOriginId,
		use: params.tokenUse || 'id',
		callback: parseAuthPath && `/${parseAuthPath}`,
		logoutUri: logout.logoutUri,
		logoutRedirect: logout.logoutRedirectUri,
		cookie: toPair(cookie),
		overrides: Object.fromEntries(overrides),
		// null: the host of the request, as in the Lambda@Edge version
		domain: params.disableCookieDomain ? '' : params.cookieDomain || null,
	};
}

/** The names that are on in the template's "@if" lines. */
function features(params, handler) {
	const logout = params.logoutConfiguration;
	return Object.entries({
		[handler]: true,
		log: LOG_LEVELS[params.logLevel || 'silent'] < Infinity,
		csrf: params.csrfProtection,
		secret: params.userPoolAppSecret,
		logout: handler === 'handle' && logout,
	})
		.filter(([, on]) => on)
		.map(([name]) => name);
}

/** Keeps the "@if" sections whose names are on. */
function selectSections(lines, on) {
	const stack = [];
	const out = lines.filter((line) => {
		const start = /^\s*\/\/ @if (.+)$/.exec(line);
		if (start) stack.push(start[1].split(' ').some((n) => on.includes(n)));
		else if (!/^\s*\/\/ @end$/.test(line)) return stack.every(Boolean);
		else if (!stack.length) fail('The function template has an extra "@end"');
		else stack.pop();
		return false;
	});
	if (stack.length) fail('The function template has an "@if" without "@end"');
	return out;
}

// A whole log() statement, up to the ");" that ends a line.
const LOG = /\blog\(\s*(\d+),[^]*?\);$/gm;

// A string or a regular expression, kept as it is, or a trailing comma, or whitespace
// around punctuation. The
// template has no template literals and no divisions, and Prettier ends every statement with
// a semicolon, so a line break next to punctuation is never significant.
const MINIFY =
	/('(?:\\.|[^'\\])*'|\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n])+\/)|\s*,\s*(?=[)}\]])|\s*([=+\-*<>!?:;,|&^(){}[\]])\s*/g;

function minify(lines) {
	return lines
		.map((line) => line.trim())
		.filter(
			(line) => line && !line.startsWith('//') && !/^\/\*.*\*\/$/.test(line),
		)
		.join('\n')
		.replace(
			MINIFY,
			(_match, literal, punctuation) => literal || punctuation || '',
		);
}

/**
 * The code of one CloudFront Function (cloudfront-js-2.0, viewer request).
 * @param {object} params the Authenticator's parameters, plus cognitoOriginId and jwksOriginId
 * @param {string} [handler] the Authenticator method the function runs, 'handle' by default
 * @returns {string} CloudFront Functions code
 */
function buildFunction(params, handler = 'handle') {
	check(params, PARAMS, 'params');
	if (!HANDLERS.includes(handler))
		fail(`Expected handler to be ${HANDLERS.join(' || ')}`);
	const config = functionConfig(params);
	if (handler === 'handleParseAuth' && !config.callback)
		fail('parseAuthPath is not set');
	if (
		config.logoutUri &&
		(config.logoutRedirect || '').startsWith(config.logoutUri)
	)
		fail('logoutRedirectUri starts with logoutUri: logout would never end');
	const template = fs.readFileSync(TEMPLATE, 'utf8').split('\n');
	const minLevel = LOG_LEVELS[params.logLevel || 'silent'];
	const source = selectSections(template, features(params, handler))
		.join('\n')
		// An empty statement, because the log may be the body of an if or else
		.replace(LOG, (log, level) => (level >= minLevel ? log : ';'));
	const code = minify(source.split('\n'))
		// Functions as replacements: "$&" in a setting is not a pattern
		.replace('__HANDLER__', () => handler)
		.replace('__CONFIG__', () => JSON.stringify(config));
	const size = Buffer.byteLength(code);
	if (size > MAX_FUNCTION_BYTES)
		fail(
			`Function code is ${size} bytes, over the ${MAX_FUNCTION_BYTES} byte limit`,
		);
	return code;
}

/**
 * The secrets the function reads from its KeyValueStore, which are never in its code: write
 * them to the store before you publish the function.
 * @param {object} params the same object as for buildFunction
 * @returns {Record<string, string>} values by key
 */
function keyValueStoreEntries(params) {
	check(params, PARAMS, 'params');
	return {
		...(params.csrfProtection && {
			nonceSigningSecret: params.csrfProtection.nonceSigningSecret,
		}),
		...(params.userPoolAppSecret && {
			userPoolAppSecret: params.userPoolAppSecret,
		}),
	};
}

module.exports = {
	buildFunction,
	keyValueStoreEntries,
	HANDLERS,
	MAX_FUNCTION_BYTES,
};

if (require.main === module) {
	const [file, output] = process.argv.slice(2);
	if (!file) {
		process.stderr.write(
			`usage: node cloudfront-functions/build.js settings.json [${HANDLERS.join('|')}|--kvs]\n`,
		);
		process.exit(2);
	}
	try {
		const params = JSON.parse(fs.readFileSync(file, 'utf8'));
		process.stdout.write(
			(output === '--kvs'
				? JSON.stringify(keyValueStoreEntries(params))
				: buildFunction(params, output)) + '\n',
		);
	} catch (error) {
		process.stderr.write(`${error.message}\n`);
		process.exit(1);
	}
}
