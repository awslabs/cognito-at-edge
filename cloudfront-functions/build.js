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

const TOKEN_COOKIES = ['idToken', 'accessToken', 'refreshToken'];
const SAME_SITE_VALUES = ['Strict', 'Lax', 'None'];

const isObject = (value) =>
	typeof value === 'object' && value !== null && !Array.isArray(value);
const isString = (value) => typeof value === 'string';
const isBoolean = (value) => typeof value === 'boolean';
const isDays = (value) => typeof value === 'number' && value > 0;
// Values that end up in a Set-Cookie header
const isCookieAttribute = (value) =>
	isString(value) && /^[!-:<-~]*$/.test(value);
const isPath = (value) => isCookieAttribute(value) && value.startsWith('/');

function fail(message) {
	throw new Error(message);
}

function check(value, name, accepts, expected) {
	if (value !== undefined && !accepts(value))
		fail(`Expected params.${name} to be ${expected}`);
}

function checkKeys(value, name, known) {
	check(value, name, isObject, 'an object');
	Object.keys(value || {}).forEach((key) => {
		if (!known.includes(key))
			fail(`params.${name}.${key} is not a setting of cognito-at-edge`);
	});
}

function checkSameSite(value, name) {
	check(
		value,
		name,
		(v) => SAME_SITE_VALUES.includes(v),
		'a Strict || Lax || None',
	);
}

// Every parameter the build accepts, each with its check. The first group is
// AuthenticatorParams (src/index.ts), same names and types; the second has no Lambda@Edge
// counterpart. A parameter that is not listed fails the build, and so does one that a
// CloudFront Function cannot support.
const PARAMS = {
	region: (v) => check(v, 'region', isString, 'a string'),
	userPoolId: (v) => check(v, 'userPoolId', isString, 'a string'),
	userPoolAppId: (v) => check(v, 'userPoolAppId', isString, 'a string'),
	userPoolAppSecret: (v) => {
		if (v !== undefined)
			fail(
				'params.userPoolAppSecret is not supported by the CloudFront Functions version: ' +
					'a CloudFront Function has no safe place for a client secret. Use an app client ' +
					'without a secret (PKCE is always on), or the Lambda@Edge version. ' +
					'See cloudfront-functions/README.md',
			);
	},
	userPoolDomain: (v) => check(v, 'userPoolDomain', isString, 'a string'),
	cookieExpirationDays: (v) =>
		check(v, 'cookieExpirationDays', isDays, 'a positive number'),
	disableCookieDomain: (v) =>
		check(v, 'disableCookieDomain', isBoolean, 'boolean'),
	httpOnly: (v) => check(v, 'httpOnly', isBoolean, 'a boolean'),
	sameSite: (v) => checkSameSite(v, 'sameSite'),
	logLevel: (v) =>
		check(
			v,
			'logLevel',
			(level) => Object.keys(LOG_LEVELS).includes(level),
			Object.keys(LOG_LEVELS).join(' || '),
		),
	cookiePath: (v) => check(v, 'cookiePath', isPath, 'a path starting with "/"'),
	cookieDomain: (v) =>
		check(
			v,
			'cookieDomain',
			isCookieAttribute,
			'a string without spaces or ";"',
		),
	cookieSettingsOverrides: (v) => {
		checkKeys(v, 'cookieSettingsOverrides', TOKEN_COOKIES);
		Object.entries(v || {}).forEach(([type, settings]) => {
			const name = `cookieSettingsOverrides.${type}`;
			checkKeys(settings, name, [
				'expirationDays',
				'path',
				'httpOnly',
				'sameSite',
			]);
			const {
				expirationDays,
				path: cookiePath,
				httpOnly,
				sameSite,
			} = settings || {};
			check(
				expirationDays,
				`${name}.expirationDays`,
				isDays,
				'a positive number',
			);
			check(cookiePath, `${name}.path`, isPath, 'a path starting with "/"');
			check(httpOnly, `${name}.httpOnly`, isBoolean, 'a boolean');
			checkSameSite(sameSite, `${name}.sameSite`);
		});
	},
	logoutConfiguration: (v) => {
		checkKeys(v, 'logoutConfiguration', ['logoutUri', 'logoutRedirectUri']);
		if (!v) return;
		if (!isString(v.logoutUri) || !/^\/\w+/.test(v.logoutUri))
			fail(
				'Expected params.logoutConfiguration.logoutUri to be a valid non-empty string starting with "/"',
			);
		check(
			v.logoutRedirectUri,
			'logoutConfiguration.logoutRedirectUri',
			isString,
			'a string',
		);
	},
	parseAuthPath: (v) => check(v, 'parseAuthPath', isString, 'a string'),
	csrfProtection: (v) => {
		checkKeys(v, 'csrfProtection', ['nonceSigningSecret']);
		if (v && (!isString(v.nonceSigningSecret) || !v.nonceSigningSecret))
			fail(
				'Expected params.csrfProtection.nonceSigningSecret to be a non-empty string',
			);
	},

	// CloudFront Functions only
	cognitoOriginId: (v) => check(v, 'cognitoOriginId', isString, 'a string'),
	jwksOriginId: (v) => check(v, 'jwksOriginId', isString, 'a string'),
	tokenUse: (v) =>
		check(
			v,
			'tokenUse',
			(use) => ['id', 'access'].includes(use),
			'id || access',
		),
	cognitoLogout: (v) => check(v, 'cognitoLogout', isBoolean, 'a boolean'),
};
const REQUIRED = [
	'region',
	'userPoolId',
	'userPoolAppId',
	'userPoolDomain',
	'cognitoOriginId',
];

function validate(params) {
	if (!isObject(params)) fail('Expected params to be an object');
	Object.keys(params).forEach((name) => {
		if (!Object.keys(PARAMS).includes(name))
			fail(`params.${name} is not a setting of cognito-at-edge`);
		PARAMS[name](params[name]);
	});
	REQUIRED.forEach((name) => {
		if (!params[name]) fail(`Expected params.${name} to be a string`);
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
		overrides: overrides.length ? Object.fromEntries(overrides) : undefined,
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
		jwks: params.jwksOriginId,
		csrf: params.csrfProtection,
		overrides: params.cookieSettingsOverrides,
		logout: handler === 'handle' && logout,
		logoutParam:
			(handler === 'handleSignOut' || (handler === 'handle' && logout)) &&
			!(logout && logout.logoutRedirectUri),
		cognitoLogout: params.cognitoLogout,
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
		else if (/^\s*\/\/ @end$/.test(line)) stack.pop();
		else return stack.every(Boolean);
		return false;
	});
	if (stack.length) fail('The function template has an "@if" without "@end"');
	return out;
}

/**
 * Removes the log() statements below logLevel, a whole statement at a time: from the line
 * that starts with "log(" to the one that closes it at the same indentation.
 */
function selectLogs(lines, minLevel) {
	const out = [];
	let end = null;
	lines.forEach((line) => {
		if (end !== null) {
			if (line === end) end = null;
			return;
		}
		const call = /^(\s*(?:else )?)log\((\d+),/.exec(line);
		if (!call || Number(call[2]) >= minLevel) out.push(line);
		else {
			if (!line.endsWith(');')) end = /^\s*/.exec(line)[0] + '});';
			// "if (ok) log(...); else log(...);" keeps valid syntax without its bodies
			if (/^\s*(if|else)\b.*\)?$/.test(out[out.length - 1] || ''))
				out.push(';');
		}
	});
	return out;
}

// Syntax that cloudfront-js-2.0 accepts when the function is published but rejects at run time
// (every request is then a 503), or rejects at publish time.
const UNSUPPORTED_SYNTAX = [
	{ name: 'for...of', pattern: /\bfor\s*\([^)]*\sof\s/ },
	{ name: 'optional chaining (?.)', pattern: /\?\.[A-Za-z_$[(]/ },
	{ name: 'spread (...)', pattern: /\.\.\.[A-Za-z_$[{(]/ },
	{ name: 'await inside call arguments', pattern: /[(,]\s*await\s/ },
];

function assertSupported(code) {
	UNSUPPORTED_SYNTAX.forEach(({ name, pattern }) => {
		if (pattern.test(code))
			fail(`Function code uses ${name}, which cloudfront-js-2.0 rejects`);
	});
}

// A string or a regular expression, kept as it is, or whitespace around punctuation. The
// template has no template literals and no divisions, and Prettier ends every statement with
// a semicolon, so a line break next to punctuation is never significant.
const MINIFY =
	/('(?:\\.|[^'\\])*'|\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n])+\/)|\s*([=+\-*<>!?:;,|&^(){}[\]])\s*/g;

function minify(lines) {
	return lines
		.map((line) => line.trim())
		.filter(
			(line) => line && !line.startsWith('//') && !/^\/\*.*\*\/$/.test(line),
		)
		.join('\n')
		.replace(MINIFY, (_match, literal, punctuation) => literal || punctuation)
		.replace(/,([)}\]])/g, '$1');
}

/**
 * The code of one CloudFront Function (cloudfront-js-2.0, viewer request).
 * @param {object} params the Authenticator's parameters, plus cognitoOriginId and jwksOriginId
 * @param {string} [handler] the Authenticator method the function runs, 'handle' by default
 * @returns {string} CloudFront Functions code
 */
function buildFunction(params, handler = 'handle') {
	validate(params);
	if (!HANDLERS.includes(handler))
		fail(`Expected handler to be ${HANDLERS.join(' || ')}`);
	const config = functionConfig(params);
	if (handler === 'handleParseAuth' && !config.callback)
		fail('parseAuthPath is not set');
	const template = fs.readFileSync(TEMPLATE, 'utf8').split('\n');
	const code = minify(
		selectLogs(
			selectSections(template, features(params, handler)),
			LOG_LEVELS[params.logLevel || 'silent'],
		),
	)
		// Functions as replacements: "$&" in a setting is not a pattern
		.replace('__HANDLER__', () => handler)
		.replace('__CONFIG__', () => JSON.stringify(config));
	assertSupported(code);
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
	validate(params);
	return params.csrfProtection
		? { nonceSigningSecret: params.csrfProtection.nonceSigningSecret }
		: {};
}

module.exports = {
	buildFunction,
	keyValueStoreEntries,
	assertSupported,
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
