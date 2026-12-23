import {
	createHash,
	createHmac,
	generateKeyPairSync,
	sign,
	webcrypto,
} from 'crypto';
import type { KeyObject } from 'crypto';
import { createContext, runInContext } from 'vm';
import type { AuthenticatorParams } from '../../src';

type Settings = Record<string, unknown>;
interface BuildModule {
	HANDLERS: string[];
	buildFunction: (settings: Settings, handler?: string) => string;
	keyValueStoreEntries: (settings: Settings) => Record<string, string>;
	MAX_FUNCTION_BYTES: number;
}
interface Value {
	value: string;
	attributes?: string;
	multiValue?: { value: string }[];
}
interface CffRequest {
	method: string;
	uri: string;
	querystring: Record<string, Value>;
	headers: Record<string, Value>;
	cookies: Record<string, Value>;
	rawQueryString: () => string | undefined;
}
interface CffResponse {
	statusCode: number;
	headers: Record<string, Value>;
	cookies?: Record<string, Value>;
	body?: string;
}
type CffResult = CffRequest | CffResponse;
interface FetchOptions {
	originId: string;
	method: string;
	headers: Record<string, string>;
	body: string;
	includeBody: boolean;
}
interface FetchAnswer {
	status: number;
	body: unknown;
}
type FetchFake = (path: string, options: FetchOptions) => FetchAnswer;

const { HANDLERS, buildFunction, keyValueStoreEntries, MAX_FUNCTION_BYTES } =
	jest.requireActual<BuildModule>('../../cloudfront-functions/build.js');

const REGION = 'us-east-1';
const POOL_ID = 'us-east-1_AbCdEfGhI';
const CLIENT_ID = '1234567890abcdefghijklmnop';
const DOMAIN = 'example-prefix.auth.us-east-1.amazoncognito.com';
const HOST = 'd111111abcdef8.cloudfront.net';
const ISSUER = `https://cognito-idp.${REGION}.amazonaws.com/${POOL_ID}`;
const BASE = `CognitoIdentityServiceProvider.${CLIENT_ID}`;
const LOGIN = `__Host-${BASE}`;
const SECRET = 'nonce-signing-secret-of-the-tests';
const KID = 'test-kid';
const SETTINGS: Settings = {
	region: REGION,
	userPoolId: POOL_ID,
	userPoolAppId: CLIENT_ID,
	userPoolDomain: DOMAIN,
	cognitoOriginId: 'cognito',
	jwksOriginId: 'cognito-idp',
	parseAuthPath: '/parseauth',
	logoutConfiguration: { logoutUri: '/logout', logoutRedirectUri: '/' },
	httpOnly: true,
	sameSite: 'Lax',
};

const CSRF_SETTINGS: Settings = {
	...SETTINGS,
	csrfProtection: { nonceSigningSecret: SECRET },
};
const JWKS_PATH = `/${POOL_ID}/.well-known/jwks.json`;

const poolKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const otherKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const poolJwk = poolKey.publicKey.export({ format: 'jwk' });

function now() {
	return Math.floor(Date.now() / 1000);
}

function b64url(value: string) {
	return Buffer.from(value).toString('base64url');
}

function jwt(
	claims: Record<string, unknown>,
	options: { key?: KeyObject; kid?: string; alg?: string } = {},
) {
	const header = b64url(
		JSON.stringify({ alg: options.alg || 'RS256', kid: options.kid || KID }),
	);
	const payload = b64url(JSON.stringify(claims));
	const signature = sign(
		'sha256',
		Buffer.from(`${header}.${payload}`),
		options.key || poolKey.privateKey,
	).toString('base64url');
	return `${header}.${payload}.${signature}`;
}

function idToken(claims: Record<string, unknown> = {}, options = {}) {
	return jwt(
		{
			iss: ISSUER,
			aud: CLIENT_ID,
			token_use: 'id',
			'cognito:username': 'alice',
			exp: now() + 300,
			...claims,
		},
		options,
	);
}

function accessToken(claims: Record<string, unknown> = {}) {
	return jwt({
		iss: ISSUER,
		client_id: CLIENT_ID,
		token_use: 'access',
		username: 'alice',
		exp: now() + 300,
		...claims,
	});
}

function request(
	uri: string,
	cookies: Record<string, string> = {},
	query: Record<string, string> = {},
): CffRequest {
	const toValues = (map: Record<string, string>) =>
		Object.fromEntries(
			Object.entries(map).map(([name, value]) => [name, { value }]),
		);
	return {
		method: 'GET',
		uri,
		querystring: toValues(query),
		headers: { host: { value: HOST } },
		cookies: toValues(cookies),
		rawQueryString: () => new URLSearchParams(query).toString() || undefined,
	};
}

function userCookies(tokens: {
	id?: string;
	access?: string;
	refresh?: string;
}) {
	const cookies: Record<string, string> = {
		[`${BASE}.LastAuthUser`]: 'alice',
	};
	if (tokens.id) cookies[`${BASE}.alice.idToken`] = tokens.id;
	if (tokens.access) cookies[`${BASE}.alice.accessToken`] = tokens.access;
	if (tokens.refresh) cookies[`${BASE}.alice.refreshToken`] = tokens.refresh;
	return cookies;
}

function asText(body: unknown) {
	return typeof body === 'string' ? body : JSON.stringify(body);
}

/**
 * Runs the generated function like CloudFront does: one network call per invocation, and
 * the call throws once WebCrypto generated random values. Verifying a signature first is
 * fine (both observed on the live runtime).
 */
function runtime(settings: Settings = SETTINGS, handlerName = 'handle') {
	const code = buildFunction(settings, handlerName).replace(
		"import cf from 'cloudfront';",
		'',
	);
	const calls: {
		path: string;
		options: FetchOptions;
		form: URLSearchParams;
	}[] = [];
	const kvs: Record<string, string> = {
		[`jwk.${KID}`]: JSON.stringify({ n: poolJwk.n, e: poolJwk.e }),
	};
	Object.assign(kvs, keyValueStoreEntries(settings));
	const logs: Record<string, unknown>[] = [];
	let randomUsed = false;
	let answer: FetchFake = () => ({ status: 500, body: {} });
	const cf = {
		kvs: () => ({
			get: (key: string) =>
				key in kvs
					? Promise.resolve(kvs[key])
					: Promise.reject(new Error('KeyNotFound')),
		}),
		fetch: (path: string, options: FetchOptions) => {
			if (calls.length > 0) throw new Error('second network call');
			if (randomUsed) throw new Error('network call after random values');
			calls.push({ path, options, form: new URLSearchParams(options.body) });
			const { status, body } = answer(path, options);
			return Promise.resolve({
				ok: status >= 200 && status < 300,
				status,
				text: () => Promise.resolve(asText(body)),
				json: () =>
					new Promise((resolve) => {
						resolve(JSON.parse(asText(body)));
					}),
			});
		},
	};
	const fakeRequire = (name: string): unknown => {
		if (name === 'crypto') return { createHash, createHmac };
		if (name === 'webcrypto') {
			return {
				subtle: webcrypto.subtle,
				getRandomValues: (array: Uint8Array<ArrayBuffer>) => {
					randomUsed = true;
					return webcrypto.getRandomValues(array);
				},
			};
		}
		throw new Error(`module ${name} is not available`);
	};
	const context = createContext({
		cf,
		require: fakeRequire,
		Buffer,
		Uint8Array,
		console: {
			log: (line: string) => {
				logs.push(JSON.parse(line) as Record<string, unknown>);
			},
		},
	});
	const handler = runInContext(`${code}\nhandler;`, context) as (event: {
		request: CffRequest;
	}) => Promise<CffResult>;
	return {
		calls,
		kvs,
		logs,
		answer: (fake: FetchFake) => {
			answer = fake;
		},
		fail: (name: string) => {
			answer = () => {
				const error = new Error('The request could not be completed');
				error.name = name;
				throw error;
			};
		},
		handle: (req: CffRequest) => handler({ request: req }),
	};
}

function asResponse(result: CffResult): CffResponse {
	if (!('statusCode' in result)) throw new Error('expected a response');
	return result;
}

function location(result: CffResult) {
	return new URL(asResponse(result).headers.location.value);
}

function hmac(nonce: string, secret = SECRET) {
	return createHmac('sha256', secret)
		.update(nonce)
		.digest('base64url')
		.slice(0, 16);
}

/** The cookies and the query string of a callback, as the login redirect set them. */
function attempt(
	options: {
		nonce?: string;
		back?: string;
		hmac?: string;
		state?: string;
	} = {},
) {
	const nonce = options.nonce ?? `${now()}Tabc`;
	return {
		cookies: {
			[`${LOGIN}.nonce`]: nonce,
			[`${LOGIN}.pkce`]: 'verifier',
			[`${LOGIN}.nonceHmac`]: options.hmac ?? hmac(nonce),
		} as Record<string, string>,
		query: {
			code: 'the-code',
			state:
				options.state ??
				b64url(JSON.stringify({ nonce, redirect_uri: options.back ?? '/' })),
		} as Record<string, string>,
	};
}

function issued(claims: Record<string, unknown> = {}, options = {}) {
	return {
		id_token: idToken(claims, options),
		access_token: accessToken(),
		refresh_token: 'new-refresh',
	};
}

function attributesOf(result: CffResult, name: string) {
	return asResponse(result).cookies?.[name]?.attributes ?? '';
}

describe('cloudfront functions build', () => {
	const EVERYTHING: Settings = {
		userPoolAppSecret: 'client-secret',
		...CSRF_SETTINGS,
		logLevel: 'trace',
		cookieDomain: 'a-long-subdomain.example-domain.com',
		cookieSettingsOverrides: Object.fromEntries(
			['idToken', 'accessToken', 'refreshToken'].map((type) => [
				type,
				{
					expirationDays: 30,
					path: '/some/path',
					httpOnly: true,
					sameSite: 'Strict',
				},
			]),
		),
	};

	test.each(HANDLERS)(
		'%s stays under the size limit with every setting on',
		(handler) => {
			expect(
				Buffer.byteLength(buildFunction(EVERYTHING, handler)),
			).toBeLessThan(MAX_FUNCTION_BYTES);
		},
	);

	/**
	 * Every parameter of the Lambda@Edge Authenticator. The type makes this
	 * file fail to compile when src/index.ts gains one, so that the build
	 * cannot fall behind silently.
	 */
	const PARAMS: Record<keyof AuthenticatorParams, unknown> = {
		region: REGION,
		userPoolId: POOL_ID,
		userPoolAppId: CLIENT_ID,
		userPoolAppSecret: 'secret',
		userPoolDomain: DOMAIN,
		cookieExpirationDays: 7,
		disableCookieDomain: true,
		httpOnly: true,
		sameSite: 'Lax',
		logLevel: 'debug',
		cookiePath: '/app',
		cookieDomain: 'example.com',
		cookieSettingsOverrides: { idToken: { expirationDays: 1 } },
		logoutConfiguration: { logoutUri: '/bye', logoutRedirectUri: '/home' },
		parseAuthPath: '/cb',
		csrfProtection: { nonceSigningSecret: SECRET },
	};
	const MINIMAL: Settings = {
		region: REGION,
		userPoolId: POOL_ID,
		userPoolAppId: CLIENT_ID,
		userPoolDomain: DOMAIN,
		cognitoOriginId: 'cognito',
		jwksOriginId: 'cognito-idp',
	};

	test.each(Object.entries(PARAMS).filter(([name]) => !(name in MINIMAL)))(
		'the Authenticator parameter %s changes the function',
		(name, value) => {
			const build = () => buildFunction({ ...MINIMAL, [name]: value });
			let outcome: string;
			try {
				outcome = build() === buildFunction(MINIMAL) ? 'ignored' : 'applied';
			} catch (error) {
				outcome = (error as Error).message;
			}

			expect(outcome).toBe('applied');
		},
	);

	test.each([
		[{ region: '' }, 'Expected params.region to be a non-empty string'],
		[{ region: 1 }, 'Expected params.region to be a non-empty string'],
		[{ cookieExpirationDays: '1' }, 'params.cookieExpirationDays'],
		[{ disableCookieDomain: 'yes' }, 'params.disableCookieDomain'],
		[{ httpOnly: 'yes' }, 'params.httpOnly'],
		[{ sameSite: 'lax' }, 'params.sameSite to be Strict || Lax || None'],
		[{ logLevel: 'verbose' }, 'params.logLevel'],
		[{ cookiePath: '/; Domain=x' }, 'params.cookiePath'],
		[{ cookieDomain: 'a; b' }, 'params.cookieDomain'],
		[{ tokenUse: 'refresh' }, 'params.tokenUse to be id || access'],
		[{ logoutConfiguration: { logoutUri: '/' } }, 'logoutUri'],
		[{ csrfProtection: {} }, 'csrfProtection.nonceSigningSecret'],
		[{ csrfProtection: true }, 'params.csrfProtection to be an object'],
		[{ cookieSettingsOverrides: { idTokn: {} } }, 'overrides.idTokn is not'],
		[
			{ cookieSettingsOverrides: { idToken: { domain: 'x' } } },
			'idToken.domain is not a setting',
		],
		[
			{ cookieSettingsOverrides: { idToken: { sameSite: 'x' } } },
			'idToken.sameSite',
		],
		[{ logoutPath: '/logout' }, 'params.logoutPath is not a setting'],
		[{ userPoolDomain: 'https://a.example' }, 'params.userPoolDomain'],
		[
			{
				logoutConfiguration: { logoutUri: '/out', logoutRedirectUri: '/out2' },
			},
			'logout would never end',
		],
	])('rejects %j', (override, message) => {
		expect(() => buildFunction({ ...SETTINGS, ...override })).toThrow(
			new RegExp(message.replace(/[|.]/g, '\\$&'), 'i'),
		);
	});

	test('keeps strings that look like syntax, in the template and in the settings', () => {
		const code = buildFunction({ ...MINIMAL, cookiePath: '/foo/...,}bar' });

		expect(code).toContain('Path=/foo/...,}bar');
		expect(code).toContain("replace('//issuer-','//')");
		expect(code).toContain('/[()]/g');
	});

	test('rejects an unknown handler, and handleParseAuth without parseAuthPath', () => {
		expect(() => buildFunction(SETTINGS, 'handleAll')).toThrow(
			'Expected handler to be handle || handleSignIn',
		);
		expect(() => buildFunction(MINIMAL, 'handleParseAuth')).toThrow(
			'parseAuthPath is not set',
		);
	});
});

describe('cloudfront functions viewer request', () => {
	test('forwards a request with a valid id token, without a network call', async () => {
		const rt = runtime();
		const req = request('/page', userCookies({ id: idToken() }));

		await expect(rt.handle(req)).resolves.toBe(req);
		expect(rt.calls).toHaveLength(0);
	});

	test('redirects to the hosted UI with state and a PKCE challenge', async () => {
		const rt = runtime();
		const result = asResponse(await rt.handle(request('/a/b', {}, { x: '1' })));
		const url = location(result);
		const cookies = result.cookies ?? {};
		const state = url.searchParams.get('state') ?? '';

		expect(result.statusCode).toBe(302);
		expect(url.origin + url.pathname).toBe(
			`https://${DOMAIN}/oauth2/authorize`,
		);
		expect(Object.fromEntries(url.searchParams)).toStrictEqual({
			response_type: 'code',
			client_id: CLIENT_ID,
			redirect_uri: `https://${HOST}/parseauth`,
			state,
			code_challenge: createHash('sha256')
				.update(cookies[`${LOGIN}.pkce`].value)
				.digest('base64url'),
			code_challenge_method: 'S256',
		});
		expect(
			JSON.parse(Buffer.from(state, 'base64url').toString()),
		).toStrictEqual({
			nonce: cookies[`${LOGIN}.nonce`].value,
			redirect_uri: '/a/b?x=1',
		});
		expect(Object.keys(cookies)).toStrictEqual([
			`${LOGIN}.nonce`,
			`${LOGIN}.pkce`,
		]);
		expect(attributesOf(result, `${LOGIN}.pkce`)).toBe(
			'Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=600',
		);
		expect(rt.calls).toHaveLength(0);
	});

	test.each([
		['a forged signature', idToken({}, { key: otherKey.privateKey })],
		['a wrong audience', idToken({ aud: 'another-client' })],
		['another token_use', idToken({ token_use: 'access' })],
		['a token that expires now', idToken({ exp: now() })],
		['a token whose payload is null', 'e30.bnVsbA.x'],
		['a wrong issuer', idToken({ iss: 'https://issuer.example.com' })],
		['an access token in the id token cookie', accessToken()],
		['alg HS256', idToken({}, { alg: 'HS256' })],
		['a malformed token', 'not-a-jwt'],
		['an expired token', idToken({ exp: now() - 10 })],
	])(
		'%s: hosted UI, or one refresh call with a refresh token',
		async (_name, token) => {
			const alone = runtime();
			const result = await alone.handle(
				request('/page', userCookies({ id: token })),
			);
			const withRefresh = runtime();
			withRefresh.answer(() => ({ status: 200, body: issued() }));
			const refreshed = await withRefresh.handle(
				request('/page', userCookies({ id: token, refresh: 'r' })),
			);

			expect(location(result).pathname).toBe('/oauth2/authorize');
			expect(alone.calls).toHaveLength(0);
			expect(location(refreshed).href).toBe(`https://${HOST}/page`);
			expect(withRefresh.calls[0].form.get('refresh_token')).toBe('r');
		},
	);

	test('accepts both issuer names that Cognito has for a user pool', async () => {
		const iss = ISSUER.replace('//cognito-idp', '//issuer-cognito-idp');
		const req = request('/page', userCookies({ id: idToken({ iss }) }));

		await expect(runtime().handle(req)).resolves.toBe(req);
	});

	test('refuses an access token of another client', async () => {
		const rt = runtime({ ...SETTINGS, tokenUse: 'access' });
		const access = accessToken({ client_id: 'another-client' });
		const result = await rt.handle(request('/', userCookies({ access })));

		expect(location(result).hostname).toBe(DOMAIN);
	});

	test('ignores a valid token in a cookie with another name', async () => {
		const other = `X${BASE.slice(1)}.alice.idToken`;
		const result = await runtime().handle(request('/', { [other]: idToken() }));

		expect(location(result).hostname).toBe(DOMAIN);
	});

	/** A request with several cookies of one name, as after a change of cookieDomain. */
	const duplicate = (kind: string, values: string[]) => {
		const req = request('/page');
		req.cookies[`${BASE}.alice.${kind}`] = {
			value: values[0],
			multiValue: values.map((value) => ({ value })),
		};
		return req;
	};

	test.each([
		['first', [idToken({ exp: now() - 10 }), idToken()]],
		['last', [idToken(), idToken({ exp: now() - 10 })]],
	])(
		'a stale cookie that comes %s does not hide the current token',
		async (_name, values) => {
			const req = duplicate('idToken', values);

			await expect(runtime().handle(req)).resolves.toBe(req);
		},
	);

	test('uses the newest refresh token of the last user, whatever encoding LastAuthUser has', async () => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body: '' }));
		await rt.handle(
			request('/logout', {
				[`${BASE}.bob.refreshToken`]: 'bob',
				[`${BASE}.caf%C3%A9%40work.refreshToken`]: 'cafe',
				[`${BASE}.zoe.refreshToken`]: 'zoe',
				// As the Lambda@Edge version writes it
				[`${BASE}.LastAuthUser`]: 'caf%C3%A9@work',
			}),
		);

		expect(rt.calls[0].form.get('token')).toBe('cafe');
	});

	test('accepts a valid access token when tokenUse is access', async () => {
		const rt = runtime({ ...SETTINGS, tokenUse: 'access' });
		const req = request('/page', userCookies({ access: accessToken() }));

		await expect(rt.handle(req)).resolves.toBe(req);
	});

	test('finds the token cookies without LastAuthUser, and prefers its user', async () => {
		const rt = runtime();
		const req = request('/page', { [`${BASE}.bob.idToken`]: idToken() });
		const both = request('/page', {
			[`${BASE}.bob.idToken`]: 'stale',
			...userCookies({ id: idToken() }),
			[`${BASE}.zoe.idToken`]: 'stale',
		});

		await expect(rt.handle(req)).resolves.toBe(req);
		await expect(rt.handle(both)).resolves.toBe(both);
	});
});

describe('cloudfront functions JWKS on a KVS miss', () => {
	const jwksBody = (kid: string) => ({
		keys: [
			{ kid, kty: 'RSA', alg: 'RS256', use: 'sig', n: poolJwk.n, e: poolJwk.e },
		],
	});

	test('fetches the JWKS with one call and forwards a valid token', async () => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body: jwksBody('rotated-kid') }));
		const req = request(
			'/page',
			userCookies({ id: idToken({}, { kid: 'rotated-kid' }) }),
		);

		await expect(rt.handle(req)).resolves.toBe(req);
		expect(rt.calls).toHaveLength(1);
		expect(rt.calls[0].path).toBe(JWKS_PATH);
		expect(rt.calls[0].options.originId).toBe('cognito-idp');
		expect(rt.calls[0].options.method).toBeUndefined();
	});

	const BAD_AFTER_FETCH: [string, string, unknown][] = [
		[
			'a kid the JWKS does not have',
			idToken({}, { kid: 'forged-kid' }),
			jwksBody('other-kid'),
		],
		[
			'a forged signature on a fetched kid',
			idToken({}, { kid: 'rotated-kid', key: otherKey.privateKey }),
			jwksBody('rotated-kid'),
		],
		[
			'a JWKS key that is not RSA',
			idToken({}, { kid: 'ec-kid' }),
			{ keys: [{ kid: 'ec-kid', kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' }] },
		],
	];

	test.each(BAD_AFTER_FETCH)(
		'%s: hosted UI, or back to the same URL to refresh with a refresh token',
		async (_name, token, body) => {
			const send = async (refresh?: string) => {
				const rt = runtime();
				rt.answer(() => ({ status: 200, body }));
				const cookies = userCookies({ id: token, refresh });
				const result = await rt.handle(request('/page', cookies, { q: 'v' }));
				return { result, calls: rt.calls.length };
			};
			const alone = await send();
			const { result, calls } = await send('r');

			expect(location(alone.result).pathname).toBe('/oauth2/authorize');
			expect(location(result).href).toBe(`https://${HOST}/page?q=v`);
			expect(Object.keys(asResponse(result).cookies ?? {})).toStrictEqual([
				`${BASE}.alice.idToken`,
			]);
			expect(attributesOf(result, `${BASE}.alice.idToken`)).toContain(
				'Max-Age=0',
			);
			expect([alone.calls, calls]).toStrictEqual([1, 1]);
		},
	);

	test.each([
		['TypeError', null],
		['TimeoutError', null],
		['a 500', 500],
		['a body that is not JSON', 200],
	])(
		'fails closed with 503 when the JWKS cannot be fetched (%s)',
		async (name, status) => {
			const rt = runtime();
			if (status === null) rt.fail(name);
			else rt.answer(() => ({ status, body: '<html>' }));
			const result = asResponse(
				await rt.handle(
					request(
						'/page',
						userCookies({ id: idToken({}, { kid: 'rotated-kid' }) }),
					),
				),
			);

			expect(result.statusCode).toBe(503);
			expect(result.body).toBe('keys_unavailable');
		},
	);

	test('an expired token with an unknown kid spends the call on the refresh, not the JWKS', async () => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body: issued({}, { kid: 'new-kid' }) }));
		const cookies = userCookies({
			id: idToken({ exp: now() - 10 }, { kid: 'unknown-kid' }),
			refresh: 'refresh-token',
		});
		const result = asResponse(await rt.handle(request('/page', cookies)));

		expect(result.statusCode).toBe(302);
		expect(rt.calls).toHaveLength(1);
		expect(rt.calls[0].path).toBe('/oauth2/token');
	});
});

describe('cloudfront functions refresh', () => {
	const expired = () =>
		userCookies({ id: idToken({ exp: now() - 10 }), refresh: 'refresh-token' });

	test('refreshes an expired token with one call and sets new cookies', async () => {
		const rt = runtime();
		const body = { id_token: idToken(), access_token: accessToken() };
		rt.answer(() => ({ status: 200, body }));
		const result = asResponse(
			await rt.handle(request('/page', expired(), { q: 'v' })),
		);

		expect(rt.calls).toHaveLength(1);
		expect(rt.calls[0].path).toBe('/oauth2/token');
		expect(rt.calls[0].options.originId).toBe('cognito');
		expect(Object.fromEntries(rt.calls[0].form)).toStrictEqual({
			grant_type: 'refresh_token',
			client_id: CLIENT_ID,
			refresh_token: 'refresh-token',
		});
		expect(result.headers.location.value).toBe(`https://${HOST}/page?q=v`);
		expect(result.cookies?.[`${BASE}.alice.idToken`]?.value).toBe(
			body.id_token,
		);
		expect(result.cookies?.[`${BASE}.alice.refreshToken`]).toBeUndefined();
	});

	test('starts over at the hosted UI when Cognito rejects the refresh token', async () => {
		const rt = runtime();
		rt.answer(() => ({ status: 400, body: { error: 'invalid_grant' } }));
		const result = await rt.handle(request('/page', expired()));

		expect(location(result).pathname).toBe('/oauth2/authorize');
		expect(attributesOf(result, `${BASE}.alice.refreshToken`)).toContain(
			'Max-Age=0',
		);
	});

	test.each([429, 500, 503])(
		'keeps the session when Cognito answers %d',
		async (status) => {
			const rt = runtime();
			rt.answer(() => ({ status, body: '' }));
			const result = asResponse(await rt.handle(request('/page', expired())));

			expect(result.statusCode).toBe(503);
			expect(result.cookies).toBeUndefined();
			expect(result.headers['cache-control'].value).toBe('no-store');
		},
	);

	test.each(['TypeError', 'TimeoutError'])(
		'fails closed with 503 when Cognito cannot be reached (%s)',
		async (name) => {
			const rt = runtime();
			rt.fail(name);
			const result = asResponse(await rt.handle(request('/page', expired())));

			expect(result.statusCode).toBe(503);
			expect(result.body).toBe('auth_unavailable');
		},
	);
});

describe('cloudfront functions callback', () => {
	const callback = (
		rt: ReturnType<typeof runtime>,
		{ cookies, query }: ReturnType<typeof attempt> = attempt(),
		uri = '/parseauth',
	) => rt.handle(request(uri, cookies, query));

	test('exchanges the code with PKCE and sets the cookies', async () => {
		const rt = runtime();
		const body = issued();
		rt.answer(() => ({ status: 200, body }));
		const result = asResponse(await callback(rt, attempt({ back: '/a?b=c' })));

		expect(Object.fromEntries(rt.calls[0].form)).toStrictEqual({
			grant_type: 'authorization_code',
			client_id: CLIENT_ID,
			code: 'the-code',
			redirect_uri: `https://${HOST}/parseauth`,
			code_verifier: 'verifier',
		});
		expect(rt.calls[0].options.headers).toStrictEqual({
			'content-type': 'application/x-www-form-urlencoded',
		});
		expect(result.headers.location.value).toBe(`https://${HOST}/a?b=c`);
		expect(result.headers['cache-control'].value).toContain('no-store');
		expect(
			Object.fromEntries(
				Object.entries(result.cookies ?? {}).map(([k, v]) => [k, v.value]),
			),
		).toStrictEqual({
			[`${BASE}.alice.accessToken`]: body.access_token,
			[`${BASE}.alice.idToken`]: body.id_token,
			[`${BASE}.alice.refreshToken`]: body.refresh_token,
			[`${BASE}.alice.tokenScopesString`]:
				'phone%20email%20profile%20openid%20aws.cognito.signin.user.admin',
			[`${BASE}.LastAuthUser`]: 'alice',
			[`${LOGIN}.nonce`]: '',
			[`${LOGIN}.pkce`]: '',
		});
		expect(attributesOf(result, `${BASE}.alice.idToken`)).toMatch(
			new RegExp(
				`^Secure; Path=/; HttpOnly; SameSite=Lax; Domain=${HOST}; Max-Age=31536000$`,
			),
		);
		expect(attributesOf(result, `${LOGIN}.pkce`)).toContain('Max-Age=0');
	});

	test('without parseAuthPath, takes the code on any path, for a signed-out user', async () => {
		const rt = runtime({ ...SETTINGS, parseAuthPath: undefined });
		rt.answer(() => ({ status: 200, body: issued() }));
		const result = await callback(rt, attempt({ back: '/a' }), '/');
		const signedIn = request('/', userCookies({ id: idToken() }), {
			code: 'c',
			state: 's',
		});

		expect(location(result).href).toBe(`https://${HOST}/a`);
		expect(rt.calls[0].form.get('redirect_uri')).toBe(`https://${HOST}`);
		await expect(rt.handle(signedIn)).resolves.toBe(signedIn);
	});

	test('encodes the username in cookie names like the Lambda@Edge version', async () => {
		const rt = runtime();
		rt.answer(() => ({
			status: 200,
			body: issued({ 'cognito:username': 'a@b (é)' }),
		}));
		const names = Object.keys(asResponse(await callback(rt)).cookies ?? {});

		expect(names).toContain(`${BASE}.a%40b%20%28%C3%A9%29.idToken`);
	});

	const other = attempt({ nonce: `${now()}Tother` });
	const REFUSED: [string, ReturnType<typeof attempt>][] = [
		['a state of another login', { ...attempt(), query: other.query }],
		['no cookies', { ...attempt(), cookies: {} }],
		['a state that is not JSON', attempt({ state: 'bm90LWpzb24' })],
		['no code', { ...attempt(), query: { error: 'access_denied' } }],
	];

	test.each(REFUSED)(
		'refuses %s with a plain 400 and no call',
		async (_name, input) => {
			const rt = runtime();
			const result = asResponse(await callback(rt, input));

			expect(result.statusCode).toBe(400);
			expect(result.body).toBe('Bad Request');
			expect(rt.calls).toHaveLength(0);
		},
	);

	test.each([
		['a nonce cookie sent twice', 'nonce', [{ value: 'x' }, { value: 'y' }]],
		['no pkce cookie', 'pkce', undefined],
	])('refuses %s, with no call', async (_name, name, multiValue) => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body: issued() }));
		const { cookies, query } = attempt();
		const req = request('/parseauth', cookies, query);
		const cookie = req.cookies[`${LOGIN}.${name}`];
		if (multiValue) cookie.multiValue = multiValue;
		else cookie.value = '';

		expect(asResponse(await rt.handle(req)).statusCode).toBe(400);
		expect(rt.calls).toHaveLength(0);
	});

	test('without parseAuthPath, a stale refresh token does not cost the login, and an error ends it', async () => {
		const rt = runtime({ ...SETTINGS, parseAuthPath: undefined });
		rt.answer(() => ({ status: 200, body: issued() }));
		const { cookies, query } = attempt();
		const stale = userCookies({ refresh: 'stale' });
		await callback(rt, { cookies: { ...cookies, ...stale }, query }, '/');
		const refused = await callback(
			rt,
			{ cookies, query: { state: query.state, error: 'access_denied' } },
			'/',
		);

		expect(rt.calls.map((c) => c.form.get('grant_type'))).toStrictEqual([
			'authorization_code',
		]);
		expect(asResponse(refused).statusCode).toBe(400);
	});

	test('answers 400 when Cognito rejects the code, 503 when it is unreachable', async () => {
		const rejected = runtime();
		rejected.answer(() => ({ status: 400, body: { error: 'invalid_grant' } }));
		const unreachable = runtime();
		unreachable.fail('TypeError');

		expect(asResponse(await callback(rejected)).statusCode).toBe(400);
		expect(asResponse(await callback(unreachable)).statusCode).toBe(503);
	});

	test.each([
		[
			'a signature that does not match the key in KVS',
			issued({}, { key: otherKey.privateKey }),
		],
		['a wrong audience', issued({ aud: 'another-client' })],
	])('answers 502 when the issued token has %s', async (_name, body) => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body }));
		const result = asResponse(await callback(rt));

		expect(result.statusCode).toBe(502);
		expect(result.cookies).toBeUndefined();
	});

	test('sets the cookies for an issued token whose kid is not in KVS, verified on the next request', async () => {
		const rt = runtime();
		const body = issued({}, { kid: 'new-kid' });
		rt.answer(() => ({ status: 200, body }));
		const result = asResponse(await callback(rt));

		expect(result.statusCode).toBe(302);
		expect(result.cookies?.[`${BASE}.alice.idToken`]?.value).toBe(
			body.id_token,
		);
		expect(rt.calls.map((c) => c.path)).toStrictEqual(['/oauth2/token']);
	});

	test.each([
		'//evil.example.com/',
		'/\\evil.example.com',
		'/\t/evil.example.com',
		'https://evil.example.com',
	])('never redirects off site (%j)', async (back) => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body: issued() }));

		expect(location(await callback(rt, attempt({ back }))).href).toBe(
			`https://${HOST}/`,
		);
	});
});

describe('cloudfront functions csrfProtection', () => {
	test('signs the nonce in the nonceHmac cookie, like the Lambda@Edge version', async () => {
		const rt = runtime(CSRF_SETTINGS);
		const { cookies = {} } = asResponse(await rt.handle(request('/')));
		const nonce = cookies[`${LOGIN}.nonce`].value;

		expect(nonce).toMatch(/^\d+T.{16}$/);
		expect(cookies[`${LOGIN}.nonceHmac`].value).toBe(hmac(nonce));
	});

	test.each([
		['a nonce it signed', attempt(), 302],
		['a nonce signed with another secret', attempt({ hmac: hmac('x') }), 400],
		['a missing signature', attempt({ hmac: '' }), 400],
		['an old nonce', attempt({ nonce: `${now() - 86500}Ta` }), 400],
		['a nonce from the future', attempt({ nonce: `${now() + 120}Ta` }), 400],
		['a nonce without a timestamp', attempt({ nonce: 'Tabc' }), 400],
	])('a callback with %s', async (_name, { cookies, query }, status) => {
		const rt = runtime(CSRF_SETTINGS);
		rt.answer(() => ({ status: 200, body: issued() }));
		const result = await rt.handle(request('/parseauth', cookies, query));

		expect(asResponse(result).statusCode).toBe(status);
		expect(rt.calls).toHaveLength(status === 302 ? 1 : 0);
		expect(asResponse(result).cookies?.[`${LOGIN}.nonceHmac`]?.value).toBe(
			status === 302 ? '' : undefined,
		);
	});

	test('fails closed when the KeyValueStore has no secret', async () => {
		const rt = runtime(CSRF_SETTINGS);
		delete rt.kvs.nonceSigningSecret;

		expect(asResponse(await rt.handle(request('/'))).statusCode).toBe(503);
	});
});

describe('cloudfront functions app client secret', () => {
	const APP_SECRET = 'app-client-secret-of-the-tests';
	const WITH_SECRET = { ...SETTINGS, userPoolAppSecret: APP_SECRET };
	const BASIC = Buffer.from(`${CLIENT_ID}:${APP_SECRET}`).toString('base64');

	test('is kept out of the code, like the nonce secret, for the KeyValueStore', () => {
		const settings = { ...CSRF_SETTINGS, ...WITH_SECRET };
		const code = HANDLERS.map((name) => buildFunction(settings, name)).join();

		expect(
			[APP_SECRET, BASIC, SECRET].filter((s) => code.includes(s)),
		).toStrictEqual([]);
		expect(keyValueStoreEntries(settings)).toStrictEqual({
			nonceSigningSecret: SECRET,
			userPoolAppSecret: APP_SECRET,
		});
		expect(keyValueStoreEntries(SETTINGS)).toStrictEqual({});
	});

	const { cookies, query } = attempt();

	test.each([
		['the code exchange', '/parseauth', cookies, query, '/oauth2/token'],
		[
			'the refresh',
			'/page',
			userCookies({ refresh: 'r' }),
			{},
			'/oauth2/token',
		],
		[
			'the logout',
			'/logout',
			userCookies({ refresh: 'r' }),
			{},
			'/oauth2/revoke',
		],
	])(
		'authenticates %s, in the header only, and is not logged',
		async (_name, uri, sent, params, path) => {
			const rt = runtime({ ...WITH_SECRET, logLevel: 'trace' });
			rt.answer(() => ({ status: 200, body: issued() }));
			const result = await rt.handle(request(uri, sent, params));

			expect(rt.calls[0].path).toBe(path);
			expect(rt.calls[0].options.headers.authorization).toBe(`Basic ${BASIC}`);
			expect(
				JSON.stringify([rt.calls[0].options.body, result, rt.logs]),
			).not.toMatch(new RegExp(`${APP_SECRET}|${BASIC}`));
		},
	);

	test('is never sent to the JWKS origin', async () => {
		const rt = runtime(WITH_SECRET);
		rt.answer(() => ({ status: 200, body: { keys: [] } }));
		await rt.handle(
			request('/', userCookies({ id: idToken({}, { kid: 'other' }) })),
		);

		expect(rt.calls[0].path).toBe(JWKS_PATH);
		expect(rt.calls[0].options.headers).toBeUndefined();
	});

	test('fails closed, with no call, when the KeyValueStore does not have it', async () => {
		const rt = runtime(WITH_SECRET);
		delete rt.kvs.userPoolAppSecret;
		const result = await rt.handle(request('/', userCookies({ refresh: 'r' })));

		expect(asResponse(result).statusCode).toBe(503);
		expect(rt.calls).toHaveLength(0);
	});
});

describe('cloudfront functions cookie settings', () => {
	const signIn = async (settings: Settings) => {
		const rt = runtime({ ...SETTINGS, ...settings });
		rt.answer(() => ({ status: 200, body: issued() }));
		const { cookies, query } = attempt();
		return rt.handle(request('/parseauth', cookies, query));
	};

	test.each([
		[{}, `Domain=${HOST};`],
		[{ cookieDomain: 'example.com' }, 'Domain=example.com;'],
		[{ cookiePath: '/app' }, 'Path=/app;'],
	])('%j', async (settings, expected) => {
		expect(
			attributesOf(await signIn(settings), `${BASE}.alice.idToken`),
		).toContain(expected);
	});

	test('disableCookieDomain makes the cookies host-only', async () => {
		const result = await signIn({
			disableCookieDomain: true,
			cookieDomain: 'example.com',
		});

		expect(attributesOf(result, `${BASE}.alice.idToken`)).not.toContain(
			'Domain',
		);
	});

	const OVERRIDES = {
		cookieSettingsOverrides: {
			idToken: { httpOnly: false, expirationDays: 1 },
			refreshToken: { path: '/refresh', sameSite: 'Strict' },
		},
	};

	test('cookieSettingsOverrides change one token cookie each', async () => {
		const result = await signIn(OVERRIDES);
		const id = attributesOf(result, `${BASE}.alice.idToken`);

		expect(id).toMatch(/^Secure; Path=\/; SameSite=Lax;/);
		expect(id).toMatch(/Max-Age=86400$/);
		expect(attributesOf(result, `${BASE}.alice.refreshToken`)).toMatch(
			/^Secure; Path=\/refresh; HttpOnly; SameSite=Strict;/,
		);
		expect(attributesOf(result, `${BASE}.alice.accessToken`)).toMatch(
			/^Secure; Path=\/; HttpOnly; SameSite=Lax;/,
		);
	});

	test('logout clears a cookie at the path it was set on', async () => {
		const rt = runtime({ ...SETTINGS, ...OVERRIDES });
		rt.answer(() => ({ status: 200, body: '' }));
		const result = await rt.handle(
			request('/logout', userCookies({ refresh: 'r' })),
		);

		expect(attributesOf(result, `${BASE}.alice.refreshToken`)).toMatch(
			/Path=\/refresh;.*Max-Age=0$/,
		);
	});
});

describe('cloudfront functions logout', () => {
	const signedIn = () =>
		userCookies({ id: idToken(), refresh: 'refresh-token' });

	test('revokes the refresh token, clears the cookies and redirects', async () => {
		const rt = runtime();
		rt.answer(() => ({ status: 200, body: '' }));
		const result = asResponse(await rt.handle(request('/logout', signedIn())));

		expect(rt.calls[0].path).toBe('/oauth2/revoke');
		expect(Object.fromEntries(rt.calls[0].form)).toStrictEqual({
			token: 'refresh-token',
			client_id: CLIENT_ID,
		});
		expect(result.headers.location.value).toBe('/');
		expect(result.cookies?.[`${BASE}.alice.idToken`]?.value).toBe('');
		expect(result.cookies?.[`${BASE}.LastAuthUser`]?.value).toBe('');
	});

	test('clears the cookies even when the revoke call fails', async () => {
		const rt = runtime();
		rt.fail('TimeoutError');
		const result = await rt.handle(request('/logout', signedIn()));

		expect(attributesOf(result, `${BASE}.alice.refreshToken`)).toContain(
			'Max-Age=0',
		);
	});
});

describe('cloudfront functions separate handlers', () => {
	const CSRF_LOGIN = { ...CSRF_SETTINGS, logoutConfiguration: undefined };
	const REDIRECTS: [string, string][] = [
		['/index.html', `https://${HOST}/index.html`],
		[`https://${HOST}/a?b=c`, `https://${HOST}/a?b=c`],
		[`https://${HOST}`, `https://${HOST}/`],
		[`/a?u=https://${HOST}/b`, `https://${HOST}/a?u=https://${HOST}/b`],
		[`https://${HOST}.evil.example.com/`, `https://${HOST}/`],
		['https://evil.example.com/', `https://${HOST}/`],
		['//evil.example.com/', `https://${HOST}/`],
		['%', `https://${HOST}/`],
	];
	const redirectTo = (target: string) => ({
		redirect_uri: target === '%' ? '%' : encodeURIComponent(target),
	});

	test.each(REDIRECTS)(
		'handleSignIn sends a signed-in user to redirect_uri=%s on this host only',
		async (target, expected) => {
			const rt = runtime(SETTINGS, 'handleSignIn');
			const result = await rt.handle(
				request('/signIn', userCookies({ id: idToken() }), redirectTo(target)),
			);

			expect(location(result).href).toBe(expected);
		},
	);

	test('handleSignIn starts a login that comes back to it', async () => {
		const rt = runtime(CSRF_LOGIN, 'handleSignIn');
		const result = asResponse(await rt.handle(request('/signIn')));
		const state = location(result).searchParams.get('state') ?? '';

		expect(location(result).searchParams.get('redirect_uri')).toBe(
			`https://${HOST}/parseauth`,
		);
		expect(Buffer.from(state, 'base64url').toString()).toContain('/signIn');
		expect(Object.keys(result.cookies ?? {})).toHaveLength(3);
	});

	test('handleParseAuth exchanges the code, whatever its path', async () => {
		const rt = runtime(CSRF_LOGIN, 'handleParseAuth');
		rt.answer(() => ({ status: 200, body: issued() }));
		const { cookies, query } = attempt({ back: '/a' });
		const result = await rt.handle(request('/x', cookies, query));
		const refused = await rt.handle(request('/x'));

		expect(location(result).href).toBe(`https://${HOST}/a`);
		expect(asResponse(refused).statusCode).toBe(400);
	});

	test.each([
		['valid', idToken()],
		['expired', idToken({ exp: now() - 10 })],
	])(
		'handleRefreshToken refreshes with an id token that is %s',
		async (_n, id) => {
			const rt = runtime(SETTINGS, 'handleRefreshToken');
			rt.answer(() => ({ status: 200, body: issued() }));
			const result = await rt.handle(
				request('/r', userCookies({ id, refresh: 'r' }), redirectTo('/a')),
			);

			expect(location(result).href).toBe(`https://${HOST}/a`);
			expect(rt.calls[0].form.get('grant_type')).toBe('refresh_token');
		},
	);

	test('handleRefreshToken starts a login without a refresh token', async () => {
		const rt = runtime(SETTINGS, 'handleRefreshToken');
		const result = await rt.handle(
			request('/r', userCookies({ id: idToken() })),
		);

		expect(location(result).hostname).toBe(DOMAIN);
	});

	test.each([
		[SETTINGS, '/'],
		[{ ...SETTINGS, logoutConfiguration: undefined }, `https://${HOST}/bye`],
	])(
		'handleSignOut revokes, clears and redirects',
		async (settings, expected) => {
			const rt = runtime(settings, 'handleSignOut');
			rt.answer(() => ({ status: 200, body: '' }));
			const result = asResponse(
				await rt.handle(
					request('/out', userCookies({ refresh: 'r' }), redirectTo('/bye')),
				),
			);

			expect(rt.calls[0].path).toBe('/oauth2/revoke');
			expect(result.headers.location.value).toBe(expected);
			expect(attributesOf(result, `${BASE}.alice.refreshToken`)).toContain(
				'Max-Age=0',
			);
		},
	);
});

describe('cloudfront functions logging', () => {
	const LEVELS = ['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'silent'];
	/** One forwarded request, and one refresh that Cognito rejects. */
	const levelsLogged = async (logLevel?: string) => {
		const rt = runtime({ ...SETTINGS, logLevel });
		rt.answer(() => ({ status: 400, body: { error: 'invalid_grant' } }));
		await rt.handle(request('/page', userCookies({ id: idToken() })));
		await rt.handle(request('/page', userCookies({ refresh: 'r' })));
		return [...new Set(rt.logs.map((entry) => entry.level))].sort();
	};

	test('logs nothing by default, and from the level of logLevel up', async () => {
		const logged: unknown[] = [];
		for (const level of [undefined, ...LEVELS]) {
			logged.push(await levelsLogged(level));
		}

		expect(logged).toStrictEqual([
			[],
			[20, 30, 50],
			[20, 30, 50],
			[30, 50],
			[50],
			[50],
			[],
			[],
		]);
	});

	test('logs who was let through, in the shape of the pino entries', async () => {
		const rt = runtime({ ...SETTINGS, logLevel: 'info' });
		await rt.handle(
			request('/page', userCookies({ id: idToken({ sub: 's' }) })),
		);

		expect(rt.logs).toStrictEqual([
			{
				level: 30,
				time: expect.any(Number) as number,
				msg: 'Token verified',
				path: '/page',
				username: 'alice',
				sub: 's',
			},
		]);
	});

	test('never logs a token, a code, a PKCE verifier or the secret', async () => {
		const rt = runtime({ ...CSRF_SETTINGS, logLevel: 'trace' });
		const body = issued();
		rt.answer(() => ({ status: 200, body }));
		const { cookies, query } = attempt();
		await rt.handle(request('/parseauth', cookies, query));
		const text = JSON.stringify(rt.logs);

		const leaked = [
			...Object.values(body),
			...Object.values(cookies),
			...Object.values(query),
			SECRET,
		].filter((secret) => text.includes(secret));

		expect(rt.logs.length).toBeGreaterThan(2);
		expect(leaked).toStrictEqual([]);
	});
});
