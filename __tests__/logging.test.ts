import axios, {
	AxiosError,
	AxiosHeaders,
	InternalAxiosRequestConfig,
} from 'axios';
import { CloudFrontRequestEvent, CloudFrontResultResponse } from 'aws-lambda';
import { JwtExpiredError } from 'aws-jwt-verify/error';
import { Authenticator, AuthenticatorParams } from '../src/';
import { inspect } from 'util';
import { CognitoRequestError } from '../src/util/log';

// Capture what the Authenticator's real pino logger writes, so that its
// redaction configuration is exercised
const logLines: string[] = [];
jest.mock<Pick<typeof import('pino'), 'pino'>>('pino', () => {
	const actual = jest.requireActual<typeof import('pino')>('pino');
	return {
		...actual,
		pino: Object.assign(
			(options: import('pino').LoggerOptions) =>
				actual.pino(options, { write: (line: string) => logLines.push(line) }),
			actual.pino,
		),
	};
});

const APP_ID = '123456789qwertyuiop987abcd';
const APP_SECRET = 'app-client-secret-value';
const AUTH_CODE = 'authorization-code-value';
const ID_TOKEN = 'id-token-value';
const ACCESS_TOKEN = 'access-token-value';
const REFRESH_TOKEN = 'refresh-token-value';
// The tokens that the token endpoint returns
const NEW_ID_TOKEN = 'new-id-token-value';
const NEW_ACCESS_TOKEN = 'new-access-token-value';
const NEW_REFRESH_TOKEN = 'new-refresh-token-value';
// Credentials of the viewer for the origin
const VIEWER_AUTHORIZATION = 'viewer-authorization-value';
const REQUEST_BODY = 'request-body-value';
const NONCE_SIGNING_SECRET = 'nonce-signing-secret-value';
const PKCE_VERIFIER = 'pkce-verifier-value';
const USER_EMAIL = 'toto@example.com';
const CLAIMS = {
	sub: 'user-sub',
	'cognito:username': 'toto',
	email: USER_EMAIL,
};
const BASIC_AUTH = Buffer.from(`${APP_ID}:${APP_SECRET}`).toString('base64');

const CLIENT_SECRET_VALUES = [APP_SECRET, BASIC_AUTH];
const CREDENTIAL_VALUES = [
	...CLIENT_SECRET_VALUES,
	AUTH_CODE,
	ID_TOKEN,
	ACCESS_TOKEN,
	REFRESH_TOKEN,
	NEW_ID_TOKEN,
	NEW_ACCESS_TOKEN,
	NEW_REFRESH_TOKEN,
	VIEWER_AUTHORIZATION,
	REQUEST_BODY,
	NONCE_SIGNING_SECRET,
];

const TOKEN_COOKIES = [
	`CognitoIdentityServiceProvider.${APP_ID}.toto.idToken=${ID_TOKEN}`,
	`CognitoIdentityServiceProvider.${APP_ID}.toto.accessToken=${ACCESS_TOKEN}`,
	`CognitoIdentityServiceProvider.${APP_ID}.toto.refreshToken=${REFRESH_TOKEN}`,
].join('; ');

const createAuthenticator = (
	logLevel: AuthenticatorParams['logLevel'],
	params: Partial<AuthenticatorParams> = {},
) =>
	new Authenticator({
		region: 'us-east-1',
		userPoolId: 'us-east-1_abcdef123',
		userPoolAppId: APP_ID,
		userPoolAppSecret: APP_SECRET,
		userPoolDomain: 'my-cognito-domain.auth.us-east-1.amazoncognito.com',
		parseAuthPath: '/parseauth',
		logoutConfiguration: {
			logoutUri: '/logout',
			logoutRedirectUri: 'https://example.com',
		},
		logLevel,
		...params,
	});

const getEvent = (
	uri: string,
	querystring = '',
	cookie: string | null = TOKEN_COOKIES,
) =>
	({
		Records: [
			{
				cf: {
					config: {
						distributionDomainName: 'd123.cloudfront.net',
						distributionId: 'EDFDVBD6EXAMPLE',
						eventType: 'viewer-request' as const,
						requestId: 'request-id',
					},
					request: {
						clientIp: '192.0.2.1',
						querystring,
						uri,
						method: 'GET',
						headers: {
							host: [{ key: 'Host', value: 'd111111abcdef8.cloudfront.net' }],
							authorization: [
								{
									key: 'Authorization',
									value: `Bearer ${VIEWER_AUTHORIZATION}`,
								},
							],
							...(cookie !== null && {
								cookie: [{ key: 'cookie', value: cookie }],
							}),
						},
						body: {
							inputTruncated: false,
							action: 'read-only' as const,
							encoding: 'text' as const,
							data: REQUEST_BODY,
						},
					},
				},
			},
		],
	}) satisfies CloudFrontRequestEvent;

// A failed request, as axios rejects it: the error holds the request config,
// the raw request and the response, which holds the config again
const rejectLikeAxios = (config: InternalAxiosRequestConfig) =>
	Promise.reject(
		new AxiosError(
			'Request failed with status code 400',
			AxiosError.ERR_BAD_REQUEST,
			{ ...config, headers: new AxiosHeaders(config.headers) },
			// Node's ClientRequest keeps the raw request head
			{ _header: `POST / HTTP/1.1\r\nAuthorization: Basic ${BASIC_AUTH}\r\n` },
			{
				status: 400,
				statusText: 'Bad Request',
				headers: {},
				config,
				data: { error: 'invalid_grant' },
			},
		),
	);

const mockTokenEndpoint = (fail: boolean) =>
	jest.spyOn(axios, 'request').mockImplementation((config) =>
		fail
			? rejectLikeAxios(config as InternalAxiosRequestConfig)
			: Promise.resolve({
					data: {
						id_token: NEW_ID_TOKEN,
						access_token: NEW_ACCESS_TOKEN,
						refresh_token: NEW_REFRESH_TOKEN,
						expires_in: 3600,
						token_type: 'Bearer',
					},
				}),
	);

// An expired token, as aws-jwt-verify reports it with includeRawJwtInErrors:
// with its claims
const expiredError = () =>
	new JwtExpiredError('Token expired', 1).withRawJwt({
		header: { alg: 'RS256' },
		payload: CLAIMS,
	});

// The id token that the token endpoint returns and `validTokens` are valid,
// others are expired
const mockVerify = (authenticator: Authenticator, validTokens: string[] = []) =>
	jest
		.spyOn(authenticator['_jwtVerifier'], 'verify')
		.mockImplementation((token) =>
			[NEW_ID_TOKEN, ...validTokens].includes(token)
				? Promise.resolve(CLAIMS as never)
				: Promise.reject(expiredError()),
		);

type Scenario = [string, (authenticator: Authenticator) => Promise<unknown>];

const scenarios: Scenario[] = [
	...[false, true].flatMap((fail): Scenario[] => [
		[
			`code exchange (${fail ? 'failing' : 'succeeding'})`,
			(authenticator) => {
				mockTokenEndpoint(fail);
				mockVerify(authenticator);
				return authenticator.handleParseAuth(
					getEvent('/parseauth', `code=${AUTH_CODE}&state=Lw`),
				);
			},
		],
		[
			`token refresh (${fail ? 'failing' : 'succeeding'})`,
			(authenticator) => {
				mockTokenEndpoint(fail);
				mockVerify(authenticator);
				return authenticator.handle(getEvent('/'));
			},
		],
		[
			// The redirect after the refresh goes back to the callback URL
			`callback with a refresh token (refresh ${fail ? 'failing' : 'succeeding'})`,
			(authenticator) => {
				mockTokenEndpoint(fail);
				mockVerify(authenticator);
				return authenticator.handle(
					getEvent('/parseauth', `code=${AUTH_CODE}&state=Lw`),
				);
			},
		],
		[
			`logout through handle (revoke ${fail ? 'failing' : 'succeeding'})`,
			(authenticator) => {
				mockTokenEndpoint(fail);
				mockVerify(authenticator, [ID_TOKEN]);
				return authenticator.handle(getEvent('/logout'));
			},
		],
		[
			`handleSignOut (revoke ${fail ? 'failing' : 'succeeding'})`,
			(authenticator) => {
				mockTokenEndpoint(fail);
				mockVerify(authenticator);
				return authenticator.handleSignOut(getEvent('/logout'));
			},
		],
		[
			`handleRefreshToken (${fail ? 'failing' : 'succeeding'})`,
			(authenticator) => {
				mockTokenEndpoint(fail);
				mockVerify(authenticator, [ID_TOKEN]);
				return authenticator.handleRefreshToken(getEvent('/refresh'));
			},
		],
	]),
	...[true, false].map((valid): Scenario => [
		`handleSignIn (token ${valid ? 'valid' : 'expired'})`,
		(authenticator) => {
			mockVerify(authenticator, valid ? [ID_TOKEN] : []);
			return authenticator.handleSignIn(getEvent('/signin'));
		},
	]),
];

type LogEntry = {
	msg: string;
	url: string;
	redirectUri?: string;
	err: Record<string, unknown>;
};

// The values in `values` that appear in the given log lines
const findLogged = (values: string[], lines: string[]) =>
	values.filter((value) => lines.some((line) => line.includes(value)));

describe('logging', () => {
	beforeEach(() => {
		logLines.length = 0;
	});

	afterEach(() => {
		jest.restoreAllMocks();
	});

	test.each(scenarios)(
		'%s logs no credentials or claims at any level',
		async (_name, run) => {
			await run(createAuthenticator('trace'));

			expect({
				logged: logLines.length > 0,
				values: findLogged([...CREDENTIAL_VALUES, USER_EMAIL], logLines),
			}).toStrictEqual({ logged: true, values: [] });
		},
	);

	test.each([false, true])(
		'the sign-in flow with CSRF protection (token endpoint failing: %s) logs no credentials at any level',
		async (fail) => {
			const authenticator = createAuthenticator('trace', {
				csrfProtection: { nonceSigningSecret: NONCE_SIGNING_SECRET },
			});
			mockTokenEndpoint(fail);
			mockVerify(authenticator);

			const signIn = (await authenticator.handle(
				getEvent('/', '', null),
			)) as CloudFrontResultResponse;
			const csrfCookies = (signIn.headers?.['set-cookie'] ?? []).map(
				({ value }) => value.split(';')[0],
			);
			const state = new URL(
				signIn.headers?.location[0].value ?? '',
			).searchParams.get('state');
			const pkce = csrfCookies
				.find((c) => c.startsWith('__Host-') && c.includes('.pkce='))
				?.split('=')[1];
			const callback = await authenticator.handleParseAuth(
				getEvent(
					'/parseauth',
					`code=${AUTH_CODE}&state=${state}`,
					csrfCookies.join('; '),
				),
			);

			const entries = logLines.map(
				(line) => JSON.parse(line) as Record<string, unknown>,
			);
			// The distinct values logged under `key` by the `msg` entries
			const logged = (msg: string, key: string) => [
				...new Set(
					entries
						.filter((e) => e.msg === msg)
						.map((e) => JSON.stringify(e[key])),
				),
			];
			expect({
				pkce: Boolean(pkce),
				cookieNames: logged('Validating CSRF Cookies', 'cookieNames'),
				extracting: logged(
					'Extracting CSRF tokens from request cookie',
					'cookieNames',
				),
				csrfTokenNames: logged('Found CSRF tokens in cookie', 'tokenNames'),
				// The response is untouched: only the logs are redacted
				callback: fail
					? callback.status
					: callback.headers?.['set-cookie']?.some(({ value }) =>
							value.includes(NEW_ID_TOKEN),
						),
				credentials: findLogged([...CREDENTIAL_VALUES, pkce ?? ''], logLines),
			}).toStrictEqual({
				pkce: true,
				cookieNames: [JSON.stringify(csrfCookies.map((c) => c.split('=')[0]))],
				extracting: [JSON.stringify(csrfCookies.map((c) => c.split('=')[0]))],
				csrfTokenNames: [JSON.stringify(['nonce', 'nonceHmac', 'pkce'])],
				callback: fail ? '400' : true,
				credentials: [],
			});
		},
	);

	test('keeps cookie names, cookie attributes and the other params in debug logs', () => {
		const authenticator = createAuthenticator('debug');
		const event = getEvent(
			'/',
			`c%6Fde=${AUTH_CODE}&state=Lw&code=${AUTH_CODE}&code=&code`,
			`a=1; b=; ${ID_TOKEN}`,
		);

		authenticator['_logger'].debug({
			event,
			response: {
				headers: {
					location: [
						{
							key: 'Location',
							value: `https://example.com/parseauth?code=${AUTH_CODE}&state=Lw#code=x`,
						},
						// Not a fragment: a raw `#` from the request's query string
						{
							key: 'Location',
							value: `https://example.com/?state=Lw#&code=${AUTH_CODE}`,
						},
					],
					'set-cookie': [
						{ key: 'Set-Cookie', value: `a=${ID_TOKEN}; Path=/; Secure` },
						{ key: 'Set-Cookie', value: 'b=; Expires=Thu, 01 Jan 1970' },
					],
				},
			},
		});

		const entry = JSON.parse(logLines[0]) as {
			event: CloudFrontRequestEvent;
			response: CloudFrontResultResponse;
		};
		const { request } = entry.event.Records[0].cf;
		expect({
			querystring: request.querystring,
			cookie: request.headers.cookie,
			authorization: request.headers.authorization,
			body: request.body?.data,
			location: entry.response.headers?.location,
			setCookie: entry.response.headers?.['set-cookie'],
			eventUnchanged: event.Records[0].cf.request.headers.cookie,
		}).toStrictEqual({
			querystring: 'c%6Fde=[redacted]&state=Lw&code=[redacted]&code=&code',
			cookie: [{ key: 'cookie', value: 'a=[redacted]; b=; [redacted]' }],
			authorization: '[redacted]',
			body: '[redacted]',
			location: [
				{
					key: 'Location',
					value:
						'https://example.com/parseauth?code=[redacted]&state=Lw#code=x',
				},
				{
					key: 'Location',
					value: 'https://example.com/?state=Lw#&code=[redacted]',
				},
			],
			setCookie: [
				{ key: 'Set-Cookie', value: 'a=[redacted]; Path=/; Secure' },
				{ key: 'Set-Cookie', value: 'b=; Expires=Thu, 01 Jan 1970' },
			],
			eventUnchanged: [{ key: 'cookie', value: `a=1; b=; ${ID_TOKEN}` }],
		});
	});

	test.each([
		[
			'code exchange',
			'Unable to fetch tokens from grant code',
			'oauth2/token',
			'https://d111111abcdef8.cloudfront.net/parseauth',
			(authenticator: Authenticator) =>
				authenticator.handleParseAuth(
					getEvent('/parseauth', `code=${AUTH_CODE}&state=Lw`),
				),
		],
		[
			'token refresh',
			'Unable to fetch tokens from refreshToken',
			'oauth2/token',
			'https://d111111abcdef8.cloudfront.net/parseauth',
			(authenticator: Authenticator) => {
				jest
					.spyOn(authenticator['_jwtVerifier'], 'verify')
					.mockRejectedValue(new Error('expired'));
				return authenticator.handle(getEvent('/'));
			},
		],
		[
			'revoke',
			'Unable to revoke refreshToken',
			'oauth2/revoke',
			undefined,
			(authenticator: Authenticator) =>
				authenticator.handleSignOut(getEvent('/logout')),
		],
	])(
		'failed %s logs the URL and redirect URI of the request and the error summary',
		async (_name, msg, path, redirectUri, run) => {
			mockTokenEndpoint(true);

			await run(createAuthenticator('error'));

			const entry = logLines
				.map((line) => JSON.parse(line) as LogEntry)
				.find((e) => e.msg === msg);
			expect({
				url: entry?.url,
				redirectUri: entry?.redirectUri,
				errKeys: Object.keys(entry?.err ?? {}).sort(),
				// Not the axios error, which holds the request
				type: entry?.err.type,
				code: entry?.err.code,
				status: entry?.err.status,
				oauthError: entry?.err.oauthError,
			}).toStrictEqual({
				url: `https://my-cognito-domain.auth.us-east-1.amazoncognito.com/${path}`,
				redirectUri,
				errKeys: ['code', 'message', 'oauthError', 'stack', 'status', 'type'],
				type: 'CognitoRequestError',
				code: AxiosError.ERR_BAD_REQUEST,
				status: 400,
				oauthError: 'invalid_grant',
			});
		},
	);

	test.each([
		[
			'handle',
			'Forwarding request',
			(authenticator: Authenticator) => authenticator.handle(getEvent('/')),
		],
		[
			'handleSignIn',
			'Redirecting user to',
			(authenticator: Authenticator) =>
				authenticator.handleSignIn(getEvent('/signin')),
		],
	])(
		'%s logs only the username and sub of the signed-in user',
		async (_name, msg, run) => {
			const authenticator = createAuthenticator('info');
			const claims = {
				sub: 'user-sub',
				'cognito:username': 'toto',
				email: 'toto@example.com',
				phone_number: '+15555550100',
				name: 'Toto Example',
			};
			jest
				.spyOn(authenticator['_jwtVerifier'], 'verify')
				.mockResolvedValue(claims as never);

			await run(authenticator);

			const entry = logLines
				.map((line) => JSON.parse(line) as Record<string, unknown>)
				.find((e) => e.msg === msg);
			expect(entry).toMatchObject({ username: 'toto', sub: 'user-sub' });
			expect(
				findLogged([claims.email, claims.phone_number, claims.name], logLines),
			).toStrictEqual([]);
		},
	);

	test('logs the names of tokens and token response fields, not their values', async () => {
		const authenticator = createAuthenticator('debug');
		mockVerify(authenticator);
		mockTokenEndpoint(false);

		await authenticator.handle(getEvent('/'));
		await authenticator.handleSignOut(getEvent('/logout'));

		const entries = logLines.map(
			(line) => JSON.parse(line) as Record<string, unknown>,
		);
		const logged = (msg: string, key: string) =>
			entries.filter((e) => e.msg === msg).map((e) => e[key]);
		const bothTokens = ['idToken', 'refreshToken'];
		const cookieNames = TOKEN_COOKIES.split('; ').map((c) => c.split('=')[0]);
		expect({
			extracting: logged(
				'Extracting authentication token from request cookie',
				'cookieNames',
			),
			found: logged('Found tokens in cookie', 'tokenNames'),
			verificationFailed: logged('Token verification failed', 'tokenNames'),
			revoking: logged('Revoking tokens', 'tokenNames'),
			fields: logged('Fetched tokens', 'fields'),
		}).toStrictEqual({
			extracting: [cookieNames, cookieNames],
			found: [bothTokens, bothTokens],
			verificationFailed: [bothTokens],
			revoking: [bothTokens],
			fields: [
				[
					'id_token',
					'access_token',
					'refresh_token',
					'expires_in',
					'token_type',
				],
			],
		});
	});

	test.each([
		[
			'code exchange',
			(authenticator: Authenticator) =>
				authenticator._fetchTokensFromCode(
					'https://example.com',
					AUTH_CODE,
					PKCE_VERIFIER,
				),
		],
		[
			'token refresh',
			(authenticator: Authenticator) =>
				authenticator._fetchTokensFromRefreshToken(
					'https://example.com',
					REFRESH_TOKEN,
				),
		],
		[
			'revoke',
			(authenticator: Authenticator) =>
				authenticator._revokeTokens({ refreshToken: REFRESH_TOKEN }),
		],
	])(
		'a failed %s rejects with an error without the request',
		async (_name, run) => {
			mockTokenEndpoint(true);

			const err = (await run(createAuthenticator('silent')).catch(
				(e: unknown) => e,
			)) as CognitoRequestError;

			expect({
				type: err.constructor.name,
				status: err.status,
				oauthError: err.oauthError,
				credentials: findLogged(
					[...CREDENTIAL_VALUES, PKCE_VERIFIER],
					[inspect(err, { depth: null }), JSON.stringify(err)],
				),
			}).toStrictEqual({
				type: 'CognitoRequestError',
				status: 400,
				oauthError: 'invalid_grant',
				credentials: [],
			});
		},
	);

	test.each([false, true])(
		'handle() answers a failed code exchange with a 400 instead of rejecting (CSRF protection: %s)',
		async (csrf) => {
			const authenticator = createAuthenticator('silent', {
				...(csrf && {
					csrfProtection: { nonceSigningSecret: NONCE_SIGNING_SECRET },
				}),
			});
			mockTokenEndpoint(true);
			const validate = jest
				.spyOn(authenticator, '_validateCSRFCookies')
				.mockReturnValue();
			jest
				.spyOn(authenticator, '_getCodeVerifierFromCookie')
				.mockReturnValue(PKCE_VERIFIER);

			const result = await authenticator.handle(
				getEvent('/', `code=${AUTH_CODE}&state=Lw`, null),
			);

			expect({
				result,
				validated: validate.mock.calls.length,
			}).toStrictEqual({
				result: { status: '400', body: 'Bad Request' },
				validated: csrf ? 1 : 0,
			});
		},
	);

	test('logs unusual errors without throwing', () => {
		const authenticator = createAuthenticator('debug');
		const noConstructor = Object.assign(new Error('no constructor'), {
			constructor: undefined,
		});
		const notArray = Object.assign(new AggregateError([]), { errors: 'x' });
		const statusOnly = Object.assign(new AxiosError('timeout'), {
			status: 504,
		});

		authenticator['_logger'].debug({ noConstructor, notArray, statusOnly });

		const entry = JSON.parse(logLines[0]) as Record<
			string,
			Record<string, unknown>
		>;
		expect({
			noConstructor: entry.noConstructor.type,
			notArray: entry.notArray.errors,
			status: entry.statusOnly.status,
		}).toStrictEqual({
			noConstructor: 'Error',
			notArray: undefined,
			status: 504,
		});
	});

	test('logs only the summary of errors, under any key, and of their causes', async () => {
		const authenticator = createAuthenticator('debug');
		const axiosError = await rejectLikeAxios({
			headers: new AxiosHeaders({ Authorization: `Basic ${BASIC_AUTH}` }),
			data: `code=${AUTH_CODE}`,
		}).catch((err: unknown) => err as AxiosError);

		authenticator['_logger'].debug({
			err: expiredError(),
			error: new Error('Unable to exchange the code', { cause: axiosError }),
			errors: new AggregateError([axiosError, 'not an error']),
		});
		authenticator['_logger'].debug(axiosError);

		const [entry, direct] = logLines.map(
			(line) => JSON.parse(line) as Record<string, Record<string, unknown>>,
		);
		const cause = entry.error.cause as Record<string, unknown>;
		const aggregated = entry.errors.errors as Record<string, unknown>[];
		expect({
			errKeys: Object.keys(entry.err).sort(),
			errType: entry.err.type,
			cause: [cause.type, cause.status],
			aggregated: aggregated.map((e) => e.type),
			direct: direct.err.type,
			values: findLogged([...CREDENTIAL_VALUES, USER_EMAIL], logLines),
		}).toStrictEqual({
			errKeys: ['message', 'stack', 'type'],
			errType: 'JwtExpiredError',
			cause: ['AxiosError', 400],
			aggregated: ['AxiosError'],
			direct: 'AxiosError',
			values: [],
		});
	});
});
