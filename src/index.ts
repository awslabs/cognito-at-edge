import { CognitoJwtVerifier } from 'aws-jwt-verify';
import type {
	CloudFrontHeaders,
	CloudFrontRequest,
	CloudFrontRequestEvent,
	CloudFrontResultResponse,
} from 'aws-lambda';
import axios from 'axios';
import { pino } from 'pino';
import { parse, stringify } from 'querystring';
import {
	CookieAttributes,
	CookieSettingsOverrides,
	CookieType,
	parseCookies,
	parseRawCookies,
	serializeCookie,
	SAME_SITE_VALUES,
	SameSite,
	getCookieDomain,
} from './util/cookie';
import {
	CSRFTokens,
	NONCE_COOKIE_NAME_SUFFIX,
	NONCE_HMAC_COOKIE_NAME_SUFFIX,
	PKCE_COOKIE_NAME_SUFFIX,
	generateCSRFTokens,
	isNonceFresh,
	signNonce,
	signaturesMatch,
	urlSafe,
} from './util/csrf';
import {
	LOG_REDACTION,
	serializeErrors,
	tokenNames,
	withoutRequest,
} from './util/log';

const BAD_REQUEST_RESPONSE: CloudFrontResultResponse = {
	status: '400',
	body: 'Bad Request',
};

// Required by the __Host- prefix of the CSRF cookies (see _getCSRFCookieName).
const CSRF_COOKIE_PATH = '/';

/**
 * The Cookie headers of a request. CloudFront leaves the header out when the
 * request has no cookies, which its type doesn't show.
 */
const getCookieHeaders = (request: CloudFrontRequest) =>
	(request.headers.cookie as CloudFrontHeaders[string] | undefined) ?? [];

export interface AuthenticatorParams {
	region: string;
	userPoolId: string;
	userPoolAppId: string;
	userPoolAppSecret?: string;
	userPoolDomain: string;
	cookieExpirationDays?: number;
	disableCookieDomain?: boolean;
	httpOnly?: boolean;
	sameSite?: SameSite;
	logLevel?: 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace' | 'silent';
	cookiePath?: string;
	cookieDomain?: string;
	cookieSettingsOverrides?: CookieSettingsOverrides;
	logoutConfiguration?: LogoutConfiguration;
	parseAuthPath?: string;
	csrfProtection?: {
		nonceSigningSecret: string;
	};
}

interface LogoutConfiguration {
	logoutUri: string;
	logoutRedirectUri: string;
}

interface Tokens {
	accessToken?: string;
	idToken?: string;
	refreshToken?: string;
	token_type?: 'Bearer';
	expires_in?: number;
}

export class Authenticator {
	_region: string;
	_userPoolId: string;
	_userPoolAppId: string;
	_userPoolAppSecret: string | undefined;
	_userPoolDomain: string;
	_cookieExpirationDays: number;
	_disableCookieDomain: boolean;
	_httpOnly: boolean;
	_sameSite?: SameSite;
	_cookieBase: string;
	_cookiePath?: string;
	_cookieDomain?: string;
	_csrfProtection?: {
		nonceSigningSecret: string;
	};
	_logoutConfiguration?: LogoutConfiguration;
	_parseAuthPath?: string;
	_cookieSettingsOverrides?: CookieSettingsOverrides;
	_logger;
	_jwtVerifier;

	constructor(params: AuthenticatorParams) {
		this._verifyParams(params);
		this._region = params.region;
		this._userPoolId = params.userPoolId;
		this._userPoolAppId = params.userPoolAppId;
		this._userPoolAppSecret = params.userPoolAppSecret;
		this._userPoolDomain = params.userPoolDomain;
		this._cookieExpirationDays = params.cookieExpirationDays || 365;
		this._disableCookieDomain =
			'disableCookieDomain' in params && params.disableCookieDomain === true;
		this._cookieDomain = params.cookieDomain;
		this._httpOnly = 'httpOnly' in params && params.httpOnly === true;
		this._sameSite = params.sameSite;
		this._cookieBase = `CognitoIdentityServiceProvider.${params.userPoolAppId}`;
		this._cookiePath = params.cookiePath;
		this._cookieSettingsOverrides = params.cookieSettingsOverrides || {};
		this._logger = pino({
			level: params.logLevel || 'silent', // Default to silent
			base: null, //Remove pid, hostname and name logging as not usefull for Lambda
			redact: LOG_REDACTION,
			formatters: { log: serializeErrors },
			// Errors are already serialized by serializeErrors
			serializers: { err: (err: unknown) => err },
		});
		this._jwtVerifier = CognitoJwtVerifier.create({
			userPoolId: params.userPoolId,
			clientId: params.userPoolAppId,
			tokenUse: 'id',
		});
		this._csrfProtection = params.csrfProtection;
		this._logoutConfiguration = params.logoutConfiguration;
		this._parseAuthPath = (params.parseAuthPath || '').replace(/^\//, '');
	}

	/**
	 * Verify that constructor parameters are corrects.
	 * @param  {object} params constructor params
	 * @return {void} throw an exception if params are incorects.
	 */
	_verifyParams(params: AuthenticatorParams) {
		if (typeof params !== 'object') {
			throw new Error('Expected params to be an object');
		}
		['region', 'userPoolId', 'userPoolAppId', 'userPoolDomain'].forEach(
			(param) => {
				if (typeof params[param as keyof AuthenticatorParams] !== 'string') {
					throw new Error(`Expected params.${param} to be a string`);
				}
			},
		);
		if (
			params.cookieExpirationDays &&
			typeof params.cookieExpirationDays !== 'number'
		) {
			throw new Error('Expected params.cookieExpirationDays to be a number');
		}
		if (
			'disableCookieDomain' in params &&
			typeof params.disableCookieDomain !== 'boolean'
		) {
			throw new Error('Expected params.disableCookieDomain to be boolean');
		}
		if ('cookieDomain' in params && typeof params.cookieDomain !== 'string') {
			throw new Error('Expected params.cookieDomain to be a string');
		}
		if ('httpOnly' in params && typeof params.httpOnly !== 'boolean') {
			throw new Error('Expected params.httpOnly to be a boolean');
		}
		if (
			params.sameSite !== undefined &&
			!SAME_SITE_VALUES.includes(params.sameSite)
		) {
			throw new Error('Expected params.sameSite to be a Strict || Lax || None');
		}
		if ('cookiePath' in params && typeof params.cookiePath !== 'string') {
			throw new Error('Expected params.cookiePath to be a string');
		}
		if (
			params.logoutConfiguration &&
			!/\/\w+/.test(params.logoutConfiguration.logoutUri)
		) {
			throw new Error(
				'Expected params.logoutConfiguration.logoutUri to be a valid non-empty string starting with "/"',
			);
		}
	}

	/**
	 * Exchange authorization code for tokens.
	 * @param  {String} redirectURI Redirection URI.
	 * @param  {String} code        Authorization code.
	 * @param  {String} codeVerifier Optional PKCE code verifier, sent when given.
	 * @return {Promise} Authenticated user tokens.
	 */
	_fetchTokensFromCode(
		redirectURI: string,
		code: string,
		codeVerifier?: string,
	): Promise<Tokens> {
		const authorization = this._getAuthorization();
		const request = {
			url: `https://${this._userPoolDomain}/oauth2/token`,
			method: 'POST',
			headers: {
				'Content-Type': 'application/x-www-form-urlencoded',
				...(authorization && { Authorization: `Basic ${authorization}` }),
			},
			data: stringify({
				client_id: this._userPoolAppId,
				code,
				grant_type: 'authorization_code',
				redirect_uri: redirectURI,
				...(codeVerifier && { code_verifier: codeVerifier }),
			}),
		} as const;
		this._logger.debug({
			msg: 'Fetching tokens from grant code...',
			// Not the request: its Authorization header holds the client secret,
			// and its body the code and code verifier
			url: request.url,
			redirectUri: redirectURI,
		});
		return axios
			.request<{
				id_token: string;
				access_token: string;
				refresh_token: string;
			}>(request)
			.then((resp) => {
				const tokens = {
					idToken: resp.data.id_token,
					accessToken: resp.data.access_token,
					refreshToken: resp.data.refresh_token,
				};
				// The names of the fields only, such as expires_in: not the tokens
				this._logger.debug({
					msg: 'Fetched tokens',
					fields: Object.keys(resp.data),
				});
				return tokens;
			})
			.catch((reason: unknown) => {
				const err = withoutRequest(reason);
				this._logger.error({
					msg: 'Unable to fetch tokens from grant code',
					url: request.url,
					redirectUri: redirectURI,
					err,
				});
				throw err;
			});
	}

	/**
	 * Fetch accessTokens from refreshToken.
	 * @param  {String} redirectURI Redirection URI.
	 * @param  {String} refreshToken Refresh token.
	 * @return {Promise<Tokens>} Refreshed user tokens.
	 */
	_fetchTokensFromRefreshToken(
		redirectURI: string,
		refreshToken: string,
	): Promise<Tokens> {
		const authorization = this._getAuthorization();
		const request = {
			url: `https://${this._userPoolDomain}/oauth2/token`,
			method: 'POST',
			headers: {
				'Content-Type': 'application/x-www-form-urlencoded',
				...(authorization && { Authorization: `Basic ${authorization}` }),
			},
			data: stringify({
				client_id: this._userPoolAppId,
				refresh_token: refreshToken,
				grant_type: 'refresh_token',
				redirect_uri: redirectURI,
			}),
		} as const;
		this._logger.debug({
			msg: 'Fetching tokens from refreshToken...',
			// Not the request: it holds the client secret and the refresh token
			url: request.url,
			redirectUri: redirectURI,
		});
		return axios
			.request<{
				id_token: string;
				access_token: string;
			}>(request)
			.then((resp) => {
				const tokens = {
					idToken: resp.data.id_token,
					accessToken: resp.data.access_token,
				};
				// The names of the fields only, such as expires_in: not the tokens
				this._logger.debug({
					msg: 'Fetched tokens',
					fields: Object.keys(resp.data),
				});
				return tokens;
			})
			.catch((reason: unknown) => {
				const err = withoutRequest(reason);
				this._logger.error({
					msg: 'Unable to fetch tokens from refreshToken',
					url: request.url,
					redirectUri: redirectURI,
					err,
				});
				throw err;
			});
	}

	_getAuthorization(): string | undefined {
		return (
			this._userPoolAppSecret &&
			Buffer.from(`${this._userPoolAppId}:${this._userPoolAppSecret}`).toString(
				'base64',
			)
		);
	}

	/**
	 * Checks that the nonce in the state param matches the signed nonce cookie,
	 * and that it is not expired.
	 * Error messages must never contain secret-derived values.
	 */
	_validateCSRFCookies(request: CloudFrontRequest) {
		if (!this._csrfProtection) {
			throw new Error(
				'_validateCSRFCookies should not be called if CSRF protection is disabled.',
			);
		}

		const requestParams = parse(request.querystring);
		const requestCookies = getCookieHeaders(request).flatMap((h) =>
			parseRawCookies(h.value),
		);
		this._logger.debug({
			msg: 'Validating CSRF Cookies',
			cookieNames: requestCookies.map(({ name }) => name),
		});

		const parsedState = JSON.parse(
			Buffer.from(
				urlSafe.parse(requestParams.state as string),
				'base64',
			).toString(),
		) as { nonce?: string };

		const {
			nonce: originalNonce,
			nonceHmac,
			pkce,
		} = this._getCSRFTokensFromCookie(request.headers.cookie);

		if (
			!parsedState.nonce ||
			!originalNonce ||
			parsedState.nonce !== originalNonce
		) {
			if (!originalNonce) {
				throw new Error(
					"Your browser didn't send the nonce cookie along, but it is required for security (prevent CSRF).",
				);
			}
			throw new Error(
				'Nonce mismatch. This can happen if you start multiple authentication attempts in parallel (e.g. in separate tabs)',
			);
		}
		if (!pkce) {
			throw new Error(
				"Your browser didn't send the pkce cookie along, but it is required for security (prevent CSRF).",
			);
		}

		const calculatedHmac = signNonce(
			parsedState.nonce,
			this._csrfProtection.nonceSigningSecret,
		);

		if (!signaturesMatch(calculatedHmac, nonceHmac)) {
			throw new Error('Nonce signature mismatch');
		}

		if (!isNonceFresh(parsedState.nonce)) {
			throw new Error('Nonce is expired or has an invalid timestamp');
		}
	}

	/**
	 * Name of a CSRF cookie. Browsers that enforce cookie prefixes accept a
	 * `__Host-` cookie only from a secure origin, with Secure, Path=/ and no
	 * Domain, so a sibling subdomain or a network attacker can't plant one
	 * (cookie tossing), as long as the name is matched as the browser sent it
	 * (see _getCSRFTokensFromCookie). That's why these cookies always use
	 * Path=/ (CSRF_COOKIE_PATH), whatever cookiePath is.
	 */
	_getCSRFCookieName(suffix: keyof CSRFTokens): string {
		return `__Host-${this._cookieBase}.${suffix}`;
	}

	/**
	 * Set-Cookie headers that delete the CSRF cookies, with the same name, path
	 * and (no) domain as when they are set.
	 */
	_getExpiredCSRFCookies(): string[] {
		const cookieAttributes: CookieAttributes = {
			expires: new Date(),
			secure: true,
			httpOnly: this._httpOnly,
			sameSite: this._sameSite,
			path: CSRF_COOKIE_PATH,
		};
		return [
			PKCE_COOKIE_NAME_SUFFIX,
			NONCE_COOKIE_NAME_SUFFIX,
			NONCE_HMAC_COOKIE_NAME_SUFFIX,
		].map((suffix) =>
			serializeCookie(this._getCSRFCookieName(suffix), '', cookieAttributes),
		);
	}

	_getOverridenCookieAttributes(
		cookieAttributes: CookieAttributes = {},
		cookieType: CookieType,
	): CookieAttributes {
		const res = { ...cookieAttributes };

		const overrides = this._cookieSettingsOverrides?.[cookieType];
		if (overrides) {
			if (overrides.httpOnly !== undefined) {
				res.httpOnly = overrides.httpOnly;
			}
			if (overrides.sameSite !== undefined) {
				res.sameSite = overrides.sameSite;
			}
			if (overrides.path !== undefined) {
				res.path = overrides.path;
			}
			if (overrides.expirationDays !== undefined) {
				res.expires = new Date(Date.now() + overrides.expirationDays * 864e5);
			}
		}
		this._logger.debug({
			msg: 'Cookie settings overriden',
			cookieAttributes,
			cookieType,
			cookieSettingsOverrides: this._cookieSettingsOverrides,
		});
		return res;
	}

	/**
	 * Create a Lambda@Edge redirection response to set the tokens on the user's browser cookies.
	 * @param  {Object} tokens   Cognito User Pool tokens.
	 * @param  {String} domain   Website domain.
	 * @param  {String} path     Relative path to the requested object.
	 * @return Lambda@Edge response.
	 */
	async _getRedirectResponse(
		tokens: Tokens,
		domain: string,
		path: string,
	): Promise<CloudFrontResultResponse> {
		const decoded = await this._jwtVerifier.verify(tokens.idToken as string);
		const username = decoded['cognito:username'];
		const usernameBase = `${this._cookieBase}.${username}`;
		const cookieDomain = getCookieDomain(
			domain,
			this._disableCookieDomain,
			this._cookieDomain,
		);
		const cookieAttributes: CookieAttributes = {
			domain: cookieDomain,
			expires: new Date(Date.now() + this._cookieExpirationDays * 864e5),
			secure: true,
			httpOnly: this._httpOnly,
			sameSite: this._sameSite,
			path: this._cookiePath,
		};
		const cookies = [
			serializeCookie(
				`${usernameBase}.accessToken`,
				tokens.accessToken as string,
				this._getOverridenCookieAttributes(cookieAttributes, 'accessToken'),
			),
			serializeCookie(
				`${usernameBase}.idToken`,
				tokens.idToken as string,
				this._getOverridenCookieAttributes(cookieAttributes, 'idToken'),
			),
			...(tokens.refreshToken
				? [
						serializeCookie(
							`${usernameBase}.refreshToken`,
							tokens.refreshToken,
							this._getOverridenCookieAttributes(
								cookieAttributes,
								'refreshToken',
							),
						),
					]
				: []),
			serializeCookie(
				`${usernameBase}.tokenScopesString`,
				'phone email profile openid aws.cognito.signin.user.admin',
				cookieAttributes,
			),
			serializeCookie(
				`${this._cookieBase}.LastAuthUser`,
				username,
				cookieAttributes,
			),
		];

		if (this._csrfProtection) {
			cookies.push(...this._getExpiredCSRFCookies());
		}

		const response: CloudFrontResultResponse = {
			status: '302',
			headers: {
				location: [
					{
						key: 'Location',
						value:
							'https://' + domain + (path.startsWith('/') ? '' : '/') + path,
					},
				],
				'cache-control': [
					{
						key: 'Cache-Control',
						value: 'no-cache, no-store, max-age=0, must-revalidate',
					},
				],
				pragma: [
					{
						key: 'Pragma',
						value: 'no-cache',
					},
				],
				'set-cookie': cookies.map((c) => ({ key: 'Set-Cookie', value: c })),
			},
		};

		this._logger.debug({ msg: 'Generated set-cookie response', response });

		return response;
	}

	/**
	 * Extract value of the authentication token from the request cookies.
	 * @param  {Array}  cookieHeaders 'Cookie' request headers.
	 * @return {Tokens} Extracted id token or access token. Null if not found.
	 */
	_getTokensFromCookie(
		cookieHeaders:
			Array<{ key?: string | undefined; value: string }> | undefined,
	): Tokens {
		if (!cookieHeaders) {
			this._logger.debug("Cookies weren't present in the request");
			throw new Error("Cookies weren't present in the request");
		}

		const cookies = cookieHeaders.flatMap((h) => parseCookies(h.value));
		this._logger.debug({
			msg: 'Extracting authentication token from request cookie',
			cookieNames: cookies.map(({ name }) => name),
		});

		const tokenCookieNamePrefix = `${this._cookieBase}.`;
		const idTokenCookieNamePostfix = '.idToken';
		const refreshTokenCookieNamePostfix = '.refreshToken';

		const tokens: Tokens = {};
		for (const { name, value } of cookies) {
			if (
				name.startsWith(tokenCookieNamePrefix) &&
				name.endsWith(idTokenCookieNamePostfix)
			) {
				tokens.idToken = value;
			}
			if (
				name.startsWith(tokenCookieNamePrefix) &&
				name.endsWith(refreshTokenCookieNamePostfix)
			) {
				tokens.refreshToken = value;
			}
		}

		if (!tokens.idToken && !tokens.refreshToken) {
			this._logger.debug(
				'Neither idToken, nor refreshToken was present in request cookies',
			);
			throw new Error(
				'Neither idToken, nor refreshToken was present in request cookies',
			);
		}

		this._logger.debug({
			msg: 'Found tokens in cookie',
			tokenNames: tokenNames(tokens),
		});
		return tokens;
	}

	/**
	 * Extract values of the CSRF tokens from the request cookies.
	 * @param  {Array}  cookieHeaders 'Cookie' request headers.
	 * @return {CSRFTokens} Extracted CSRF Tokens from cookie.
	 */
	_getCSRFTokensFromCookie(
		cookieHeaders:
			Array<{ key?: string | undefined; value: string }> | undefined,
	): CSRFTokens {
		if (!cookieHeaders) {
			this._logger.debug("Cookies weren't present in the request");
			throw new Error("Cookies weren't present in the request");
		}

		// Browsers check the __Host- prefix on the name as it was set, so compare
		// that name: one that only decodes or trims to a CSRF cookie name (such
		// as %5F_Host-…) belongs to a cookie that a sibling subdomain or a network
		// attacker can plant.
		const cookies = cookieHeaders.flatMap((h) => parseRawCookies(h.value));
		this._logger.debug({
			msg: 'Extracting CSRF tokens from request cookie',
			cookieNames: cookies.map(({ name }) => name),
		});
		const csrfTokens: CSRFTokens = {};
		for (const suffix of [
			NONCE_COOKIE_NAME_SUFFIX,
			NONCE_HMAC_COOKIE_NAME_SUFFIX,
			PKCE_COOKIE_NAME_SUFFIX,
		]) {
			const name = this._getCSRFCookieName(suffix);
			const values = cookies.filter((c) => c.name === name);
			// Browsers that enforce the __Host- prefix keep one cookie per name for
			// this host. A second one was planted in a browser that doesn't enforce
			// it, or the request didn't come from a browser.
			if (values.length > 1) {
				throw new Error(`The request has more than one ${suffix} cookie`);
			}
			if (values.length === 1) {
				csrfTokens[suffix] = values[0].value;
			}
		}

		this._logger.debug({
			msg: 'Found CSRF tokens in cookie',
			tokenNames: tokenNames(csrfTokens),
		});
		return csrfTokens;
	}

	/**
	 * Extract the PKCE code verifier from the request cookies.
	 * @param  {Array}  cookieHeaders 'Cookie' request headers.
	 * @return {String} The code verifier. Throws if it is missing, so that a code
	 * is never exchanged without one when CSRF protection is enabled.
	 */
	_getCodeVerifierFromCookie(
		cookieHeaders:
			Array<{ key?: string | undefined; value: string }> | undefined,
	): string {
		const { pkce } = this._getCSRFTokensFromCookie(cookieHeaders);
		if (!pkce) {
			throw new Error(
				"Your browser didn't send the pkce cookie along, but it is required for security (prevent CSRF).",
			);
		}
		return pkce;
	}

	/**
	 * Extracts the redirect uri from the state param. State is base64url encoded
	 * when it is created, because the classic hosted UI decodes it before the
	 * callback (observed, not documented; see #162): a raw path's `&`, `+` or
	 * percent-escapes would change it. When CSRF protection is enabled, it holds
	 * a JSON object with the redirect uri and the nonce; otherwise, it holds the
	 * path to return to. Without CSRF protection, anyone can set state, so a path
	 * that doesn't start with `/` or contains control characters is replaced by
	 * `/`.
	 * @param {string} state
	 * @returns {string}
	 */
	_getRedirectUriFromState(state: string): string {
		if (this._csrfProtection) {
			const parsedState = JSON.parse(
				Buffer.from(urlSafe.parse(state), 'base64').toString(),
			) as { redirect_uri: string; nonce?: string };
			this._logger.debug({
				msg: 'Parsed state param to extract redirect uri',
				parsedState,
			});
			return parsedState.redirect_uri;
		}
		// Up to 1.5.5, state held the return path itself: request.uri, which
		// always starts with `/`, a character base64url never contains, plus the
		// query string. Accept it for logins started before the upgrade.
		let redirectPath = '';
		if (typeof state === 'string' && state.startsWith('/')) {
			redirectPath = state;
		} else if (typeof state === 'string' && /^[A-Za-z0-9_-]+$/.test(state)) {
			redirectPath = Buffer.from(urlSafe.parse(state), 'base64').toString();
		}
		// eslint-disable-next-line no-control-regex
		if (!redirectPath.startsWith('/') || /[\x00-\x1f\x7f]/.test(redirectPath)) {
			this._logger.debug({
				msg: 'Invalid state param, redirecting to /',
				state,
			});
			return '/';
		}
		return redirectPath;
	}

	async _revokeTokens(tokens: Tokens) {
		const authorization = this._getAuthorization();
		const revokeRequest = {
			url: `https://${this._userPoolDomain}/oauth2/revoke`,
			method: 'POST',
			headers: {
				'Content-Type': 'application/x-www-form-urlencoded',
				...(authorization && { Authorization: `Basic ${authorization}` }),
			},
			data: stringify({
				client_id: this._userPoolAppId,
				token: tokens.refreshToken,
			}),
		} as const;
		this._logger.debug({
			msg: 'Revoking refreshToken...',
			// Not the request: it holds the client secret and the refresh token
			url: revokeRequest.url,
		});
		return axios
			.request(revokeRequest)
			.then(() => {
				this._logger.debug('Revoked refreshToken');
			})
			.catch((reason: unknown) => {
				const err = withoutRequest(reason);
				this._logger.error({
					msg: 'Unable to revoke refreshToken',
					url: revokeRequest.url,
					err,
				});
				throw err;
			});
	}

	async _clearCookies(
		event: CloudFrontRequestEvent,
		tokens: Tokens = {},
	): Promise<CloudFrontResultResponse> {
		this._logger.info({
			msg: 'Clearing cookies...',
			path: event.Records[0].cf.request.uri,
		});
		const { request } = event.Records[0].cf;
		const cfDomain = request.headers.host[0].value;
		const requestParams = parse(request.querystring);
		const redirectURI =
			this._logoutConfiguration?.logoutRedirectUri ||
			(requestParams.redirect_uri as string) ||
			`https://${cfDomain}`;

		const cookieDomain = getCookieDomain(
			cfDomain,
			this._disableCookieDomain,
			this._cookieDomain,
		);
		const cookieAttributes: CookieAttributes = {
			domain: cookieDomain,
			expires: new Date(),
			secure: true,
			httpOnly: this._httpOnly,
			sameSite: this._sameSite,
			path: this._cookiePath,
		};

		let responseCookies: string[] = [];
		try {
			const decoded = await this._jwtVerifier.verify(tokens.idToken as string);
			const username = decoded['cognito:username'];
			this._logger.info({
				msg: 'Token verified. Clearing cookies...',
				username,
			});

			const usernameBase = `${this._cookieBase}.${username}`;
			responseCookies = [
				serializeCookie(`${usernameBase}.accessToken`, '', cookieAttributes),
				serializeCookie(`${usernameBase}.idToken`, '', cookieAttributes),
				...(tokens.refreshToken
					? [
							serializeCookie(
								`${usernameBase}.refreshToken`,
								'',
								cookieAttributes,
							),
						]
					: []),
				serializeCookie(
					`${usernameBase}.tokenScopesString`,
					'',
					cookieAttributes,
				),
				serializeCookie(
					`${this._cookieBase}.LastAuthUser`,
					'',
					cookieAttributes,
				),
			];
		} catch (_err) {
			this._logger.info({
				msg: 'Unable to verify token. Inferring data from request cookies and clearing them...',
			});
			const requestCookies = getCookieHeaders(request).flatMap((h) =>
				parseCookies(h.value),
			);
			for (const { name } of requestCookies) {
				if (name.startsWith(this._cookieBase)) {
					responseCookies.push(serializeCookie(name, '', cookieAttributes));
				}
			}
		}
		if (this._csrfProtection) {
			responseCookies.push(...this._getExpiredCSRFCookies());
		}

		const response: CloudFrontResultResponse = {
			status: '302',
			headers: {
				location: [
					{
						key: 'Location',
						value: redirectURI,
					},
				],
				'cache-control': [
					{
						key: 'Cache-Control',
						value: 'no-cache, no-store, max-age=0, must-revalidate',
					},
				],
				pragma: [
					{
						key: 'Pragma',
						value: 'no-cache',
					},
				],
				'set-cookie': responseCookies.map((c) => ({
					key: 'Set-Cookie',
					value: c,
				})),
			},
		};

		this._logger.debug({ msg: 'Generated set-cookie response', response });

		return response;
	}

	/**
	 * Get the path of a request, with its query string if it has one.
	 * @param  {CloudFrontRequest}  request The original request
	 * @return {string} The request URI, followed by `?` and the query string if not empty.
	 */
	_getRequestPath(request: CloudFrontRequest): string {
		return request.querystring
			? `${request.uri}?${request.querystring}`
			: request.uri;
	}

	/**
	 * Get redirect to cognito userpool response
	 * @param  {CloudFrontRequest}  request The original request
	 * @param  {string}  redirectURI Redirection URI.
	 * @return {CloudFrontResultResponse} Redirect response.
	 */
	_getRedirectToCognitoUserPoolResponse(
		request: CloudFrontRequest,
		redirectURI: string,
	): CloudFrontResultResponse {
		const redirectPath = this._getRequestPath(request);

		let csrfTokens: CSRFTokens = {};
		let state: string | undefined;
		if (this._csrfProtection) {
			csrfTokens = generateCSRFTokens(
				redirectPath,
				this._csrfProtection.nonceSigningSecret,
			);
			state = csrfTokens.state;
		} else {
			// base64url, so that the classic hosted UI decoding state before the
			// callback cannot change it (see _getRedirectUriFromState).
			state = urlSafe.stringify(Buffer.from(redirectPath).toString('base64'));
		}

		const params = new URLSearchParams({
			redirect_uri: redirectURI,
			response_type: 'code',
			client_id: this._userPoolAppId,
		});

		if (state) {
			params.append('state', state);
		}

		if (this._csrfProtection && csrfTokens.pkceHash) {
			params.append('code_challenge', csrfTokens.pkceHash);
			params.append('code_challenge_method', 'S256');
		}

		const userPoolUrl = `https://${this._userPoolDomain}/authorize?${params}`;

		this._logger.debug(
			`Redirecting user to Cognito User Pool URL ${userPoolUrl}`,
		);

		let cookies: string[] | undefined;
		if (this._csrfProtection) {
			const cookieAttributes: CookieAttributes = {
				expires: new Date(Date.now() + 10 * 60 * 1000),
				secure: true,
				httpOnly: this._httpOnly,
				sameSite: this._sameSite,
				path: CSRF_COOKIE_PATH,
			};
			cookies = [
				serializeCookie(
					this._getCSRFCookieName(PKCE_COOKIE_NAME_SUFFIX),
					csrfTokens.pkce || '',
					cookieAttributes,
				),
				serializeCookie(
					this._getCSRFCookieName(NONCE_COOKIE_NAME_SUFFIX),
					csrfTokens.nonce || '',
					cookieAttributes,
				),
				serializeCookie(
					this._getCSRFCookieName(NONCE_HMAC_COOKIE_NAME_SUFFIX),
					csrfTokens.nonceHmac || '',
					cookieAttributes,
				),
			];
		}

		const response: CloudFrontResultResponse = {
			status: '302',
			headers: {
				location: [
					{
						key: 'Location',
						value: userPoolUrl,
					},
				],
				'cache-control': [
					{
						key: 'Cache-Control',
						value: 'no-cache, no-store, max-age=0, must-revalidate',
					},
				],
				pragma: [
					{
						key: 'Pragma',
						value: 'no-cache',
					},
				],
				...(cookies
					? {
							'set-cookie': cookies.map((c) => ({
								key: 'Set-Cookie',
								value: c,
							})),
						}
					: {}),
			},
		};

		return response;
	}

	/**
	 * Handle Lambda@Edge event:
	 *   * if authentication cookie is present and valid: forward the request
	 *   * if authentication cookie is invalid, but refresh token is present: set cookies with refreshed tokens
	 *   * if ?code=<grant code> is present: set cookies with new tokens
	 *   * else redirect to the Cognito UserPool to authenticate the user
	 * @param  {Object}  event Lambda@Edge event.
	 * @return {Promise} CloudFront response.
	 */
	async handle(
		event: CloudFrontRequestEvent,
	): Promise<CloudFrontResultResponse | CloudFrontRequest> {
		this._logger.debug({ msg: 'Handling Lambda@Edge event', event });

		const { request } = event.Records[0].cf;
		const cfDomain = request.headers.host[0].value;
		const redirectURI = this._parseAuthPath
			? `https://${cfDomain}/${this._parseAuthPath}`
			: `https://${cfDomain}`;

		try {
			const tokens = this._getTokensFromCookie(request.headers.cookie);
			if (
				this._logoutConfiguration &&
				request.uri.startsWith(this._logoutConfiguration.logoutUri)
			) {
				this._logger.info({
					msg: 'Revoking tokens',
					tokenNames: tokenNames(tokens),
				});
				await this._revokeTokens(tokens);

				this._logger.info({ msg: 'Revoked tokens. Clearing cookies' });
				return await this._clearCookies(event, tokens);
			}
			try {
				this._logger.debug('Verifying id token...');
				const user = await this._jwtVerifier.verify(tokens.idToken as string);
				// Not the whole payload: its claims can include personal data, such
				// as the email address and phone number.
				this._logger.info({
					msg: 'Forwarding request',
					path: request.uri,
					username: user['cognito:username'],
					sub: user.sub,
				});
				return request;
			} catch (err) {
				this._logger.info({
					msg: 'Token verification failed',
					tokenNames: tokenNames(tokens),
				});
				if (tokens.refreshToken) {
					this._logger.debug({
						msg: 'Verifying idToken failed, verifying refresh token instead...',
						err,
					});
					return await this._fetchTokensFromRefreshToken(
						redirectURI,
						tokens.refreshToken,
					).then((tokens) =>
						this._getRedirectResponse(
							tokens,
							cfDomain,
							this._getRequestPath(request),
						),
					);
				} else {
					throw err;
				}
			}
		} catch (err) {
			if (
				this._logoutConfiguration &&
				request.uri.startsWith(this._logoutConfiguration.logoutUri)
			) {
				this._logger.info({ msg: 'Clearing cookies', path: cfDomain });
				return this._clearCookies(event);
			}
			this._logger.debug("User isn't authenticated: %s", err);

			const requestParams = parse(request.querystring);
			if (requestParams.code) {
				if (this._csrfProtection) {
					// Same check as in handleParseAuth, before exchanging the code
					try {
						this._validateCSRFCookies(request);
					} catch (csrfErr) {
						// The response stays generic: error details are for the logs only.
						this._logger.debug({
							msg: 'Invalid CSRF cookies, not exchanging the code for tokens',
							err: csrfErr instanceof Error ? csrfErr.message : String(csrfErr),
						});
						return { ...BAD_REQUEST_RESPONSE };
					}
				}
				try {
					const tokens = await this._fetchTokensFromCode(
						redirectURI,
						requestParams.code as string,
						this._csrfProtection
							? this._getCodeVerifierFromCookie(request.headers.cookie)
							: undefined,
					);
					return await this._getRedirectResponse(
						tokens,
						cfDomain,
						this._getRedirectUriFromState(requestParams.state as string),
					);
				} catch (exchangeErr) {
					// As in handleParseAuth, e.g. for a code that was already used: the
					// response stays generic, error details are for the logs only.
					this._logger.debug({
						msg: 'Unable to exchange code for tokens',
						err: exchangeErr,
					});
					return { ...BAD_REQUEST_RESPONSE };
				}
			} else {
				return this._getRedirectToCognitoUserPoolResponse(request, redirectURI);
			}
		}
	}

	/**
	 *
	 * 1. If the token cookies are present in the request, send users to the redirect_uri
	 * 2. If cookies are not present, initiate the authentication flow
	 *
	 * @param event Event that triggers this Lambda function
	 * @returns Lambda response
	 */
	async handleSignIn(
		event: CloudFrontRequestEvent,
	): Promise<CloudFrontResultResponse> {
		this._logger.debug({ msg: 'Handling Lambda@Edge event', event });

		const { request } = event.Records[0].cf;
		const requestParams = parse(request.querystring);
		const cfDomain = request.headers.host[0].value;
		const redirectURI =
			(requestParams.redirect_uri as string) || `https://${cfDomain}`;

		try {
			const tokens = this._getTokensFromCookie(request.headers.cookie);

			this._logger.debug('Verifying id token...');
			const user = await this._jwtVerifier.verify(tokens.idToken as string);

			this._logger.info({
				msg: 'Redirecting user to',
				path: redirectURI,
				username: user['cognito:username'],
				sub: user.sub,
			});
			return {
				status: '302',
				headers: {
					location: [
						{
							key: 'Location',
							value: redirectURI,
						},
					],
				},
			};
		} catch (err) {
			this._logger.debug("User isn't authenticated: %s", err);
			return this._getRedirectToCognitoUserPoolResponse(
				request,
				this._parseAuthPath
					? `https://${cfDomain}/${this._parseAuthPath}`
					: redirectURI,
			);
		}
	}

	/**
	 *
	 * Handler that performs OAuth token exchange -- exchanges the authorization
	 * code obtained from the query parameter from server for tokens -- and sets
	 * tokens as cookies. This is done after performing CSRF checks, by verifying
	 * that the information encoded in the state query parameter is related to the
	 * one stored in the cookies.
	 *
	 * @param event Event that triggers this Lambda function
	 * @returns Lambda response
	 */
	async handleParseAuth(
		event: CloudFrontRequestEvent,
	): Promise<CloudFrontResultResponse> {
		this._logger.debug({ msg: 'Handling Lambda@Edge event', event });

		const { request } = event.Records[0].cf;
		const cfDomain = request.headers.host[0].value;
		const requestParams = parse(request.querystring);

		// A configuration error, not a bad request: reject, so that the Lambda
		// runtime logs it whatever logLevel is
		if (!this._parseAuthPath) {
			throw new Error('parseAuthPath is not set');
		}

		try {
			const redirectURI = `https://${cfDomain}/${this._parseAuthPath}`;
			if (requestParams.code) {
				let codeVerifier: string | undefined;
				if (this._csrfProtection) {
					this._validateCSRFCookies(request);
					codeVerifier = this._getCodeVerifierFromCookie(
						request.headers.cookie,
					);
				}
				const tokens = await this._fetchTokensFromCode(
					redirectURI,
					requestParams.code as string,
					codeVerifier,
				);
				const location = this._getRedirectUriFromState(
					requestParams.state as string,
				);

				return await this._getRedirectResponse(tokens, cfDomain, location);
			} else {
				this._logger.debug({ msg: 'Code param not found', requestParams });
				throw new Error('OAuth code parameter not found');
			}
		} catch (err) {
			// The response stays generic: error details are for the logs only.
			this._logger.debug({ msg: 'Unable to exchange code for tokens', err });
			return { ...BAD_REQUEST_RESPONSE };
		}
	}

	/**
	 *
	 * Uses the refreshToken present in the cookies to get a new set of tokens
	 * from the authorization server. After fetching the tokens, they are sent
	 * back to the client as cookies.
	 *
	 * @param event Event that triggers this Lambda function
	 * @returns Lambda response
	 */
	async handleRefreshToken(
		event: CloudFrontRequestEvent,
	): Promise<CloudFrontResultResponse> {
		this._logger.debug({ msg: 'Handling Lambda@Edge event', event });

		const { request } = event.Records[0].cf;
		const cfDomain = request.headers.host[0].value;
		const requestParams = parse(request.querystring);
		const redirectURI =
			(requestParams.redirect_uri as string) || `https://${cfDomain}`;

		try {
			let tokens = this._getTokensFromCookie(request.headers.cookie);

			this._logger.debug('Verifying id token...');
			const user = await this._jwtVerifier.verify(tokens.idToken as string);

			this._logger.debug({
				msg: 'Refreshing tokens...',
				username: user['cognito:username'],
				sub: user.sub,
			});
			tokens = await this._fetchTokensFromRefreshToken(
				redirectURI,
				tokens.refreshToken as string,
			);

			this._logger.debug({
				msg: 'Refreshed tokens...',
				username: user['cognito:username'],
				sub: user.sub,
			});
			return await this._getRedirectResponse(tokens, cfDomain, redirectURI);
		} catch (err) {
			this._logger.debug("User isn't authenticated: %s", err);
			return this._getRedirectToCognitoUserPoolResponse(
				request,
				this._parseAuthPath
					? `https://${cfDomain}/${this._parseAuthPath}`
					: redirectURI,
			);
		}
	}

	/**
	 *
	 * Revokes the refreshToken (which also invalidates the accessToken obtained
	 * using that refreshToken) and clears the cookies. Even if the revoke
	 * operation fails, clear cookies based on the cookie names present in the
	 * request headers.
	 *
	 * @param event Event that triggers this Lambda function
	 * @returns Lambda response
	 */
	async handleSignOut(
		event: CloudFrontRequestEvent,
	): Promise<CloudFrontResultResponse> {
		this._logger.debug({ msg: 'Handling Lambda@Edge event', event });

		const { request } = event.Records[0].cf;
		const requestParams = parse(request.querystring);
		const cfDomain = request.headers.host[0].value;
		const redirectURI =
			(requestParams.redirect_uri as string) || `https://${cfDomain}`;

		try {
			const tokens = this._getTokensFromCookie(request.headers.cookie);

			this._logger.info({
				msg: 'Revoking tokens',
				tokenNames: tokenNames(tokens),
			});
			await this._revokeTokens(tokens);

			this._logger.info({ msg: 'Revoked tokens. Clearing cookies...' });
			return await this._clearCookies(event, tokens);
		} catch (_err) {
			this._logger.info({
				msg: 'Unable to revoke tokens. Clearing cookies...',
				path: redirectURI,
			});
			return this._clearCookies(event);
		}
	}
}
