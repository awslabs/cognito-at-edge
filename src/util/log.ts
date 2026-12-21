import axios, { AxiosError } from 'axios';
import { parse } from 'querystring';

const REDACTED = '[redacted]';

/**
 * `name=value` → `name=[redacted]`. An empty value is kept, so that empty and
 * cleared cookies still show as such. A pair without `=` is redacted whole, as
 * it can be a value.
 */
const redactCookiePair = (pair: string) => {
	const separator = pair.indexOf('=');
	if (pair.slice(separator + 1).trim() === '') {
		return pair;
	}
	return separator === -1
		? `${pair.slice(0, pair.length - pair.trimStart().length)}${REDACTED}`
		: `${pair.slice(0, separator + 1)}${REDACTED}`;
};

const redactCookieHeader = (value: string) =>
	value.split(';').map(redactCookiePair).join(';');

/** Keeps the attributes, after the first `;`. */
const redactSetCookieHeader = (value: string) => {
	const [pair, ...attributes] = value.split(';');
	return [redactCookiePair(pair), ...attributes].join(';');
};

/**
 * Replaces the value of the `code` param, unless it's empty. Its name is
 * decoded as `parse` decodes it, since that's how the handlers read it.
 */
const redactCode = (querystring: string) =>
	querystring
		.split('&')
		.map((param) => {
			const separator = param.indexOf('=');
			const name = separator === -1 ? param : param.slice(0, separator);
			return 'code' in parse(name) &&
				separator !== -1 &&
				separator < param.length - 1
				? `${name}=${REDACTED}`
				: param;
		})
		.join('&');

/**
 * Redacts the `code` param of a URL, in everything after the first `?`: the
 * request's query string, which can contain `#` (see redactCode).
 */
const redactCodeInUrl = (url: string) => {
	const query = url.indexOf('?');
	return query === -1
		? url
		: `${url.slice(0, query + 1)}${redactCode(url.slice(query + 1))}`;
};

/** Lambda@Edge headers: arrays of `{ key, value }`. */
const redactHeaders = (headers: unknown, redact: (value: string) => string) =>
	Array.isArray(headers)
		? headers.map((header: { value?: unknown } | null) =>
				typeof header?.value === 'string'
					? { ...header, value: redact(header.value) }
					: REDACTED,
			)
		: REDACTED;

/** The names of the tokens that are present, to log them without their values. */
export const tokenNames = (tokens: object) =>
	Object.entries(tokens)
		.filter(([, value]) => Boolean(value))
		.map(([name]) => name);

/**
 * pino `redact` options that keep credentials (the client secret, tokens,
 * authorization codes and PKCE code verifiers) out of the logs, at every
 * level. Values are logged as they are, under these keys, and redacted here.
 * Cookie headers, URLs and the query string keep their cookie and param
 * names, so that debug logs still show what a request had. The censor picks
 * its rule by the last key of the path, so these keys must stay distinct.
 */
export const LOG_REDACTION = {
	paths: [
		'event.Records.*.cf.request.headers.authorization',
		'event.Records.*.cf.request.headers.cookie',
		'event.Records.*.cf.request.querystring',
		'event.Records.*.cf.request.body.data',
		'response.headers["set-cookie"]',
		// A redirect back to the requested path can carry the callback's code
		'response.headers.location',
	],
	censor: (value: unknown, path: string[]): unknown => {
		switch (path[path.length - 1]) {
			case 'cookie':
				return redactHeaders(value, redactCookieHeader);
			case 'set-cookie':
				return redactHeaders(value, redactSetCookieHeader);
			case 'location':
				return redactHeaders(value, redactCodeInUrl);
			case 'querystring':
				return typeof value === 'string' ? redactCode(value) : REDACTED;
			default:
				// Credentials are strings: numbers and booleans are kept as they are
				return value === undefined ||
					value === '' ||
					typeof value === 'number' ||
					typeof value === 'boolean'
					? value
					: REDACTED;
		}
	},
};

// Causes are rarely more than a few levels deep, and can be circular
const MAX_ERROR_DEPTH = 5;
const MAX_AGGREGATED_ERRORS = 10;

/**
 * Cognito's OAuth error code of a failed request, such as invalid_grant: a
 * short identifier, unlike error_description, which isn't logged. Truncated
 * to 64 characters.
 */
const oauthError = (err: Error) => {
	const data: unknown = axios.isAxiosError(err) && err.response?.data;
	const error = (data as { error?: unknown } | undefined)?.error;
	return typeof error === 'string' ? error.slice(0, 64) : undefined;
};

/**
 * A failed request to Cognito, without the request. An axios error holds it
 * (in config, request and response), with the client secret and the code,
 * code verifier or refresh token.
 */
export class CognitoRequestError extends Error {
	readonly code?: string;
	readonly status?: number;
	readonly oauthError?: string;

	constructor(err: AxiosError) {
		super(err.message);
		this.name = 'CognitoRequestError';
		this.code = err.code;
		this.status = err.response?.status ?? err.status;
		this.oauthError = oauthError(err);
	}
}

/** The error to rethrow for a failed request to Cognito. */
export const withoutRequest = (err: unknown) =>
	axios.isAxiosError(err) ? new CognitoRequestError(err) : err;

/**
 * Only these fields of an error and of its causes are logged. The others can
 * hold credentials or claims, such as an axios error's request (in config,
 * request and response.config) or aws-jwt-verify's failedAssertion and, with
 * includeRawJwtInErrors, rawJwt.
 */
export function serializeError(err: Error, depth = 0): Record<string, unknown> {
	const { code, status } = err as { code?: unknown; status?: unknown };
	const nested = depth < MAX_ERROR_DEPTH;
	return {
		type:
			(typeof err.constructor === 'function' && err.constructor.name) ||
			err.name,
		message: err.message,
		stack: err.stack,
		...((typeof code === 'string' || typeof code === 'number') && { code }),
		...(axios.isAxiosError(err) && {
			status:
				err.response?.status ??
				(typeof status === 'number' ? status : undefined),
			oauthError: oauthError(err),
		}),
		...(err instanceof CognitoRequestError && {
			status: err.status,
			oauthError: err.oauthError,
		}),
		...(nested &&
			err.cause instanceof Error && {
				cause: serializeError(err.cause, depth + 1),
			}),
		...(nested &&
			err instanceof AggregateError &&
			Array.isArray(err.errors) && {
				errors: (err.errors as unknown[])
					.filter((e) => e instanceof Error)
					.slice(0, MAX_AGGREGATED_ERRORS)
					.map((e) => serializeError(e, depth + 1)),
			}),
	};
}

/**
 * pino `formatters.log`: errors logged under any key, not only `err`, are
 * serialized by serializeError. Only the top-level values of a log entry are
 * checked.
 */
export const serializeErrors = (entry: Record<string, unknown>) =>
	Object.values(entry).some((value) => value instanceof Error)
		? Object.fromEntries(
				Object.entries(entry).map(([key, value]) => [
					key,
					value instanceof Error ? serializeError(value) : value,
				]),
			)
		: entry;
