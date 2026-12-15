/**
 * Utility functions for inspecting authentication cookies set by cognito-at-edge.
 */
import { BrowserContext, Cookie } from '@playwright/test';

const COGNITO_COOKIE_PREFIX = 'CognitoIdentityServiceProvider.';

export interface AuthCookies {
	idToken?: string;
	accessToken?: string;
	refreshToken?: string;
	lastAuthUser?: string;
	tokenScopesString?: string;
}

/**
 * The context's cookies for `url`, without expired ones. The library clears a
 * cookie by setting it empty with `Expires` at the current time. Chromium and
 * Firefox delete it, but WebKit keeps it: `context.cookies()` still returns
 * it, and `context.request`, which builds its Cookie header from
 * `context.cookies()`, still sends it, empty. Leaving expired cookies out
 * makes the tests see the cookies a browser treats as live.
 */
export async function getLiveCookies(
	context: BrowserContext,
	url: string,
): Promise<Cookie[]> {
	const now = Date.now() / 1000;
	return (await context.cookies(url)).filter(
		// -1 is a session cookie, which has no expiry.
		(c) => c.expires === -1 || c.expires > now,
	);
}

/** Extract cognito-at-edge auth cookies from the browser context */
export async function getAuthCookies(
	context: BrowserContext,
	url: string,
): Promise<AuthCookies> {
	const cookies = await getLiveCookies(context, url);
	const result: AuthCookies = {};

	for (const cookie of cookies) {
		if (!cookie.name.startsWith(COGNITO_COOKIE_PREFIX)) continue;

		if (cookie.name.endsWith('.idToken')) result.idToken = cookie.value;
		else if (cookie.name.endsWith('.accessToken'))
			result.accessToken = cookie.value;
		else if (cookie.name.endsWith('.refreshToken'))
			result.refreshToken = cookie.value;
		else if (cookie.name.endsWith('.LastAuthUser'))
			result.lastAuthUser = cookie.value;
		else if (cookie.name.endsWith('.tokenScopesString'))
			result.tokenScopesString = cookie.value;
	}

	return result;
}
