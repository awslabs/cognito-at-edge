/**
 * Helpers for multi-step authentication flows: logging in, tampering with the
 * session cookies, and sending requests without following redirects so a test
 * can inspect what the Lambda@Edge handler returned.
 */
import { APIResponse, BrowserContext, Page, expect } from '@playwright/test';
import type { InfrastructureInfo, TestUser } from '../fixtures';
import { CognitoLoginPage } from '../pages/cognito-login-page';
import { getAuthCookies, getLiveCookies } from './cookie-helpers';

const COGNITO_COOKIE_PREFIX = 'CognitoIdentityServiceProvider.';

/** Open `path` on the distribution, log in, and wait to land back on it. */
export async function loginAt(
	page: Page,
	infrastructure: InfrastructureInfo,
	testUser: TestUser,
	path = '/',
): Promise<void> {
	await page.goto(`${infrastructure.distributionUrl}${path}`, {
		waitUntil: 'domcontentloaded',
	});
	await new CognitoLoginPage(page).login(testUser.username, testUser.password);
	await page.waitForURL(`${infrastructure.distributionUrl}/**`, {
		timeout: 30000,
	});
}

/**
 * Assert that the user is signed in: the page shows the protected content,
 * and the id, access and refresh token cookies and LastAuthUser are set.
 */
export async function expectSignedIn(
	page: Page,
	infrastructure: InfrastructureInfo,
	testUser: TestUser,
): Promise<void> {
	await expect(page.locator('h1')).toContainText('Hello World');

	const cookies = await getAuthCookies(
		page.context(),
		infrastructure.distributionUrl,
	);
	expect(cookies.idToken).toBeTruthy();
	expect(cookies.accessToken).toBeTruthy();
	expect(cookies.refreshToken).toBeTruthy();
	expect(cookies.lastAuthUser).toBe(testUser.sub);
}

/**
 * Replace the idToken cookie's signature so token verification fails, while
 * keeping the other cookies (including the refresh token) intact.
 */
export async function corruptIdToken(
	context: BrowserContext,
	url: string,
): Promise<void> {
	const cookies = await getLiveCookies(context, url);
	const idToken = cookies.find(
		(c) =>
			c.name.startsWith(COGNITO_COOKIE_PREFIX) && c.name.endsWith('.idToken'),
	);
	expect(idToken, 'idToken cookie to be set').toBeDefined();
	if (!idToken) return;

	const [header, payload] = idToken.value.split('.');
	await context.addCookies([
		{ ...idToken, value: `${header}.${payload}.invalid-signature` },
	]);
}

/**
 * Replace the refreshToken cookie's value so Cognito rejects it, while keeping
 * the other cookies (including a valid id token) intact.
 */
export async function corruptRefreshToken(
	context: BrowserContext,
	url: string,
): Promise<void> {
	const cookies = await getLiveCookies(context, url);
	const refreshToken = cookies.find(
		(c) =>
			c.name.startsWith(COGNITO_COOKIE_PREFIX) &&
			c.name.endsWith('.refreshToken'),
	);
	expect(refreshToken, 'refreshToken cookie to be set').toBeDefined();
	if (!refreshToken) return;

	await context.addCookies([
		{ ...refreshToken, value: 'invalid-refresh-token' },
	]);
}

/** GET a path on the distribution with the context's cookies, without following redirects. */
export async function getWithoutRedirect(
	context: BrowserContext,
	infrastructure: InfrastructureInfo,
	path = '/',
): Promise<APIResponse> {
	return context.request.get(`${infrastructure.distributionUrl}${path}`, {
		maxRedirects: 0,
	});
}

/** Assert that a response redirects to the Cognito hosted UI. */
export function expectRedirectToCognito(response: APIResponse): void {
	expect(response.status()).toBe(302);
	expect(new URL(response.headers().location).hostname).toMatch(
		/\.amazoncognito\.com$/,
	);
}

/** Names of the cookies a response sets, from its Set-Cookie headers. */
export function setCookieNames(response: APIResponse): string[] {
	return response
		.headersArray()
		.filter((h) => h.name.toLowerCase() === 'set-cookie')
		.map((h) => h.value.split('=')[0]);
}

/**
 * Open `path` on the distribution and log in, but stop before the browser
 * follows Cognito's redirect back to the distribution. Returns that callback
 * URL (with `code` and `state`), so a test can send the callback itself, with
 * whatever changes it needs. The browser keeps the cookies set before login.
 *
 * Playwright doesn't route the targets of redirects, so this intercepts the
 * login form POST to Cognito instead and fetches it without following its
 * redirect. Written for the classic hosted UI, whose form POSTs to `/login`
 * and gets a 302 to the callback; not tried with managed login.
 */
export async function loginUntilCallback(
	page: Page,
	infrastructure: InfrastructureInfo,
	testUser: TestUser,
	path = '/',
): Promise<URL> {
	return loginFrom(
		page,
		infrastructure,
		testUser,
		`${infrastructure.distributionUrl}${path}`,
	);
}

/**
 * Like loginUntilCallback, but log in through Cognito's /authorize without the
 * code_challenge the distribution sends: Cognito still issues a code. The
 * page keeps the CSRF cookies of this login.
 */
export async function loginWithoutCodeChallenge(
	page: Page,
	infrastructure: InfrastructureInfo,
	testUser: TestUser,
): Promise<URL> {
	const redirect = await getWithoutRedirect(page.context(), infrastructure);
	expectRedirectToCognito(redirect);
	const authorize = new URL(redirect.headers().location);
	expect(authorize.searchParams.get('code_challenge')).toBeTruthy();
	authorize.searchParams.delete('code_challenge');
	authorize.searchParams.delete('code_challenge_method');
	const callback = await loginFrom(
		page,
		infrastructure,
		testUser,
		authorize.toString(),
	);
	expect(callback.searchParams.get('code')).toBeTruthy();
	return callback;
}

/** Open `startUrl`, log in and return the callback URL (see loginUntilCallback). */
async function loginFrom(
	page: Page,
	infrastructure: InfrastructureInfo,
	testUser: TestUser,
	startUrl: string,
): Promise<URL> {
	let resolveCallback!: (url: URL) => void;
	let rejectCallback!: (error: unknown) => void;
	const callback = new Promise<URL>((resolve, reject) => {
		resolveCallback = resolve;
		rejectCallback = reject;
	});
	// It can reject while login() is still running; the race below reports it.
	callback.catch(() => undefined);
	await page.route(
		(url) =>
			url.hostname.endsWith('.amazoncognito.com') && url.pathname === '/login',
		async (route) => {
			if (route.request().method() !== 'POST') return route.continue();
			try {
				const response = await route.fetch({ maxRedirects: 0 });
				const location = response.headers().location;
				if (response.status() !== 302 || !location) {
					// Without the query string, which can hold an authorization code.
					const target = location
						? new URL(location, response.url()).pathname
						: 'none';
					throw new Error(
						`Expected Cognito to answer the login POST with a 302, got ${response.status()} (Location path: ${target})`,
					);
				}
				resolveCallback(new URL(location));
				await route.fulfill({ status: 200, body: 'Callback captured' });
			} catch (error) {
				rejectCallback(error);
				await route.abort().catch(() => undefined);
			}
		},
	);

	await page.goto(startUrl, { waitUntil: 'domcontentloaded' });
	await new CognitoLoginPage(page).login(testUser.username, testUser.password);

	// Fail with a clear message, instead of at the test timeout, if the login
	// POST never reaches the route.
	let timer: NodeJS.Timeout | undefined;
	const timeout = new Promise<never>((_, reject) => {
		timer = setTimeout(() => {
			reject(new Error('Timed out waiting for the login POST to Cognito'));
		}, 30000);
	});
	try {
		const url = await Promise.race([callback, timeout]);
		expect(url.origin).toBe(infrastructure.distributionUrl);
		return url;
	} finally {
		clearTimeout(timer);
	}
}

/** Decode a `state` parameter as cognito-at-edge encodes it with CSRF protection on. */
export function decodeCsrfState(state: string): {
	nonce?: string;
	redirect_uri?: string;
} {
	return JSON.parse(Buffer.from(state, 'base64url').toString()) as {
		nonce?: string;
		redirect_uri?: string;
	};
}

/** Encode a `state` parameter the way cognito-at-edge does with CSRF protection on. */
export function encodeCsrfState(state: object): string {
	return Buffer.from(JSON.stringify(state)).toString('base64url');
}
