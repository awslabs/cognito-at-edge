/**
 * Helpers for multi-step authentication flows: logging in, tampering with the
 * session cookies, and sending requests without following redirects so a test
 * can inspect what the Lambda@Edge handler returned.
 */
import { APIResponse, BrowserContext, Page, expect } from '@playwright/test';
import type { InfrastructureInfo, TestUser } from '../fixtures';
import { CognitoLoginPage } from '../pages/cognito-login-page';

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
 * Replace the idToken cookie's signature so token verification fails, while
 * keeping the other cookies (including the refresh token) intact.
 */
export async function corruptIdToken(
	context: BrowserContext,
	url: string,
): Promise<void> {
	const cookies = await context.cookies(url);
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
