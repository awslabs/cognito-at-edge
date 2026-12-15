/**
 * Session tests shared by every scenario: refreshing an invalid id token,
 * returning to a deep link after login, and logging out. Every scenario must
 * set logoutConfiguration with logoutUri '/logout' and logoutRedirectUri '/'. Each scenario's spec file calls
 * `describeSessionTests()` so these run against its own distribution.
 */
import { test, expect } from '../fixtures';
import { SCENARIOS } from '../../scenarios';
import { getAuthCookies } from '../utils/cookie-helpers';
import {
	corruptIdToken,
	expectRedirectToCognito,
	getWithoutRedirect,
	loginAt,
	setCookieNames,
} from '../utils/auth-flows';

export function describeSessionTests(): void {
	test.describe('Session', () => {
		test('refreshes the session with the refresh token when the id token is invalid', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			await loginAt(page, infrastructure, testUser);
			const before = await getAuthCookies(
				page.context(),
				infrastructure.distributionUrl,
			);
			await corruptIdToken(page.context(), infrastructure.distributionUrl);

			// The handler redirects back to the same path with fresh cookies,
			// instead of sending the user to the Cognito login page.
			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				'/',
			);
			expect(response.status()).toBe(302);
			expect(response.headers().location).toBe(
				`${infrastructure.distributionUrl}/`,
			);
			expect(setCookieNames(response)).toContainEqual(
				expect.stringMatching(/\.idToken$/),
			);

			const after = await getAuthCookies(
				page.context(),
				infrastructure.distributionUrl,
			);
			// Assert on booleans, so a failure cannot print token values into
			// the logs and the report.
			expect(after.idToken, 'idToken cookie to be set').toBeTruthy();
			expect(
				after.idToken !== before.idToken,
				'idToken cookie to be replaced with a new token',
			).toBe(true);

			await page.goto(infrastructure.distributionUrl, {
				waitUntil: 'domcontentloaded',
			});
			await expect(page.locator('h1')).toContainText('Hello World');
		});

		test('keeps the query string when refreshing the session', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			// Known bug: handle() redirects to request.uri after a refresh,
			// dropping the query string (login keeps it, through `state`).
			// https://github.com/awslabs/cognito-at-edge/issues/110. Remove this
			// line once that issue is fixed.
			test.fail();

			await loginAt(page, infrastructure, testUser);
			await corruptIdToken(page.context(), infrastructure.distributionUrl);

			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				'/index.html?x=1&y=two',
			);
			expect(response.status()).toBe(302);
			expect(response.headers().location).toBe(
				`${infrastructure.distributionUrl}/index.html?x=1&y=two`,
			);
		});

		test('returns to the original path and query string after login', async ({
			page,
			infrastructure,
			testUser,
		}, testInfo) => {
			const scenario = SCENARIOS.find(
				(s) => s.testScenario === testInfo.project.name,
			);
			// Known bug: the classic hosted UI decodes `state` in the callback,
			// so the `&` in the original query string splits it and only `?x=1`
			// comes back. Managed login returns `state` unchanged, and with
			// csrfProtection `state` is base64url, which decoding leaves intact.
			// https://github.com/awslabs/cognito-at-edge/issues/162. Remove this
			// line once that issue is fixed.
			test.fail(!scenario?.managedLogin && !scenario?.csrfProtection);
			// Known bug: with csrfProtection, `state` holds the callback URL
			// instead of the requested path, so login ends on
			// `/https://<domain>`. https://github.com/awslabs/cognito-at-edge/issues/108.
			// Remove this line once that issue is fixed.
			test.fail(!!scenario?.csrfProtection);

			await loginAt(page, infrastructure, testUser, '/index.html?x=1&y=two');

			const url = new URL(page.url());
			expect(url.pathname).toBe('/index.html');
			expect(url.search).toBe('?x=1&y=two');
			await expect(page.locator('h1')).toContainText('Hello World');
		});
	});

	test.describe('Logout', () => {
		test('logout clears the session cookies and redirects to logoutRedirectUri', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			await loginAt(page, infrastructure, testUser);

			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				'/logout',
			);
			expect(response.status()).toBe(302);
			expect(response.headers().location).toBe('/');

			const cookies = await getAuthCookies(
				page.context(),
				infrastructure.distributionUrl,
			);
			// Compare the cookie names only, so a failure cannot print token
			// values into the logs and the report.
			expect(Object.keys(cookies), 'auth cookies left after logout').toEqual(
				[],
			);

			// Without cookies, the next request starts a new login.
			expectRedirectToCognito(
				await getWithoutRedirect(page.context(), infrastructure, '/'),
			);
		});

		test('logout revokes the refresh token', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			await loginAt(page, infrastructure, testUser);
			const sessionCookies = await page
				.context()
				.cookies(infrastructure.distributionUrl);

			await getWithoutRedirect(page.context(), infrastructure, '/logout');

			// Put the old cookies back with an invalid id token, so the handler
			// has to use the refresh token. It was revoked, so it must fail and
			// send the user to the login page instead of refreshing the session.
			await page.context().addCookies(sessionCookies);
			await corruptIdToken(page.context(), infrastructure.distributionUrl);
			expectRedirectToCognito(
				await getWithoutRedirect(page.context(), infrastructure, '/'),
			);
		});
	});
}
