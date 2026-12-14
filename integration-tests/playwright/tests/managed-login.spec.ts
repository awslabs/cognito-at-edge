/**
 * Integration test: Managed Login
 *
 * Same configuration as basic-auth, but the user pool domain uses Cognito's
 * managed login instead of the classic hosted UI. Runs the login flow and the
 * shared session tests, including the deep link with a query string, against
 * the managed login pages.
 */
import { test, expect } from '../fixtures';
import { CognitoLoginPage } from '../pages/cognito-login-page';
import { getAuthCookies } from '../utils/cookie-helpers';
import { describeSessionTests } from './session-tests';
import { loginAt } from '../utils/auth-flows';

test.describe('Managed Login Authentication Flow', () => {
	test('unauthenticated user is redirected to Cognito login', async ({
		page,
		infrastructure,
	}) => {
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});
		await new CognitoLoginPage(page).assertOnLoginPage();
	});

	test('user can authenticate and access protected content', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		await loginAt(page, infrastructure, testUser);
		await expect(page.locator('h1')).toContainText('Hello World');

		const cookies = await getAuthCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(cookies.idToken).toBeTruthy();
		expect(cookies.accessToken).toBeTruthy();
		expect(cookies.refreshToken).toBeTruthy();
		expect(cookies.lastAuthUser).toBe(testUser.sub);
	});
});

describeSessionTests();
