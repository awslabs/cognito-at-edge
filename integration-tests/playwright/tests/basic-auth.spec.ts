/**
 * Integration test: Basic Authentication Flow
 *
 * Tests the default cognito-at-edge configuration (no client secret), plus a
 * logoutConfiguration for the logout tests in session-tests.ts.
 * Verifies: unauthenticated redirect → Cognito login → authenticated access → cookies set.
 */
import { test, expect } from '../fixtures';
import { CognitoLoginPage } from '../pages/cognito-login-page';
import { getAuthCookies } from '../utils/cookie-helpers';
import { describeSessionTests } from './session-tests';

test.describe('Basic Authentication Flow', () => {
	test('unauthenticated user is redirected to Cognito login', async ({
		page,
		infrastructure,
	}) => {
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});

		// Should redirect to Cognito hosted UI
		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.assertOnLoginPage();
	});

	test('user can authenticate and access protected content', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		// 1. Navigate to protected page (triggers redirect to Cognito)
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});

		// 2. Login via Cognito hosted UI
		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.login(testUser.username, testUser.password);

		// 3. Should redirect back to the distribution and show content
		await page.waitForURL(`${infrastructure.distributionUrl}/**`, {
			timeout: 30000,
		});
		await expect(page.locator('h1')).toContainText('Hello World');

		// 4. Verify auth cookies are set
		const cookies = await getAuthCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(cookies.idToken).toBeTruthy();
		expect(cookies.accessToken).toBeTruthy();
		expect(cookies.refreshToken).toBeTruthy();
		expect(cookies.lastAuthUser).toBe(testUser.sub);

		// 5. Default config sets cookie domain — should have leading dot
		const allCookies = await page
			.context()
			.cookies(infrastructure.distributionUrl);
		const cognitoCookies = allCookies.filter((c) =>
			c.name.startsWith('CognitoIdentityServiceProvider.'),
		);
		expect(cognitoCookies.length).toBeGreaterThan(0);
		for (const cookie of cognitoCookies) {
			expect(cookie.domain).toMatch(/^\./);
		}
	});

	test('authenticated user can access protected content directly', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		// First authenticate
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});
		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.login(testUser.username, testUser.password);
		await page.waitForURL(`${infrastructure.distributionUrl}/**`, {
			timeout: 30000,
		});

		// Now navigate again — should NOT redirect to Cognito
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});
		await expect(page.locator('h1')).toContainText('Hello World');

		// Confirm we're still on the distribution (not Cognito)
		expect(page.url()).toContain(
			infrastructure.distributionUrl.replace('https://', ''),
		);
	});
});

describeSessionTests();
