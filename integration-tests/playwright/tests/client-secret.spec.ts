/**
 * Integration test: Authentication with Client Secret
 *
 * Tests cognito-at-edge with generateAppClientSecret=true, custom cookie settings,
 * and parseAuthPath. Logout and session tests are in session-tests.ts.
 * Verifies the same auth flow works when a client secret is involved.
 */
import { test, expect } from '../fixtures';
import { CognitoLoginPage } from '../pages/cognito-login-page';
import { getAuthCookies } from '../utils/cookie-helpers';
import { describeSessionTests } from './session-tests';

test.describe('Client Secret Authentication Flow', () => {
	test('unauthenticated user is redirected to Cognito login', async ({
		page,
		infrastructure,
	}) => {
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});

		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.assertOnLoginPage();
	});

	test('user can authenticate with client secret enabled', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		// 1. Navigate to protected page
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});

		// 2. Login via Cognito hosted UI
		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.login(testUser.username, testUser.password);

		// 3. Should redirect back through parseAuthPath and then to the app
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
	});

	test('cookies respect custom cookie settings', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		// Authenticate first
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});
		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.login(testUser.username, testUser.password);
		await page.waitForURL(`${infrastructure.distributionUrl}/**`, {
			timeout: 30000,
		});

		// Check cookie properties
		// disableCookieDomain=true → host-only cookie (no leading dot)
		const allCookies = await page
			.context()
			.cookies(infrastructure.distributionUrl);
		const cognitoCookies = allCookies.filter((c) =>
			c.name.startsWith('CognitoIdentityServiceProvider.'),
		);

		expect(cognitoCookies.length).toBeGreaterThan(0);

		for (const cookie of cognitoCookies) {
			expect(cookie.domain).not.toMatch(/^\./);
			expect(cookie.path).toBe('/');
		}
	});

	test('authenticated user can access content on subsequent visits', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		// Authenticate
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});
		const cognitoLogin = new CognitoLoginPage(page);
		await cognitoLogin.login(testUser.username, testUser.password);
		await page.waitForURL(`${infrastructure.distributionUrl}/**`, {
			timeout: 30000,
		});

		// Second visit should go straight through
		await page.goto(infrastructure.distributionUrl, {
			waitUntil: 'domcontentloaded',
		});
		await expect(page.locator('h1')).toContainText('Hello World');
		expect(page.url()).toContain(
			infrastructure.distributionUrl.replace('https://', ''),
		);
	});
});

describeSessionTests();
