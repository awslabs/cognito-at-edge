/**
 * Integration test: Separate Handlers (authentication gateway setup)
 *
 * handleSignIn, handleParseAuth, handleRefreshToken and handleSignOut each run
 * on their own cache behavior (/signIn, /parseAuth, /refreshToken, /logout),
 * and the default behavior runs handle() to protect the content. The shared
 * logout tests in session-tests.ts run against handleSignOut here, since it is
 * on the logoutUri: they check that it clears the cookies and revokes the
 * refresh token.
 */
import { test, expect } from '../fixtures';
import { getAuthCookies } from '../utils/cookie-helpers';
import {
	corruptIdToken,
	corruptRefreshToken,
	expectRedirectToCognito,
	getWithoutRedirect,
	loginAt,
	setCookieNames,
} from '../utils/auth-flows';
import { describeSessionTests } from './session-tests';

const PARSE_AUTH_PATH = '/parseAuth';

/** The redirect_uri that a redirect to Cognito sends the user back to. */
function cognitoRedirectUri(location: string): string | null {
	return new URL(location).searchParams.get('redirect_uri');
}

test.describe('handleSignIn', () => {
	test('redirects an unauthenticated user to Cognito, with parseAuthPath as the callback', async ({
		page,
		infrastructure,
	}) => {
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/signIn',
		);
		expectRedirectToCognito(response);
		expect(cognitoRedirectUri(response.headers().location)).toBe(
			`${infrastructure.distributionUrl}${PARSE_AUTH_PATH}`,
		);
	});

	test('signs the user in through parseAuthPath and sets the cookies', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		const requests: URL[] = [];
		page.on('request', (request) => requests.push(new URL(request.url())));

		await loginAt(page, infrastructure, testUser, '/signIn');

		// Cognito → /parseAuth?code=… (handleParseAuth sets the cookies and
		// redirects to `state`, here /signIn) → handleSignIn, now signed in,
		// redirects to its default redirect_uri, the distribution root.
		const parseAuth = requests.find((u) => u.pathname === PARSE_AUTH_PATH);
		expect(parseAuth?.searchParams.get('code')).toBeTruthy();
		expect(new URL(page.url()).pathname).toBe('/');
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

	test('redirects a signed-in user to redirect_uri without going to Cognito', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		await loginAt(page, infrastructure, testUser);

		const target = `${infrastructure.distributionUrl}/index.html`;
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			`/signIn?redirect_uri=${encodeURIComponent(target)}`,
		);
		expect(response.status()).toBe(302);
		expect(response.headers().location).toBe(target);
	});
});

test.describe('handleParseAuth', () => {
	test('returns 400 without a code', async ({ page, infrastructure }) => {
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			PARSE_AUTH_PATH,
		);
		expect(response.status()).toBe(400);
		expect(await response.text()).toContain('OAuth code parameter not found');
	});
});

test.describe('handleRefreshToken', () => {
	test('refreshes the tokens and sets them as cookies', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		await loginAt(page, infrastructure, testUser);
		const before = await getAuthCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(before.idToken).toBeTruthy();
		expect(before.accessToken).toBeTruthy();

		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/refreshToken',
		);
		expect(response.status()).toBe(302);
		expect(new URL(response.headers().location).hostname).not.toMatch(
			/\.amazoncognito\.com$/,
		);
		expect(setCookieNames(response)).toEqual(
			expect.arrayContaining([
				expect.stringMatching(/\.idToken$/),
				expect.stringMatching(/\.accessToken$/),
			]),
		);

		const after = await getAuthCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(after.idToken).toBeTruthy();
		expect(after.accessToken).toBeTruthy();
		// Compare first, so that a failure message cannot contain a token.
		expect(
			after.idToken !== before.idToken,
			'idToken cookie to be replaced',
		).toBe(true);
		expect(
			after.accessToken !== before.accessToken,
			'accessToken cookie to be replaced',
		).toBe(true);
	});

	test('redirects to redirect_uri after refreshing the tokens', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		await loginAt(page, infrastructure, testUser);

		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/refreshToken',
		);
		expect(response.status()).toBe(302);

		// Known bug: handleRefreshToken passes the absolute redirect_uri (by
		// default https://<host>) to _getRedirectResponse, which treats it as a
		// path and prefixes https://<host>/, so Location is
		// https://<host>/https://<host>. The unit tests mock _getRedirectResponse
		// and don't catch it.
		// https://github.com/awslabs/cognito-at-edge/issues/164. Remove this
		// line once that issue is fixed.
		test.fail();
		expect(new URL(response.headers().location).href).toBe(
			`${infrastructure.distributionUrl}/`,
		);
	});

	test('refreshes the tokens when the id token is invalid', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		await loginAt(page, infrastructure, testUser);
		await corruptIdToken(page.context(), infrastructure.distributionUrl);

		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/refreshToken',
		);
		expect(response.status()).toBe(302);

		// Known bug: handleRefreshToken verifies the id token before using the
		// refresh token, and sends the user to Cognito if that fails. So it
		// cannot refresh an expired or invalid id token, the main reason to
		// call it (handle() does refresh in that case).
		// https://github.com/awslabs/cognito-at-edge/issues/112. Remove this
		// line once that issue is fixed.
		test.fail();
		expect(new URL(response.headers().location).hostname).not.toMatch(
			/\.amazoncognito\.com$/,
		);
		expect(setCookieNames(response)).toContainEqual(
			expect.stringMatching(/\.idToken$/),
		);
	});

	test('redirects to Cognito when the refresh token is invalid', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		await loginAt(page, infrastructure, testUser);
		await corruptRefreshToken(page.context(), infrastructure.distributionUrl);

		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/refreshToken',
		);
		expectRedirectToCognito(response);
		expect(cognitoRedirectUri(response.headers().location)).toBe(
			`${infrastructure.distributionUrl}${PARSE_AUTH_PATH}`,
		);
	});
});

describeSessionTests();
