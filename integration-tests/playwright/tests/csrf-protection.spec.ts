/**
 * Integration test: CSRF Protection
 *
 * Same configuration as basic-auth, plus csrfProtection with a
 * nonceSigningSecret that the stack generates. Checks the nonce, nonceHmac and
 * pkce cookies across the login flow, that a callback whose state or cookies
 * don't match is rejected, that Cognito enforces PKCE, and that a deep link
 * survives login.
 *
 * Known bugs, marked test.fail() below:
 *
 * - State bug: with CSRF on, `state` carries the OAuth callback URL instead
 *   of the page the user asked for (generateCSRFTokens(redirectURI, ...) in
 *   _getRedirectToCognitoUserPoolResponse). After login, handle() redirects to
 *   `https://<domain>/https://<domain>`, so every login ends on that broken
 *   URL and the deep link is lost.
 *   https://github.com/awslabs/cognito-at-edge/issues/120 and
 *   https://github.com/awslabs/cognito-at-edge/issues/108 (fix in #154).
 * - Validation bug: handle() never calls _validateCSRFCookies (only
 *   handleParseAuth does), so it accepts a callback with a tampered state or
 *   without the nonce cookies: it sets the session cookies (login CSRF) and
 *   redirects to `https://<domain>/<redirect_uri from the state>`.
 *   https://github.com/awslabs/cognito-at-edge/issues/121 (fix in #157).
 *   handle() does require the pkce cookie, and for a code issued with a
 *   code_challenge, Cognito refuses to exchange it without the right verifier.
 */
import { createHash, randomBytes } from 'crypto';
import { APIResponse, BrowserContext } from '@playwright/test';
import { test, expect } from '../fixtures';
import { getAuthCookies, getLiveCookies } from '../utils/cookie-helpers';
import { describeSessionTests } from './session-tests';
import {
	decodeCsrfState,
	encodeCsrfState,
	expectRedirectToCognito,
	getWithoutRedirect,
	loginUntilCallback,
	setCookieNames,
} from '../utils/auth-flows';

const CSRF_COOKIE_SUFFIXES = ['nonce', 'nonceHmac', 'pkce'] as const;
type CsrfCookieSuffix = (typeof CSRF_COOKIE_SUFFIXES)[number];

/** The CSRF cookies in the browser, by suffix. */
async function getCsrfCookies(context: BrowserContext, url: string) {
	const cookies = await getLiveCookies(context, url);
	return Object.fromEntries(
		CSRF_COOKIE_SUFFIXES.flatMap((suffix) => {
			const cookie = cookies.find(
				(c) =>
					c.name.startsWith('CognitoIdentityServiceProvider.') &&
					c.name.endsWith(`.${suffix}`),
			);
			return cookie ? [[suffix, cookie]] : [];
		}),
	) as Partial<Record<CsrfCookieSuffix, (typeof cookies)[number]>>;
}

/** Path and query string of a URL, for getWithoutRedirect. */
function pathOf(url: URL): string {
	return `${url.pathname}${url.search}`;
}

/** Assert that a callback did not sign the user in. */
async function expectNoSession(
	context: BrowserContext,
	url: string,
	response: APIResponse,
) {
	expect(response.status()).not.toBe(302);
	expect(setCookieNames(response)).not.toContainEqual(
		expect.stringMatching(/\.idToken$/),
	);
	// Compare the cookie names only, so a failure cannot print tokens.
	expect(
		Object.keys(await getAuthCookies(context, url)),
		'auth cookies set by the rejected callback',
	).toEqual([]);
}

test.describe('CSRF Protection', () => {
	test('sets the nonce, nonceHmac and pkce cookies when redirecting to Cognito', async ({
		page,
		infrastructure,
	}) => {
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/',
		);
		expectRedirectToCognito(response);
		const names = setCookieNames(response);
		expect(names).toHaveLength(CSRF_COOKIE_SUFFIXES.length);
		expect(names).toEqual(
			expect.arrayContaining(
				CSRF_COOKIE_SUFFIXES.map((suffix) =>
					expect.stringMatching(new RegExp(`\\.${suffix}$`)),
				),
			),
		);

		// state is base64url: nothing that the hosted UI could decode (#162).
		const state = new URL(response.headers().location).searchParams.get(
			'state',
		);
		expect(state).toMatch(/^[A-Za-z0-9_-]+$/);

		const cookies = await getCsrfCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		for (const suffix of CSRF_COOKIE_SUFFIXES) {
			const cookie = cookies[suffix];
			expect(cookie?.value, `${suffix} cookie`).toBeTruthy();
			expect(cookie?.secure).toBe(true);
			// The handler sets them for 10 minutes. Allow a minute of clock skew
			// between this machine and the Lambda@Edge function.
			const now = Date.now() / 1000;
			expect(cookie?.expires).toBeGreaterThan(now);
			expect(cookie?.expires).toBeLessThanOrEqual(now + 11 * 60);
		}
		expect(decodeCsrfState(state ?? '').nonce).toBe(cookies.nonce?.value);
	});

	test('sends the S256 code challenge of the pkce cookie to Cognito', async ({
		page,
		infrastructure,
	}) => {
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			'/',
		);
		expectRedirectToCognito(response);
		const { pkce } = await getCsrfCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(pkce?.value).toBeTruthy();

		const params = new URL(response.headers().location).searchParams;
		expect(params.get('code_challenge_method')).toBe('S256');
		expect(params.get('code_challenge')).toBe(
			createHash('sha256')
				.update(pkce?.value ?? '')
				.digest('base64url'),
		);
	});

	test('callback sets the session cookies and clears the CSRF cookies', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		const callback = await loginUntilCallback(page, infrastructure, testUser);
		const before = await getCsrfCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(Object.keys(before).sort()).toEqual(
			[...CSRF_COOKIE_SUFFIXES].sort(),
		);

		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			pathOf(callback),
		);
		expect(response.status()).toBe(302);
		expect(setCookieNames(response)).toEqual(
			expect.arrayContaining(
				['idToken', ...CSRF_COOKIE_SUFFIXES].map((suffix) =>
					expect.stringMatching(new RegExp(`\\.${suffix}$`)),
				),
			),
		);

		// The CSRF cookies are single use: the callback expires them. Compare
		// the names only, so a failure cannot print the PKCE code verifier.
		expect(
			Object.keys(
				await getCsrfCookies(page.context(), infrastructure.distributionUrl),
			),
			'CSRF cookies left after the callback',
		).toEqual([]);
		const session = await getAuthCookies(
			page.context(),
			infrastructure.distributionUrl,
		);
		expect(session.idToken).toBeTruthy();
		expect(session.lastAuthUser).toBe(testUser.sub);
	});

	test('returns to the home page after login', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		const callback = await loginUntilCallback(page, infrastructure, testUser);
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			pathOf(callback),
		);
		expect(response.status()).toBe(302);

		// State bug: the callback redirects to `/https://<domain>`.
		// https://github.com/awslabs/cognito-at-edge/issues/120. Remove this line
		// once it is fixed.
		test.fail();
		expect(response.headers().location).toBe(
			`${infrastructure.distributionUrl}/`,
		);

		await page.goto(response.headers().location, {
			waitUntil: 'domcontentloaded',
		});
		await expect(page.locator('h1')).toContainText('Hello World');
	});

	test('returns to the original path and query string after login', async ({
		page,
		infrastructure,
		testUser,
	}) => {
		const callback = await loginUntilCallback(
			page,
			infrastructure,
			testUser,
			'/index.html?x=1&y=two',
		);
		const response = await getWithoutRedirect(
			page.context(),
			infrastructure,
			pathOf(callback),
		);
		expect(response.status()).toBe(302);

		// State bug, not #162: the state holds no path or query string at all.
		// https://github.com/awslabs/cognito-at-edge/issues/108. Remove this line
		// once it is fixed.
		test.fail();
		expect(response.headers().location).toBe(
			`${infrastructure.distributionUrl}/index.html?x=1&y=two`,
		);
	});

	test.describe('rejects the callback', () => {
		/**
		 * Assert the callback was rejected with a 400 and no session, as
		 * handleParseAuth already does (and other OAuth clients such as auth0's
		 * express-openid-connect).
		 *
		 * Validation bug: handle() accepts these callbacks with a 302 and the
		 * session cookies. https://github.com/awslabs/cognito-at-edge/issues/121.
		 * Remove the test.fail() line once it is fixed.
		 */
		async function expectRejected(
			context: BrowserContext,
			url: string,
			response: APIResponse,
		) {
			test.fail();
			expect(response.status()).toBe(400);
			await expectNoSession(context, url, response);
		}

		test('when the state is tampered with', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			const callback = await loginUntilCallback(page, infrastructure, testUser);
			const state = decodeCsrfState(callback.searchParams.get('state') ?? '');
			expect(state.nonce).toBeTruthy();

			// Another nonce, as an attacker's own login would have, with the
			// rest of the state unchanged.
			callback.searchParams.set(
				'state',
				encodeCsrfState({ ...state, nonce: `${state.nonce}tampered` }),
			);
			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				pathOf(callback),
			);
			await expectRejected(
				page.context(),
				infrastructure.distributionUrl,
				response,
			);
		});

		test('when the nonceHmac does not match the nonce', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			const callback = await loginUntilCallback(page, infrastructure, testUser);
			const state = decodeCsrfState(callback.searchParams.get('state') ?? '');
			const { nonce } = await getCsrfCookies(
				page.context(),
				infrastructure.distributionUrl,
			);
			expect(nonce).toBeDefined();
			if (!nonce) return;

			// The same new nonce in the state and the nonce cookie, as someone
			// who can set cookies for the site could do, but the original
			// nonceHmac: only the signature check can catch this.
			const forged = `${state.nonce}forged`;
			callback.searchParams.set(
				'state',
				encodeCsrfState({ ...state, nonce: forged }),
			);
			await page.context().addCookies([{ ...nonce, value: forged }]);

			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				pathOf(callback),
			);
			await expectRejected(
				page.context(),
				infrastructure.distributionUrl,
				response,
			);
		});

		for (const suffix of ['nonce', 'nonceHmac'] as const) {
			test(`when the ${suffix} cookie is missing`, async ({
				page,
				infrastructure,
				testUser,
			}) => {
				const callback = await loginUntilCallback(
					page,
					infrastructure,
					testUser,
				);
				await page
					.context()
					.clearCookies({ name: new RegExp(`\\.${suffix}$`) });
				expect(
					(
						await getCsrfCookies(page.context(), infrastructure.distributionUrl)
					)[suffix],
				).toBeUndefined();

				const response = await getWithoutRedirect(
					page.context(),
					infrastructure,
					pathOf(callback),
				);
				await expectRejected(
					page.context(),
					infrastructure.distributionUrl,
					response,
				);
			});
		}
	});

	test.describe('PKCE: the code is not exchanged', () => {
		/*
		 * handle() doesn't check the nonce cookies (#121), but it refuses a
		 * callback without the pkce cookie, and Cognito rejects a wrong code
		 * verifier. Either way handle() throws, so the status comes from the test
		 * handler's error response: only check that no session was created.
		 */
		test('when the pkce cookie is missing', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			const callback = await loginUntilCallback(page, infrastructure, testUser);
			await page.context().clearCookies({ name: /\.pkce$/ });
			expect(
				(await getCsrfCookies(page.context(), infrastructure.distributionUrl))
					.pkce,
			).toBeUndefined();

			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				pathOf(callback),
			);
			await expectNoSession(
				page.context(),
				infrastructure.distributionUrl,
				response,
			);
		});

		test('when the pkce cookie holds another code verifier', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			const callback = await loginUntilCallback(page, infrastructure, testUser);
			const { pkce } = await getCsrfCookies(
				page.context(),
				infrastructure.distributionUrl,
			);
			expect(pkce).toBeDefined();
			if (!pkce) return;

			// A well-formed verifier (43 characters), as another login
			// would have, but not the one this login's code challenge came from.
			await page
				.context()
				.addCookies([
					{ ...pkce, value: randomBytes(32).toString('base64url') },
				]);

			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				pathOf(callback),
			);
			await expectNoSession(
				page.context(),
				infrastructure.distributionUrl,
				response,
			);
		});
	});
});

describeSessionTests();
