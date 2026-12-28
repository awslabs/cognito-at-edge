/**
 * What a CloudFront Function does when its one network call fails or is spent.
 * CloudFrontFunctionsScenarioStack adds two behaviors for these tests: on
 * /unreachable/* the origins the function calls do not resolve, and on
 * /uncached/* its KeyValueStore is empty. Neither path has content, so a
 * request that is let through is a 403 from S3.
 */
import { TARGET } from '../../target';
import { test, expect } from '../fixtures';
import {
	corruptIdToken,
	expectRedirectToCognito,
	getWithoutRedirect,
	loginAt,
	setCookieNames,
} from '../utils/auth-flows';

export function describeNetworkCalls(): void {
	test.describe('Network calls', () => {
		test.skip(TARGET === 'lambda-edge', 'CloudFront Functions only');

		test('a valid token needs no call, or one for a key that is not cached', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			await loginAt(page, infrastructure, testUser);
			for (const path of ['/unreachable/x', '/uncached/x']) {
				const response = await getWithoutRedirect(
					page.context(),
					infrastructure,
					path,
				);
				expect(response.status(), path).toBe(403);
			}
		});

		test('a refresh is a 503 when Cognito is unreachable', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			await loginAt(page, infrastructure, testUser);
			await corruptIdToken(page.context(), infrastructure.distributionUrl);
			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				'/unreachable/x',
			);
			expect(response.status()).toBe(503);
			expect(await response.text()).toBe('auth_unavailable');
		});

		test('a callback is a 503 when Cognito is unreachable', async ({
			page,
			infrastructure,
		}) => {
			const get = (path: string) =>
				getWithoutRedirect(page.context(), infrastructure, path);
			const login = await get('/unreachable/x');
			expectRedirectToCognito(login);
			const state = new URL(login.headers().location).searchParams.get('state');
			const response = await get(`/unreachable/x?code=x&state=${state ?? ''}`);
			expect(response.status()).toBe(503);
			expect(await response.text()).toBe('auth_unavailable');
		});

		test('a bad token with an uncached key spends the call, then refreshes', async ({
			page,
			infrastructure,
			testUser,
		}) => {
			await loginAt(page, infrastructure, testUser);
			await corruptIdToken(page.context(), infrastructure.distributionUrl);
			const response = await getWithoutRedirect(
				page.context(),
				infrastructure,
				'/uncached/x',
			);
			expect(response.status()).toBe(302);
			expect(response.headers().location).toBe(
				`${infrastructure.distributionUrl}/uncached/x`,
			);
			expect(setCookieNames(response)).toEqual([
				expect.stringMatching(/\.idToken$/),
			]);
		});
	});
}
