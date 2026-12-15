/**
 * Integration test: Managed Login
 *
 * Same configuration as basic-auth, but the user pool domain uses Cognito's
 * managed login instead of the classic hosted UI. Runs the login flow and the
 * shared session tests, including the deep link with a query string, against
 * the managed login pages.
 */
import { test } from '../fixtures';
import { CognitoLoginPage } from '../pages/cognito-login-page';
import { describeSessionTests } from './session-tests';
import { expectSignedIn, loginAt } from '../utils/auth-flows';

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
		await expectSignedIn(page, infrastructure, testUser);
	});
});

describeSessionTests();
