/**
 * Page Object Model for the Cognito login page. Handles both the classic
 * hosted UI and managed login, which use different forms.
 */
import { Page, expect } from '@playwright/test';

export class CognitoLoginPage {
	constructor(private page: Page) {}

	/** Fill in credentials and submit the login form */
	async login(username: string, password: string) {
		await this.assertOnLoginPage();

		// The classic hosted UI renders two copies of its form and hides one,
		// hence the :visible filters.
		const classicUsername = this.page.locator('#signInFormUsername:visible');
		const managedUsername = this.page.locator('input[name="username"]:visible');
		await expect(classicUsername.or(managedUsername).first()).toBeVisible();

		if (await classicUsername.isVisible()) {
			await classicUsername.fill(username);
			await this.page.locator('#signInFormPassword:visible').fill(password);
			await this.page.locator('[name="signInSubmitButton"]:visible').click();
			return;
		}

		// Managed login shows both fields on one page, because the test pools
		// only allow password sign-in. Pools with passwordless sign-in options
		// ask for the username first, which these tests don't need to handle.
		await managedUsername.fill(username);
		await this.page.locator('input[name="password"]:visible').fill(password);
		await this.page.locator('button[type="submit"]:visible').click();
	}

	/** Assert we're on the Cognito login page */
	async assertOnLoginPage() {
		await expect(this.page).toHaveURL(
			/amazoncognito\.com|auth\..+\.amazoncognito\.com/,
		);
	}
}
