/**
 * Page Object Model for the Cognito Hosted UI login page.
 * Handles interaction with the Cognito-managed login form.
 */
import { Page, expect } from '@playwright/test';

export class CognitoLoginPage {
	constructor(private page: Page) {}

	/** Fill in credentials and submit the login form */
	async login(username: string, password: string) {
		await this.page.locator('#signInFormUsername:visible').fill(username);
		await this.page.locator('#signInFormPassword:visible').fill(password);
		await this.page.locator('[name="signInSubmitButton"]:visible').click();
	}

	/** Assert we're on the Cognito login page */
	async assertOnLoginPage() {
		await expect(this.page).toHaveURL(
			/amazoncognito\.com|auth\..+\.amazoncognito\.com/,
		);
	}
}
