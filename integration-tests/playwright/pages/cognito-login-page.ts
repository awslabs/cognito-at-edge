/**
 * Page Object Model for the Cognito login page. Handles both the classic
 * hosted UI and managed login, which use different forms.
 */
import { Locator, Page, expect } from '@playwright/test';

/**
 * Set an input's value without putting it in the test report.
 *
 * Playwright titles fill() steps `Fill "<value>"`, and the HTML report keeps
 * every step title, so fill() would write the test username and password into
 * the report that CI uploads. Evaluate steps are titled without their
 * arguments.
 *
 * Managed login is a React app, which tracks the value of controlled inputs
 * by overriding the `value` setter on the element. Assigning `input.value`
 * goes through that override, so React would see no change and ignore the
 * input event. Calling the HTMLInputElement prototype's setter bypasses it,
 * like typing does. The classic hosted UI is a plain form, where this works
 * the same as an assignment.
 */
async function setInputValue(input: Locator, value: string): Promise<void> {
	await input.evaluate((element, newValue) => {
		if (!(element instanceof HTMLInputElement)) {
			throw new Error('Expected an <input> element');
		}
		const descriptor = Object.getOwnPropertyDescriptor(
			HTMLInputElement.prototype,
			'value',
		);
		if (!descriptor?.set) {
			throw new Error('HTMLInputElement has no value setter');
		}
		element.focus();
		descriptor.set.call(element, newValue);
		element.dispatchEvent(new Event('input', { bubbles: true }));
		element.dispatchEvent(new Event('change', { bubbles: true }));
	}, value);
}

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
			await setInputValue(classicUsername, username);
			await setInputValue(
				this.page.locator('#signInFormPassword:visible'),
				password,
			);
			await this.page.locator('[name="signInSubmitButton"]:visible').click();
			return;
		}

		// Managed login shows both fields on one page, because the test pools
		// only allow password sign-in. Pools with passwordless sign-in options
		// ask for the username first, which these tests don't need to handle.
		await setInputValue(managedUsername, username);
		await setInputValue(
			this.page.locator('input[name="password"]:visible'),
			password,
		);
		await this.page.locator('button[type="submit"]:visible').click();
	}

	/** Assert we're on the Cognito login page */
	async assertOnLoginPage() {
		await expect(this.page).toHaveURL(
			/amazoncognito\.com|auth\..+\.amazoncognito\.com/,
		);
	}
}
