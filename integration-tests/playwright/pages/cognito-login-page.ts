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

/**
 * Whether an input holds `expected`. Compares inside the page and returns
 * only the result, so the value never reaches a step title, an assertion
 * message or an error.
 */
async function hasValue(input: Locator, expected: string): Promise<boolean> {
	return input.evaluate(async (element, expectedValue) => {
		// Let React commit any render the input events scheduled, so a render
		// that resets the field happens before the check, not after it.
		await new Promise((resolve) =>
			requestAnimationFrame(() => requestAnimationFrame(resolve)),
		);
		return (
			element instanceof HTMLInputElement && element.value === expectedValue
		);
	}, expected);
}

/**
 * Whether React has rendered or hydrated the input. React stores the props of
 * every DOM element it manages under a `__reactProps$<random>` key on the
 * element, and ignores events from elements without it, such as
 * server-rendered ones it has not hydrated yet.
 */
async function isManagedByReact(input: Locator): Promise<boolean> {
	return input.evaluate((element) =>
		Object.keys(element).some((key) => key.startsWith('__reactProps$')),
	);
}

/** How long to wait for the result of submitting the managed login form. */
const SUBMIT_TIMEOUT = 30000;

/** How many times to set the managed login fields before giving up. */
const MAX_FILL_ATTEMPTS = 3;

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

		await this.loginWithManagedLogin(username, password);
	}

	/**
	 * Managed login shows both fields on one page, because the test pools
	 * only allow password sign-in. Pools with passwordless sign-in options
	 * ask for the username first, which these tests don't need to handle.
	 *
	 * Managed login is a React app whose form can be visible before React
	 * handles its inputs. A value set then is in the input but not in React's
	 * state, and the next render empties the input: in WebKit, the username
	 * was sometimes empty and the form answered "Missing email address". So
	 * wait for React first, check that both fields kept their values before
	 * submitting, and resubmit once if the form still reports a missing field.
	 */
	private async loginWithManagedLogin(username: string, password: string) {
		const usernameInput = this.page.locator('input[name="username"]:visible');
		const passwordInput = this.page.locator('input[name="password"]:visible');
		const submit = this.page.locator('button[type="submit"]:visible');

		await this.page.waitForLoadState('load');
		await expect
			.poll(
				async () =>
					(await isManagedByReact(usernameInput)) &&
					(await isManagedByReact(passwordInput)),
				{
					message: 'managed login inputs to be handled by React',
					timeout: 10000,
				},
			)
			.toBe(true);

		await this.fillManagedLogin(
			usernameInput,
			username,
			passwordInput,
			password,
		);
		await submit.click();
		if (!(await this.reportsMissingField())) return;

		await this.fillManagedLogin(
			usernameInput,
			username,
			passwordInput,
			password,
		);
		await submit.click();
		if (await this.reportsMissingField()) {
			throw new Error(
				'Managed login still reports a missing field after resubmitting the form',
			);
		}
	}

	/** Set both fields until they keep their values, or fail. */
	private async fillManagedLogin(
		usernameInput: Locator,
		username: string,
		passwordInput: Locator,
		password: string,
	) {
		for (let attempt = 1; attempt <= MAX_FILL_ATTEMPTS; attempt++) {
			await setInputValue(usernameInput, username);
			await setInputValue(passwordInput, password);
			if (
				(await hasValue(usernameInput, username)) &&
				(await hasValue(passwordInput, password))
			) {
				return;
			}
		}
		throw new Error(
			`Managed login did not keep the username and password after ${MAX_FILL_ATTEMPTS} attempts`,
		);
	}

	/**
	 * After submitting the managed login form, wait until the page leaves
	 * Cognito (false: signed in) or the form shows a "Missing ..." validation
	 * message (true). Fails after SUBMIT_TIMEOUT if neither happens.
	 */
	private async reportsMissingField(): Promise<boolean> {
		const missingField = this.page
			.getByText(/^Missing /)
			.filter({ visible: true })
			.first();
		let outcome = 'pending' as 'left Cognito' | 'missing field' | 'pending';
		await expect
			.poll(
				async () => {
					if (
						!new URL(this.page.url()).hostname.endsWith('.amazoncognito.com')
					) {
						outcome = 'left Cognito';
					} else if (await missingField.isVisible()) {
						outcome = 'missing field';
					}
					return outcome;
				},
				{
					message: 'managed login to leave Cognito or report a missing field',
					timeout: SUBMIT_TIMEOUT,
				},
			)
			.not.toBe('pending');
		return outcome === 'missing field';
	}

	/** Assert we're on the Cognito login page */
	async assertOnLoginPage() {
		await expect(this.page).toHaveURL(
			/amazoncognito\.com|auth\..+\.amazoncognito\.com/,
		);
	}
}
