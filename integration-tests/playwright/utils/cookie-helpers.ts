/**
 * Utility functions for inspecting authentication cookies set by cognito-at-edge.
 */
import { BrowserContext } from '@playwright/test';

const COGNITO_COOKIE_PREFIX = 'CognitoIdentityServiceProvider.';

export interface AuthCookies {
	idToken?: string;
	accessToken?: string;
	refreshToken?: string;
	lastAuthUser?: string;
	tokenScopesString?: string;
}

/** Extract cognito-at-edge auth cookies from the browser context */
export async function getAuthCookies(
	context: BrowserContext,
	url: string,
): Promise<AuthCookies> {
	const cookies = await context.cookies(url);
	const result: AuthCookies = {};

	for (const cookie of cookies) {
		if (!cookie.name.startsWith(COGNITO_COOKIE_PREFIX)) continue;

		if (cookie.name.endsWith('.idToken')) result.idToken = cookie.value;
		else if (cookie.name.endsWith('.accessToken'))
			result.accessToken = cookie.value;
		else if (cookie.name.endsWith('.refreshToken'))
			result.refreshToken = cookie.value;
		else if (cookie.name.endsWith('.LastAuthUser'))
			result.lastAuthUser = cookie.value;
		else if (cookie.name.endsWith('.tokenScopesString'))
			result.tokenScopesString = cookie.value;
	}

	return result;
}
