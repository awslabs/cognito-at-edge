/**
 * Custom Playwright fixtures for cognito-at-edge integration tests.
 * Provides infrastructure info and test user credentials to all tests.
 */
import { test as base } from '@playwright/test';
import { readFileSync, existsSync } from 'fs';
import { resolve } from 'path';

export interface InfrastructureInfo {
	distributionUrl: string;
	userPoolId: string;
	userPoolClientId: string;
	userPoolDomain: string;
}

export interface TestUser {
	username: string;
	password: string;
	sub: string;
}

interface ScenarioData extends InfrastructureInfo {
	user: TestUser;
}

type TestEnvironments = Partial<Record<string, ScenarioData>>;

function loadTestEnvironments(): TestEnvironments {
	const envsFile = resolve('integration-tests/test-environment.json');
	if (!existsSync(envsFile)) {
		throw new Error(
			`Test environments data not found at ${envsFile}. Run "node --experimental-strip-types integration-tests/scripts/create-test-users.ts" first.`,
		);
	}
	return JSON.parse(readFileSync(envsFile, 'utf-8')) as TestEnvironments;
}

function getScenarioData(scenario: string): ScenarioData {
	const testEnvironments = loadTestEnvironments();
	const data = testEnvironments[scenario];
	if (!data) {
		throw new Error(
			`No environment found for scenario "${scenario}". Available: ${Object.keys(testEnvironments).join(', ')}`,
		);
	}
	return data;
}

/**
 * Extended test fixture that provides infrastructure and user info for the
 * current project's scenario. Each scenario runs in several browsers, so the
 * project name is `<testScenario>-<browser>` and the scenario comes from the
 * project's metadata (set in playwright.config.ts).
 */
export const test = base.extend<{
	scenario: string;
	infrastructure: InfrastructureInfo;
	testUser: TestUser;
}>({
	// eslint-disable-next-line no-empty-pattern
	scenario: async ({}, use, testInfo) => {
		const scenario: unknown = testInfo.project.metadata.scenario;
		if (typeof scenario !== 'string') {
			throw new Error(
				`Project "${testInfo.project.name}" has no scenario in its metadata`,
			);
		}
		await use(scenario);
	},

	infrastructure: async ({ scenario }, use) => {
		const data = getScenarioData(scenario);
		await use({
			distributionUrl: data.distributionUrl,
			userPoolId: data.userPoolId,
			userPoolClientId: data.userPoolClientId,
			userPoolDomain: data.userPoolDomain,
		});
	},

	// Every project of a scenario, in every browser, logs in as this one user,
	// in parallel when run locally. That is safe: each test logs in from its
	// own browser context and gets its own refresh token, and logout revokes
	// only that token (/oauth2/revoke), not the user's other sessions.
	testUser: async ({ scenario }, use) => {
		const data = getScenarioData(scenario);
		await use({
			username: data.user.username,
			password: data.user.password,
			sub: data.user.sub,
		});
	},
});

export { expect } from '@playwright/test';
