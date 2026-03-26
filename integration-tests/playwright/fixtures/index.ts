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
 * Extended test fixture that provides infrastructure and user info
 * based on the current Playwright project name (basic-auth or client-secret).
 */
export const test = base.extend<{
	infrastructure: InfrastructureInfo;
	testUser: TestUser;
}>({
	// eslint-disable-next-line no-empty-pattern
	infrastructure: async ({}, use, testInfo) => {
		const scenario = testInfo.project.name;
		const data = getScenarioData(scenario);
		await use({
			distributionUrl: data.distributionUrl,
			userPoolId: data.userPoolId,
			userPoolClientId: data.userPoolClientId,
			userPoolDomain: data.userPoolDomain,
		});
	},

	// eslint-disable-next-line no-empty-pattern
	testUser: async ({}, use, testInfo) => {
		const scenario = testInfo.project.name;
		const data = getScenarioData(scenario);
		await use({
			username: data.user.username,
			password: data.user.password,
			sub: data.user.sub,
		});
	},
});

export { expect } from '@playwright/test';
