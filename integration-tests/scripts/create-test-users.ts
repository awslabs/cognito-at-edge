/**
 * Creates temporary test users in Cognito User Pools for integration testing.
 * Discovers infrastructure via local output files or CloudFormation,
 * creates users with random credentials, and writes the test environment
 * JSON file for Playwright tests.
 *
 * Run with: node --experimental-strip-types integration-tests/scripts/create-test-users.ts
 */
import { writeFileSync } from 'fs';
import { randomBytes } from 'crypto';
import {
	CognitoIdentityProviderClient,
	AdminCreateUserCommand,
	AdminSetUserPasswordCommand,
} from '@aws-sdk/client-cognito-identity-provider';
import { SCENARIOS, getStackOutputs } from './lib/stack-outputs.ts';

const client = new CognitoIdentityProviderClient({ region: 'us-east-1' });

function generatePassword(): string {
	// base64url yields only [A-Za-z0-9_-], so fixed chars guarantee Cognito's
	// default policy: uppercase (T), symbol (!), digit (1), lowercase (a).
	const base = randomBytes(12).toString('base64url');
	return `T${base}!1a`;
}

interface TestUser {
	username: string;
	password: string;
	userPoolId: string;
	sub: string;
}

interface TestEnvironmentsByScenario {
	[scenario: string]: {
		distributionUrl: string;
		userPoolId: string;
		userPoolClientId: string;
		userPoolDomain: string;
		user: TestUser;
	};
}

async function createTestUser(userPoolId: string): Promise<TestUser> {
	const username = `test-user-${Date.now()}-${randomBytes(4).toString('hex')}@example.com`;
	const password = generatePassword();

	const response = await client.send(
		new AdminCreateUserCommand({
			UserPoolId: userPoolId,
			Username: username,
			MessageAction: 'SUPPRESS',
			UserAttributes: [
				{ Name: 'email', Value: username },
				{ Name: 'email_verified', Value: 'true' },
			],
		}),
	);

	const sub = response.User?.Attributes?.find((a) => a.Name === 'sub')?.Value;
	if (!sub) {
		throw new Error(`Failed to get sub for user "${username}"`);
	}

	await client.send(
		new AdminSetUserPasswordCommand({
			UserPoolId: userPoolId,
			Username: username,
			Password: password,
			Permanent: true,
		}),
	);

	console.log(`Created user "${username}" (sub: ${sub}) in pool ${userPoolId}`);
	return { username, password, userPoolId, sub };
}

async function main() {
	const environments: TestEnvironmentsByScenario = {};

	for (const scenario of SCENARIOS) {
		console.log(`\n[${scenario.name}]`);
		const stack = await getStackOutputs(scenario);
		if (!stack) {
			console.warn(`  Could not resolve outputs, skipping ${scenario.name}`);
			continue;
		}

		const user = await createTestUser(stack.UserPoolId);
		environments[scenario.name] = {
			distributionUrl: stack.DistributionUrl,
			userPoolId: stack.UserPoolId,
			userPoolClientId: stack.UserPoolClientId,
			userPoolDomain: stack.UserPoolDomain,
			user,
		};
	}

	const envPath = 'integration-tests/test-environment.json';
	writeFileSync(envPath, JSON.stringify(environments, null, 2));
	console.log(`\nTest environment written to ${envPath}`);
}

main().catch((err: unknown) => {
	console.error('Failed to create test users:', err);
	process.exit(1);
});
