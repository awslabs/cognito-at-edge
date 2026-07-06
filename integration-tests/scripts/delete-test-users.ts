/**
 * Deletes all test users from Cognito User Pools whose names start with CognitoAtEdgeTest-.
 * Uses name-based discovery so it works even if output files are missing.
 *
 * Run with: node --experimental-strip-types integration-tests/scripts/delete-test-users.ts
 */
import { unlinkSync, existsSync } from 'fs';
import {
	CognitoIdentityProviderClient,
	ListUserPoolsCommand,
	ListUsersCommand,
	AdminDeleteUserCommand,
} from '@aws-sdk/client-cognito-identity-provider';

const region = 'us-east-1';
const cognito = new CognitoIdentityProviderClient({ region });

async function deleteAllTestUsers() {
	const { UserPools } = await cognito.send(
		new ListUserPoolsCommand({ MaxResults: 50 }),
	);

	if (!UserPools?.length) {
		console.log('No user pools found');
		return;
	}

	let totalDeleted = 0;

	// Filter pools by name prefix (simpler than tag-based discovery, avoids
	// needing account ID for ARN construction)
	const testPools = UserPools.filter((pool) =>
		pool.Name?.startsWith('CognitoAtEdgeTest-'),
	);

	if (testPools.length === 0) {
		console.log('No CognitoAtEdgeTest pools found');
		return;
	}

	for (const pool of testPools) {
		const poolId = pool.Id;
		if (!poolId) continue;

		console.log(`\nCleaning pool: ${pool.Name} (${poolId})`);

		try {
			const { Users } = await cognito.send(
				new ListUsersCommand({ UserPoolId: poolId }),
			);

			if (!Users?.length) {
				console.log('  No users to delete');
				continue;
			}

			// Sequential deletion: parallelizing with Promise.allSettled would need
			// batching/rate limiting to stay under Cognito's AdminDeleteUser TPS limits.
			for (const user of Users) {
				if (!user.Username) continue;
				await cognito.send(
					new AdminDeleteUserCommand({
						UserPoolId: poolId,
						Username: user.Username,
					}),
				);
				console.log(`  Deleted: ${user.Username}`);
				totalDeleted++;
			}
		} catch (error: unknown) {
			const message = error instanceof Error ? error.message : String(error);
			console.log(`  Skipping pool ${pool.Name}: ${message}`);
		}
	}

	console.log(`\nDone. Deleted ${totalDeleted} user(s).`);

	// Clean up stale environment file
	const envFile = 'integration-tests/test-environment.json';
	if (existsSync(envFile)) {
		unlinkSync(envFile);
		console.log(`Removed ${envFile}`);
	}
}

deleteAllTestUsers().catch((err: unknown) => {
	console.error('Failed to delete test users:', err);
	process.exit(1);
});
