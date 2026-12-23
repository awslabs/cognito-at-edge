/**
 * Deletes all test users from the target's Cognito User Pools, whose names start
 * with CognitoAtEdgeTest- (Lambda@Edge) or CognitoAtEdgeCffTest- (CloudFront Functions).
 * Uses name-based discovery so it works even if output files are missing.
 *
 * Exits non-zero if any pool could not be fully cleaned, so CI fails visibly
 * instead of leaving live test users behind.
 *
 * Run with: node --experimental-strip-types integration-tests/scripts/delete-test-users.ts
 */
import { unlinkSync, existsSync } from 'fs';
import {
	CognitoIdentityProviderClient,
	AdminDeleteUserCommand,
	paginateListUserPools,
	paginateListUsers,
} from '@aws-sdk/client-cognito-identity-provider';
import { TARGET_PREFIX } from '../target.ts';

const region = 'us-east-1';
const cognito = new CognitoIdentityProviderClient({ region });

async function deleteAllTestUsers() {
	// Filter pools by name prefix (simpler than tag-based discovery, avoids
	// needing account ID for ARN construction)
	const testPools: { id: string; name: string }[] = [];
	for await (const page of paginateListUserPools(
		{ client: cognito },
		{ MaxResults: 60 },
	)) {
		for (const pool of page.UserPools ?? []) {
			if (pool.Id && pool.Name?.startsWith(TARGET_PREFIX)) {
				testPools.push({ id: pool.Id, name: pool.Name });
			}
		}
	}

	if (testPools.length === 0) {
		console.log(`No ${TARGET_PREFIX}* pools found`);
		return;
	}

	let totalDeleted = 0;
	const failedPools: string[] = [];

	for (const pool of testPools) {
		console.log(`\nCleaning pool: ${pool.name} (${pool.id})`);

		try {
			// Collect usernames first: deleting while paginating would shift the
			// pages under the pagination token.
			const usernames: string[] = [];
			for await (const page of paginateListUsers(
				{ client: cognito },
				{ UserPoolId: pool.id },
			)) {
				for (const user of page.Users ?? []) {
					if (user.Username) usernames.push(user.Username);
				}
			}

			if (usernames.length === 0) {
				console.log('  No users to delete');
				continue;
			}

			// Sequential deletion: parallelizing with Promise.allSettled would need
			// batching/rate limiting to stay under Cognito's AdminDeleteUser TPS limits.
			for (const username of usernames) {
				await cognito.send(
					new AdminDeleteUserCommand({
						UserPoolId: pool.id,
						Username: username,
					}),
				);
				console.log(`  Deleted: ${username}`);
				totalDeleted++;
			}
		} catch (error: unknown) {
			// Keep cleaning the other pools, but report the failure at the end.
			const message = error instanceof Error ? error.message : String(error);
			console.error(`  Failed to clean pool ${pool.name}: ${message}`);
			failedPools.push(pool.name);
		}
	}

	console.log(`\nDone. Deleted ${totalDeleted} user(s).`);

	// Clean up stale environment file
	const envFile = 'integration-tests/test-environment.json';
	if (existsSync(envFile)) {
		unlinkSync(envFile);
		console.log(`Removed ${envFile}`);
	}

	if (failedPools.length) {
		throw new Error(
			`Could not fully clean ${failedPools.length} pool(s): ${failedPools.join(', ')}`,
		);
	}
}

deleteAllTestUsers().catch((err: unknown) => {
	console.error('Failed to delete test users:', err);
	process.exit(1);
});
