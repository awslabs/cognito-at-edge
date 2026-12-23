import { test } from '@playwright/test';
import { TARGET } from '../../target';

/**
 * Mark the running test as expected to fail because of a known bug of the
 * Lambda@Edge library. The CloudFront Functions build does not have these
 * bugs, so there the same test must pass.
 */
export function knownLambdaEdgeBug(issue: string, condition = true): void {
	test.fail(TARGET === 'lambda-edge' && condition, issue);
}
