/**
 * The implementation the integration tests run against: the Lambda@Edge
 * library (the default) or the CloudFront Functions build, with
 * INTEGRATION_TARGET=cloudfront-functions. Both run the scenarios of
 * scenarios.ts and the same spec files.
 *
 * Imported by the scripts (node --experimental-strip-types), the CDK app and
 * Playwright, so keep it free of runtime imports.
 */
import type { TestScenarioProps } from './cdk/lib/TestScenarioStack';

export type Target = 'lambda-edge' | 'cloudfront-functions';

export const LAMBDA_EDGE_PREFIX = 'CognitoAtEdgeTest-';
export const CLOUDFRONT_FUNCTIONS_PREFIX = 'CognitoAtEdgeCffTest-';

function readTarget(): Target {
	const target = process.env.INTEGRATION_TARGET ?? 'lambda-edge';
	if (target !== 'lambda-edge' && target !== 'cloudfront-functions') {
		throw new Error(
			`INTEGRATION_TARGET must be lambda-edge or cloudfront-functions, not "${target}"`,
		);
	}
	return target;
}

export const TARGET: Target = readTarget();

/** Prefix of the target's stack names and user pool names. */
export const TARGET_PREFIX =
	TARGET === 'lambda-edge' ? LAMBDA_EDGE_PREFIX : CLOUDFRONT_FUNCTIONS_PREFIX;

export function targetStackName(
	stackName: string,
	target: Target = TARGET,
): string {
	return target === 'lambda-edge'
		? stackName
		: stackName.replace(LAMBDA_EDGE_PREFIX, CLOUDFRONT_FUNCTIONS_PREFIX);
}

/** Why a scenario cannot run on the target, or undefined if it can. */
export function unsupportedReason(
	scenario: Pick<TestScenarioProps, 'generateAppClientSecret'>,
	target: Target = TARGET,
): string | undefined {
	return target === 'cloudfront-functions' && scenario.generateAppClientSecret
		? 'app client secrets are not supported: a CloudFront Function has no safe place for one (see cloudfront-functions/README.md)'
		: undefined;
}
