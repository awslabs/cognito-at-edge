import type { Environment } from 'aws-cdk-lib';

/**
 * Environment of every stack in the integration-tests CDK app. Lambda@Edge
 * functions must be created in us-east-1, and CiRoleStack must share the test
 * stacks' environment to reference their functions.
 */
export const TEST_ENV: Environment = {
	account: process.env.CDK_DEFAULT_ACCOUNT,
	region: 'us-east-1',
};

/**
 * Prefix of every test scenario stack name. The deploy:test and destroy:test
 * scripts and the CI role's CloudFormation permission match on it, and it
 * keeps the test stacks apart from the CI role stack (`CognitoAtEdge-CiRole`).
 *
 * Kept here rather than in TestScenarioStack.ts, which imports the library
 * from dist/, so that CiRoleStack and its unit test work without a build.
 */
export const STACK_NAME_PREFIX = 'CognitoAtEdgeTest-';

export type TestScenarioStackName = `${typeof STACK_NAME_PREFIX}${string}`;

/**
 * Name of a test scenario's Lambda@Edge function: the one on the default
 * behavior, or with `handler`, the one running that separate handler (see
 * TestScenarioProps.separateHandlers). The handler uses it to find its
 * scenario in scenarios.ts, and the scenario's SSM parameter is named after
 * the default function.
 */
export function edgeFunctionName(
	testScenario: string,
	handler?: string,
): string {
	return handler
		? `CognitoAtEdgeTest-${testScenario}-${handler}`
		: `CognitoAtEdgeTest-${testScenario}`;
}
