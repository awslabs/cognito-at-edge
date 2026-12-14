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
