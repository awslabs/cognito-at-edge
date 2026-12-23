#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
import { CiRoleStack } from '../lib/CiRoleStack';
import { CloudFrontFunctionsScenarioStack } from '../lib/CloudFrontFunctionsScenarioStack';
import { TEST_ENV } from '../lib/environment';
import { TestScenarioStack } from '../lib/TestScenarioStack';
import { SCENARIOS } from '../../scenarios';
import { unsupportedReason } from '../../target';

const app = new cdk.App();

// Create all test stacks
const testStacks = SCENARIOS.map(
	(config) => new TestScenarioStack(app, config.stackName, config),
);

// The same scenarios on the CloudFront Functions build
for (const config of SCENARIOS) {
	if (!unsupportedReason(config, 'cloudfront-functions')) {
		new CloudFrontFunctionsScenarioStack(app, config);
	}
}

// GitHub Actions OIDC role (see README "One-Time Setup"). Same environment as
// the test stacks, so that CDK can resolve the weak references to them.
new CiRoleStack(app, 'CognitoAtEdge-CiRole', {
	env: TEST_ENV,
	githubOrg: 'awslabs',
	githubRepo: 'cognito-at-edge',
	githubEnvironment: 'integration-tests',
	edgeFunctions: testStacks.flatMap((stack) => stack.edgeFunctions),
});
