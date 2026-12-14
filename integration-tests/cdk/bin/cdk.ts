#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
import { CiRoleStack } from '../lib/CiRoleStack';
import { TEST_ENV } from '../lib/environment';
import { TestScenarioProps, TestScenarioStack } from '../lib/TestScenarioStack';

const app = new cdk.App();

// Configuration for all test scenarios
const configs: TestScenarioProps[] = [
	{
		stackName: 'CognitoAtEdgeTest-BasicAuth',
		testScenario: 'basic-auth',
		generateAppClientSecret: false,
		authenticatorParams: {},
	},
	{
		stackName: 'CognitoAtEdgeTest-ClientSecret',
		testScenario: 'client-secret',
		generateAppClientSecret: true,
		authenticatorParams: {
			disableCookieDomain: true,
			cookiePath: '/',
			parseAuthPath: '/oauth2/idpresponse',
			logoutConfiguration: {
				logoutUri: '/logout',
				logoutRedirectUri: '/',
			},
		},
	},
];

// Create all test stacks
const testStacks = configs.map(
	(config) => new TestScenarioStack(app, config.stackName, config),
);

// GitHub Actions OIDC role (see README "One-Time Setup"). Same environment as
// the test stacks, so that CDK can resolve the weak references to them.
new CiRoleStack(app, 'CognitoAtEdge-CiRole', {
	env: TEST_ENV,
	githubOrg: 'awslabs',
	githubRepo: 'cognito-at-edge',
	githubEnvironment: 'integration-tests',
	edgeFunctions: testStacks.map((stack) => stack.edgeFunction),
});
