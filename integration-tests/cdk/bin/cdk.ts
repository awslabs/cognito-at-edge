#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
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
configs.forEach((config) => {
	new TestScenarioStack(app, config.stackName, config);
});
