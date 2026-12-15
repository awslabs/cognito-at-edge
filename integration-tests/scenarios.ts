/**
 * The integration test scenarios. The CDK app creates one stack per entry,
 * the scripts deploy and set up each one, and playwright.config.ts runs
 * `playwright/tests/<testScenario>.spec.ts` against it.
 *
 * Imported by the CDK app (ts-node), the scripts (node
 * --experimental-strip-types) and the Lambda@Edge handler (cdk/lib/function.ts,
 * bundled with esbuild), so keep it free of runtime imports. The handler
 * bundles the `authenticatorParams` of its scenario, so a change to them is
 * tested by the next `npm run deploy:test:lambda`, without a `cdk deploy`.
 */
import type { TestScenarioProps } from './cdk/lib/TestScenarioStack';

export const SCENARIOS: TestScenarioProps[] = [
	{
		stackName: 'CognitoAtEdgeTest-BasicAuth',
		testScenario: 'basic-auth',
		generateAppClientSecret: false,
		authenticatorParams: {
			// Only changes requests to logoutUri; the rest stays the default.
			logoutConfiguration: {
				logoutUri: '/logout',
				logoutRedirectUri: '/',
			},
		},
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
	{
		// Same settings as basic-auth, but the user pool domain uses Cognito's
		// managed login instead of the classic hosted UI, to check whether the
		// two return the `state` parameter the same way (see the deep-link test).
		stackName: 'CognitoAtEdgeTest-ManagedLogin',
		testScenario: 'managed-login',
		generateAppClientSecret: false,
		managedLogin: true,
		authenticatorParams: {
			logoutConfiguration: {
				logoutUri: '/logout',
				logoutRedirectUri: '/',
			},
		},
	},
	{
		// Same settings as basic-auth, plus csrfProtection. The stack generates
		// the nonceSigningSecret (see TestScenarioStack).
		stackName: 'CognitoAtEdgeTest-CsrfProtection',
		testScenario: 'csrf-protection',
		generateAppClientSecret: false,
		csrfProtection: true,
		authenticatorParams: {
			logoutConfiguration: {
				logoutUri: '/logout',
				logoutRedirectUri: '/',
			},
		},
	},
];
