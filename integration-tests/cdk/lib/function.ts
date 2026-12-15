import type {
	CloudFrontRequestEvent,
	CloudFrontRequestResult,
	Context,
} from 'aws-lambda';
import {
	SSMClient,
	GetParameterCommand,
	GetParameterCommandOutput,
} from '@aws-sdk/client-ssm';
import { Authenticator, AuthenticatorParams } from '../../../dist';
import { SCENARIOS } from '../../scenarios';
import { edgeFunctionName } from './environment';
import type { DerivedAuthenticatorParams } from './TestScenarioStack';

const ssm = new SSMClient({ region: 'us-east-1' });

/**
 * Wrap an Authenticator method as a Lambda@Edge handler. Any error returns a
 * 401 instead of failing the viewer request.
 */
const edgeHandler =
	(
		run: (
			authenticator: Authenticator,
			event: CloudFrontRequestEvent,
		) => Promise<CloudFrontRequestResult>,
	) =>
	async (event: CloudFrontRequestEvent, context: Context) => {
		try {
			const authenticator = await getAuthenticatorPromise(
				context.invokedFunctionArn,
			);
			return await run(authenticator, event);
		} catch (error) {
			console.error(error);
			return {
				body: '<h1>Unauthorized</h1>',
				status: '401',
			};
		}
	};

/** Lambda@Edge authentication handler, on every scenario's default behavior. */
export const handler = edgeHandler((a, event) => a.handle(event));

// The separate handlers (TestScenarioProps.separateHandlers). The export names
// match the SeparateHandler values, which TestScenarioStack uses as the
// functions' handler names.
export const handleSignIn = edgeHandler((a, event) => a.handleSignIn(event));
export const handleParseAuth = edgeHandler((a, event) =>
	a.handleParseAuth(event),
);
export const handleRefreshToken = edgeHandler((a, event) =>
	a.handleRefreshToken(event),
);
export const handleSignOut = edgeHandler((a, event) => a.handleSignOut(event));

/**
 * Build the Authenticator for this function's scenario. The authenticator
 * instance is cached between invocations.
 *
 * The static settings come from the scenario in scenarios.ts, bundled into
 * this function, so the code that `npm run deploy:test:lambda` deploys always
 * tests the scenario config of the same commit. Only the values derived from
 * the stack's resources are read from SSM, which `cdk deploy` writes.
 */
const getAuthenticatorPromise = (() => {
	let authenticatorPromise: Promise<Authenticator> | undefined;

	return (functionArn: string): Promise<Authenticator> => {
		if (!authenticatorPromise) {
			// Lambda@Edge ARNs include a region prefix (e.g. "us-east-1.FnName"),
			// strip it to match the function names.
			const functionName = functionArn.split(':')[6].split('.')[1];
			const scenario = SCENARIOS.find((s) =>
				[undefined, ...Object.values(s.separateHandlers ?? {})].some(
					(handler) =>
						edgeFunctionName(s.testScenario, handler) === functionName,
				),
			);
			if (!scenario) {
				return Promise.reject(
					new Error(`No test scenario for function ${functionName}`),
				);
			}
			authenticatorPromise = ssm
				.send(
					new GetParameterCommand({
						// One parameter per scenario, shared by its functions.
						Name: `/${edgeFunctionName(scenario.testScenario)}/config`,
					}),
				)
				.then((resp: GetParameterCommandOutput) => {
					// Pick the stack-derived fields only: parameters written by an
					// older deploy also hold the static settings, which must not
					// override the bundled ones.
					const {
						region,
						userPoolId,
						userPoolAppId,
						userPoolAppSecret,
						userPoolDomain,
						csrfProtection,
					} = JSON.parse(resp.Parameter?.Value || '{}') as Pick<
						AuthenticatorParams,
						DerivedAuthenticatorParams
					>;
					const config: AuthenticatorParams = {
						...scenario.authenticatorParams,
						region,
						userPoolId,
						userPoolAppId,
						userPoolAppSecret,
						userPoolDomain,
						csrfProtection,
					};
					console.info(redactSecrets(config));
					return new Authenticator({
						...config,
						logLevel: 'debug',
					});
				});
		}
		return authenticatorPromise;
	};
})();

const REDACTED = '*****';

/**
 * Copy of the config with its secrets replaced, for logging. Leaves the
 * config passed to Authenticator unchanged.
 */
function redactSecrets(config: AuthenticatorParams): AuthenticatorParams {
	return {
		...config,
		...(config.userPoolAppSecret !== undefined && {
			userPoolAppSecret: REDACTED,
		}),
		...(config.csrfProtection && {
			csrfProtection: {
				...config.csrfProtection,
				nonceSigningSecret: REDACTED,
			},
		}),
	};
}
