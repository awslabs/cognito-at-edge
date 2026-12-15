import type { CloudFrontRequestEvent, Context } from 'aws-lambda';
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
 * Lambda@Edge authentication handler.
 */
export const handler = async (
	event: CloudFrontRequestEvent,
	context: Context,
) => {
	try {
		const authenticator = await getAuthenticatorPromise(
			context.invokedFunctionArn,
		);
		return await authenticator.handle(event);
	} catch (error) {
		console.error(error);
		return {
			body: '<h1>Unauthorized</h1>',
			status: '401',
		};
	}
};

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
			// strip it to match the function and SSM parameter names.
			const functionName = functionArn.split(':')[6].split('.')[1];
			const scenario = SCENARIOS.find(
				(s) => edgeFunctionName(s.testScenario) === functionName,
			);
			if (!scenario) {
				return Promise.reject(
					new Error(`No test scenario for function ${functionName}`),
				);
			}
			authenticatorPromise = ssm
				.send(
					new GetParameterCommand({
						Name: `/${functionName}/config`,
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
