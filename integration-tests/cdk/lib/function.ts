import type { CloudFrontRequestEvent, Context } from 'aws-lambda';
import {
	SSMClient,
	GetParameterCommand,
	GetParameterCommandOutput,
} from '@aws-sdk/client-ssm';
import { Authenticator, AuthenticatorParams } from '../../../dist';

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
 * Retrieve the parameter configuration and create an Authenticator instance.
 * The authenticator instance will be cached between invocations.
 */
const getAuthenticatorPromise = (() => {
	let authenticatorPromise: Promise<Authenticator> | undefined;

	return (functionArn: string): Promise<Authenticator> => {
		if (!authenticatorPromise) {
			// Lambda@Edge ARNs include a region prefix (e.g. "us-east-1.FnName"),
			// strip it to match the SSM parameter name.
			const functionName = functionArn.split(':')[6].split('.')[1];
			authenticatorPromise = ssm
				.send(
					new GetParameterCommand({
						Name: `/${functionName}/config`,
					}),
				)
				.then((resp: GetParameterCommandOutput) => {
					const config = JSON.parse(
						resp.Parameter?.Value || '{}',
					) as AuthenticatorParams;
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
