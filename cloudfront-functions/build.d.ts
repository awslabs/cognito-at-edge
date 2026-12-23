// eslint-disable-next-line no-restricted-imports -- the published package has dist/, not src/
import type { AuthenticatorParams } from '../dist';

/**
 * The parameters of the Lambda@Edge Authenticator, with the same names and
 * types, plus the settings that only a CloudFront Function needs.
 */
export interface CloudFrontFunctionParams extends Omit<
	AuthenticatorParams,
	'userPoolAppSecret'
> {
	/** Not supported: a CloudFront Function has no safe place for it. */
	userPoolAppSecret?: undefined;
	/** ID of the distribution's origin for `userPoolDomain`. */
	cognitoOriginId: string;
	/** ID of the distribution's origin for `cognito-idp.<region>.amazonaws.com`. */
	jwksOriginId?: string;
	/** The token that gives access. Default: `id`, as in the Lambda@Edge version. */
	tokenUse?: 'id' | 'access';
	/** Also end the hosted UI session on logout. */
	cognitoLogout?: boolean;
}

export type FunctionHandler =
	| 'handle'
	| 'handleSignIn'
	| 'handleParseAuth'
	| 'handleRefreshToken'
	| 'handleSignOut';

export const HANDLERS: FunctionHandler[];
export const MAX_FUNCTION_BYTES: number;

/** The code of one CloudFront Function. Throws if a parameter is not supported. */
export function buildFunction(
	params: CloudFrontFunctionParams,
	handler?: FunctionHandler,
): string;

/** The secrets to write to the function's KeyValueStore: never in its code. */
export function keyValueStoreEntries(
	params: CloudFrontFunctionParams,
): Record<string, string>;

export function assertSupported(code: string): void;
