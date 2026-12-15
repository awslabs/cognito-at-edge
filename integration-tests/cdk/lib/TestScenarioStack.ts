import * as path from 'path';
import * as cdk from 'aws-cdk-lib';
import {
	Distribution,
	ViewerProtocolPolicy,
	AllowedMethods,
	CachePolicy,
	OriginAccessIdentity,
	LambdaEdgeEventType,
} from 'aws-cdk-lib/aws-cloudfront';
import { S3BucketOrigin } from 'aws-cdk-lib/aws-cloudfront-origins';
import {
	CfnManagedLoginBranding,
	ManagedLoginVersion,
	UserPool,
} from 'aws-cdk-lib/aws-cognito';
import { Bucket } from 'aws-cdk-lib/aws-s3';
import { Secret } from 'aws-cdk-lib/aws-secretsmanager';
import { BucketDeployment, Source } from 'aws-cdk-lib/aws-s3-deployment';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import { IFunction, Runtime } from 'aws-cdk-lib/aws-lambda';
import { CfnOutput } from 'aws-cdk-lib';
import { PolicyStatement } from 'aws-cdk-lib/aws-iam';
import { StringParameter } from 'aws-cdk-lib/aws-ssm';
import { Construct } from 'constructs';
import {
	TEST_ENV,
	TestScenarioStackName,
	edgeFunctionName,
} from './environment';
import { AuthenticatorParams } from '../../../dist';

/** Authenticator methods that a scenario can put on their own cache behavior */
export type SeparateHandler =
	| 'handleSignIn'
	| 'handleParseAuth'
	| 'handleRefreshToken'
	| 'handleSignOut';

/**
 * AuthenticatorParams fields derived from CDK resources at deploy time. The
 * stack writes them to SSM; the handler bundles the other fields.
 */
export type DerivedAuthenticatorParams =
	| 'region'
	| 'userPoolId'
	| 'userPoolAppId'
	| 'userPoolAppSecret'
	| 'userPoolDomain'
	| 'csrfProtection';

export interface TestScenarioProps {
	/** Unique name for the CloudFormation stack */
	stackName: TestScenarioStackName;

	/** Whether to generate an app client secret */
	generateAppClientSecret: boolean;

	/** Test scenario identifier (e.g., 'basic-auth', 'client-secret') */
	testScenario: string;

	/**
	 * Use Cognito's managed login for the user pool domain instead of the
	 * classic hosted UI (the default).
	 */
	managedLogin?: boolean;

	/**
	 * Turn on `csrfProtection`, with a `nonceSigningSecret` that Secrets
	 * Manager generates when the stack is created.
	 */
	csrfProtection?: boolean;

	/**
	 * Authenticator methods to run on their own CloudFront cache behaviors,
	 * keyed by path pattern (e.g. `{ '/signIn': 'handleSignIn' }`). Each gets
	 * its own Lambda@Edge function, as the README's authentication gateway
	 * setup describes. The default behavior always runs `handle()`.
	 */
	separateHandlers?: Record<string, SeparateHandler>;

	/**
	 * Authenticator configuration, bundled into the handler. The stack-derived
	 * fields are read from SSM.
	 */
	authenticatorParams: Omit<AuthenticatorParams, DerivedAuthenticatorParams>;
}

/**
 * CDK Stack for cognito-at-edge integration testing.
 * Creates CloudFront + Lambda@Edge + Cognito infrastructure per test scenario.
 * The stack-derived Lambda config is stored in SSM Parameter Store, and the
 * handler caches the Authenticator after its first cold start.
 */
export class TestScenarioStack extends cdk.Stack {
	/** The Lambda@Edge functions; CiRoleStack grants the CI role access to them. */
	public readonly edgeFunctions: IFunction[];

	constructor(scope: Construct, id: string, config: TestScenarioProps) {
		super(scope, id, { env: TEST_ENV });

		const websiteBucket = new Bucket(this, 'WebBucket', {
			websiteIndexDocument: 'index.html',
			removalPolicy: cdk.RemovalPolicy.DESTROY,
			autoDeleteObjects: true,
		});
		new BucketDeployment(this, 'IndexFile', {
			destinationBucket: websiteBucket,
			sources: [
				Source.asset(path.join(__dirname, '..'), {
					exclude: ['**', '!index.html'],
				}),
			],
		});

		const oai = new OriginAccessIdentity(this, 'OAI');
		websiteBucket.grantRead(oai);

		const cognitoUserPool = new UserPool(this, 'UserPool', {
			userPoolName: `CognitoAtEdgeTest-${config.testScenario}`,
			selfSignUpEnabled: false,
			signInAliases: { email: true },
		});
		cdk.Tags.of(cognitoUserPool).add('Project', 'CognitoAtEdgeTest');
		cdk.Tags.of(cognitoUserPool).add('TestScenario', config.testScenario);

		// Cognito domain prefixes must be globally unique across all AWS accounts
		// and must be a concrete string (no CloudFormation tokens).
		// Use the account ID to avoid collisions across accounts.
		const domainPrefix = `cae-${config.testScenario}-${this.account}`;

		const cognitoUserDomain = cognitoUserPool.addDomain('UserPoolDomain', {
			cognitoDomain: { domainPrefix },
			// Left unset for the classic hosted UI, so existing stacks' domains
			// see no property change.
			...(config.managedLogin && {
				managedLoginVersion: ManagedLoginVersion.NEWER_MANAGED_LOGIN,
			}),
		});

		// One function per handler, all from the same bundle: function.ts
		// exports `handler` (handle()) and one export per SeparateHandler.
		const createEdgeFunction = (
			id: string,
			handler: string,
			functionName: string,
		) =>
			new NodejsFunction(this, id, {
				runtime: Runtime.NODEJS_24_X,
				entry: path.join(__dirname, 'function.ts'),
				handler,
				functionName,
				bundling: {
					externalModules: ['@aws-sdk/*'],
				},
			});

		const authHandler = createEdgeFunction(
			'AuthLambda',
			'handler',
			edgeFunctionName(config.testScenario),
		);
		const separateHandlers = Object.entries(config.separateHandlers ?? {}).map(
			([pathPattern, handler]) => {
				const functionName = edgeFunctionName(config.testScenario, handler);
				return {
					pathPattern,
					handler,
					functionName,
					fn: createEdgeFunction(`${handler}Lambda`, handler, functionName),
				};
			},
		);
		this.edgeFunctions = [authHandler, ...separateHandlers.map((h) => h.fn)];

		const origin = S3BucketOrigin.withOriginAccessIdentity(websiteBucket, {
			originAccessIdentity: oai,
		});
		const distribution = new Distribution(this, 'WebDistribution', {
			comment: `${this.stackName} - ${config.testScenario}`,
			defaultBehavior: {
				origin,
				viewerProtocolPolicy: ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
				allowedMethods: AllowedMethods.ALLOW_GET_HEAD_OPTIONS,
				cachePolicy: CachePolicy.CACHING_OPTIMIZED,
				edgeLambdas: [
					{
						eventType: LambdaEdgeEventType.VIEWER_REQUEST,
						functionVersion: authHandler.currentVersion,
					},
				],
			},
			// The handlers always answer the viewer request themselves, so these
			// behaviors never reach the origin or the cache.
			additionalBehaviors: Object.fromEntries(
				separateHandlers.map(({ pathPattern, fn }) => [
					pathPattern,
					{
						origin,
						viewerProtocolPolicy: ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
						allowedMethods: AllowedMethods.ALLOW_GET_HEAD_OPTIONS,
						cachePolicy: CachePolicy.CACHING_DISABLED,
						edgeLambdas: [
							{
								eventType: LambdaEdgeEventType.VIEWER_REQUEST,
								functionVersion: fn.currentVersion,
							},
						],
					},
				]),
			),
			defaultRootObject: 'index.html',
		});

		cdk.Tags.of(distribution).add('Project', 'CognitoAtEdgeTest');
		cdk.Tags.of(distribution).add('TestScenario', config.testScenario);

		const callbackUrl = config.authenticatorParams.parseAuthPath
			? `https://${distribution.distributionDomainName}/${config.authenticatorParams.parseAuthPath.replace(/^\//, '')}`
			: `https://${distribution.distributionDomainName}`;
		const cognitoUserPoolClient = cognitoUserPool.addClient(
			'UserPoolAppClient',
			{
				generateSecret: config.generateAppClientSecret || false,
				oAuth: {
					callbackUrls: [callbackUrl],
					logoutUrls: [`https://${distribution.distributionDomainName}/`],
				},
			},
		);

		// Managed login shows no login page for an app client until it has a
		// branding style. Cognito's default style is enough for the tests.
		if (config.managedLogin) {
			new CfnManagedLoginBranding(this, 'ManagedLoginBranding', {
				userPoolId: cognitoUserPool.userPoolId,
				clientId: cognitoUserPoolClient.userPoolClientId,
				useCognitoProvidedValues: true,
			});
		}

		// Generated by Secrets Manager on first deploy and kept across deploys,
		// so the secret is never in the repo or the synthesized template: the
		// config below holds a dynamic reference that CloudFormation resolves.
		const nonceSigningSecret = config.csrfProtection
			? new Secret(this, 'NonceSigningSecret', {
					description: `nonceSigningSecret for the ${config.testScenario} integration test scenario`,
					generateSecretString: {
						excludePunctuation: true,
						passwordLength: 64,
					},
					removalPolicy: cdk.RemovalPolicy.DESTROY,
				})
			: undefined;

		// Lambda@Edge doesn't support environment variables, so the handlers
		// read the stack-derived config from SSM on cold start: one parameter
		// per scenario, which all its functions read. The static
		// authenticatorParams are bundled into the handler instead (see
		// function.ts), so that deploy:test:lambda picks up changes to them.
		const ssmParamName = `/${edgeFunctionName(config.testScenario)}/config`;
		new StringParameter(this, 'LambdaConfig', {
			parameterName: ssmParamName,
			stringValue: JSON.stringify({
				region: 'us-east-1',
				userPoolId: cognitoUserPool.userPoolId,
				userPoolAppId: cognitoUserPoolClient.userPoolClientId,
				userPoolAppSecret: config.generateAppClientSecret
					? cognitoUserPoolClient.userPoolClientSecret.unsafeUnwrap()
					: undefined,
				userPoolDomain: `${cognitoUserDomain.domainName}.auth.us-east-1.amazoncognito.com`,
				csrfProtection: nonceSigningSecret && {
					nonceSigningSecret: nonceSigningSecret.secretValue.unsafeUnwrap(),
				},
			}),
		});
		// Grant every function of the scenario read access to the parameter,
		// using its known name directly, avoiding a resource dependency on the
		// SSM parameter (which would create a circular dependency).
		const ssmParamArn = cdk.Arn.format(
			{
				service: 'ssm',
				resource: 'parameter',
				resourceName: ssmParamName.replace(/^\//, ''),
			},
			this,
		);
		for (const fn of this.edgeFunctions) {
			fn.addToRolePolicy(
				new PolicyStatement({
					actions: ['ssm:GetParameter'],
					resources: [ssmParamArn],
				}),
			);
		}

		// Stack outputs for Playwright tests
		new CfnOutput(this, 'DistributionUrl', {
			value: `https://${distribution.distributionDomainName}`,
			exportName: `${config.testScenario}-DistributionUrl`,
		});
		new CfnOutput(this, 'DistributionId', {
			value: distribution.distributionId,
			exportName: `${config.testScenario}-DistributionId`,
		});
		new CfnOutput(this, 'UserPoolId', {
			value: cognitoUserPool.userPoolId,
			exportName: `${config.testScenario}-UserPoolId`,
		});
		new CfnOutput(this, 'UserPoolClientId', {
			value: cognitoUserPoolClient.userPoolClientId,
			exportName: `${config.testScenario}-UserPoolClientId`,
		});
		new CfnOutput(this, 'UserPoolDomain', {
			value: cognitoUserDomain.domainName,
			exportName: `${config.testScenario}-UserPoolDomain`,
		});
		new CfnOutput(this, 'LambdaFunctionName', {
			value: authHandler.functionName,
			exportName: `${config.testScenario}-LambdaFunctionName`,
		});
		if (separateHandlers.length) {
			// Read by scripts/deploy-lambda.ts to update the function on each
			// cache behavior: a JSON object of path pattern to function name.
			new CfnOutput(this, 'SeparateHandlerFunctions', {
				value: JSON.stringify(
					Object.fromEntries(
						separateHandlers.map((h) => [h.pathPattern, h.functionName]),
					),
				),
			});
		}
		new CfnOutput(this, 'StackName', {
			value: this.stackName,
		});
	}
}
