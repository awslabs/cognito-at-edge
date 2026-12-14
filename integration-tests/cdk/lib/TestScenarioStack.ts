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
import { BucketDeployment, Source } from 'aws-cdk-lib/aws-s3-deployment';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import { IFunction, Runtime } from 'aws-cdk-lib/aws-lambda';
import { CfnOutput } from 'aws-cdk-lib';
import { PolicyStatement } from 'aws-cdk-lib/aws-iam';
import { StringParameter } from 'aws-cdk-lib/aws-ssm';
import { Construct } from 'constructs';
import { TEST_ENV } from './environment';
import { AuthenticatorParams } from '../../../dist';

/** AuthenticatorParams fields derived from CDK resources at deploy time */
type DerivedAuthenticatorParams =
	| 'region'
	| 'userPoolId'
	| 'userPoolAppId'
	| 'userPoolAppSecret'
	| 'userPoolDomain';

/**
 * Prefix of every test scenario stack name. The deploy:test and destroy:test
 * scripts and the CI role's CloudFormation permission match on it, and it
 * keeps the test stacks apart from the CI role stack (`CognitoAtEdge-CiRole`).
 */
export const STACK_NAME_PREFIX = 'CognitoAtEdgeTest-';

export type TestScenarioStackName = `${typeof STACK_NAME_PREFIX}${string}`;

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

	/** Authenticator configuration (stack-derived fields are set automatically) */
	authenticatorParams: Omit<AuthenticatorParams, DerivedAuthenticatorParams>;
}

/**
 * CDK Stack for cognito-at-edge integration testing.
 * Creates CloudFront + Lambda@Edge + Cognito infrastructure per test scenario.
 * Lambda config is stored in SSM Parameter Store and cached after first cold start.
 */
export class TestScenarioStack extends cdk.Stack {
	/** The Lambda@Edge function; CiRoleStack grants the CI role access to it. */
	public readonly edgeFunction: IFunction;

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

		const authHandler = new NodejsFunction(this, 'AuthLambda', {
			runtime: Runtime.NODEJS_24_X,
			entry: path.join(__dirname, 'function.ts'),
			handler: 'handler',
			functionName: `CognitoAtEdgeTest-${config.testScenario}`,
			bundling: {
				externalModules: ['@aws-sdk/*'],
			},
		});
		this.edgeFunction = authHandler;

		const distribution = new Distribution(this, 'WebDistribution', {
			comment: `${this.stackName} - ${config.testScenario}`,
			defaultBehavior: {
				origin: S3BucketOrigin.withOriginAccessIdentity(websiteBucket, {
					originAccessIdentity: oai,
				}),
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

		// SSM Parameter Store for Lambda@Edge config
		// Lambda@Edge doesn't support environment variables, so we store
		// the Authenticator config in SSM and read it on cold start.
		const ssmParamName = `/CognitoAtEdgeTest-${config.testScenario}/config`;
		new StringParameter(this, 'LambdaConfig', {
			parameterName: ssmParamName,
			stringValue: JSON.stringify({
				...config.authenticatorParams,
				region: 'us-east-1',
				userPoolId: cognitoUserPool.userPoolId,
				userPoolAppId: cognitoUserPoolClient.userPoolClientId,
				userPoolAppSecret: config.generateAppClientSecret
					? cognitoUserPoolClient.userPoolClientSecret.unsafeUnwrap()
					: undefined,
				userPoolDomain: `${cognitoUserDomain.domainName}.auth.us-east-1.amazoncognito.com`,
			}),
		});
		// Grant Lambda read access to the SSM parameter using the known
		// parameter name directly, avoiding a resource dependency on the
		// SSM parameter (which would create a circular dependency).
		authHandler.addToRolePolicy(
			new PolicyStatement({
				actions: ['ssm:GetParameter'],
				resources: [
					cdk.Arn.format(
						{
							service: 'ssm',
							resource: 'parameter',
							resourceName: ssmParamName.replace(/^\//, ''),
						},
						this,
					),
				],
			}),
		);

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
		new CfnOutput(this, 'StackName', {
			value: this.stackName,
		});
	}
}
