import * as path from 'path';
import * as cdk from 'aws-cdk-lib';
import {
	AllowedMethods,
	CachePolicy,
	CfnDistribution,
	Distribution,
	Function as CloudFrontFunction,
	FunctionCode,
	FunctionEventType,
	FunctionRuntime,
	ICachePolicy,
	KeyValueStore,
	ViewerProtocolPolicy,
} from 'aws-cdk-lib/aws-cloudfront';
import { S3BucketOrigin } from 'aws-cdk-lib/aws-cloudfront-origins';
import {
	CfnManagedLoginBranding,
	ManagedLoginVersion,
	UserPool,
} from 'aws-cdk-lib/aws-cognito';
import { PolicyStatement } from 'aws-cdk-lib/aws-iam';
import { Runtime } from 'aws-cdk-lib/aws-lambda';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import { BlockPublicAccess, Bucket } from 'aws-cdk-lib/aws-s3';
import { BucketDeployment, Source } from 'aws-cdk-lib/aws-s3-deployment';
import { Secret } from 'aws-cdk-lib/aws-secretsmanager';
import {
	AwsCustomResource,
	AwsCustomResourcePolicy,
	PhysicalResourceId,
	Provider,
} from 'aws-cdk-lib/custom-resources';
import { Construct } from 'constructs';
import {
	CloudFrontFunctionParams,
	FunctionHandler,
	buildFunction,
} from '../../../cloudfront-functions/build.js';
import { CLOUDFRONT_FUNCTIONS_PREFIX, targetStackName } from '../../target';
import { TEST_ENV } from './environment';
import type { TestScenarioProps } from './TestScenarioStack';

const COGNITO_ORIGIN_ID = 'cognito';
const JWKS_ORIGIN_ID = 'cognito-idp';
const UNREACHABLE_ORIGIN_ID = 'unreachable';

/**
 * A scenario of scenarios.ts on the CloudFront Functions build instead of
 * Lambda@Edge: the same settings, user pool, content and outputs, with one
 * CloudFront Function per handler. The spec files of the scenario run on it.
 */
export class CloudFrontFunctionsScenarioStack extends cdk.Stack {
	constructor(scope: Construct, config: TestScenarioProps) {
		super(scope, targetStackName(config.stackName, 'cloudfront-functions'), {
			env: TEST_ENV,
		});

		const websiteBucket = new Bucket(this, 'WebBucket', {
			blockPublicAccess: BlockPublicAccess.BLOCK_ALL,
			enforceSSL: true,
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

		const userPool = new UserPool(this, 'UserPool', {
			userPoolName: `${CLOUDFRONT_FUNCTIONS_PREFIX}${config.testScenario}`,
			selfSignUpEnabled: false,
			signInAliases: { email: true },
			removalPolicy: cdk.RemovalPolicy.DESTROY,
		});
		const userPoolDomain = userPool.addDomain('UserPoolDomain', {
			cognitoDomain: {
				domainPrefix: `cae-cff-${config.testScenario}-${this.account}`,
			},
			...(config.managedLogin && {
				managedLoginVersion: ManagedLoginVersion.NEWER_MANAGED_LOGIN,
			}),
		});
		const userPoolDomainName = `${userPoolDomain.domainName}.auth.${this.region}.amazoncognito.com`;

		// The function's code holds the client ID, so the client comes before the
		// distribution. ClientUrls below sets its URLs once the domain is known.
		const client = userPool.addClient('UserPoolAppClient', {
			generateSecret: config.generateAppClientSecret,
			oAuth: {
				callbackUrls: ['https://localhost'],
				logoutUrls: ['https://localhost/'],
			},
		});
		if (config.managedLogin) {
			new CfnManagedLoginBranding(this, 'ManagedLoginBranding', {
				userPoolId: userPool.userPoolId,
				clientId: client.userPoolClientId,
				useCognitoProvidedValues: true,
			});
		}

		// The nonce signing secret goes from Secrets Manager to the KeyValueStore
		// in the SeedKvs function: it is not in the template or in the code.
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
		const keyValueStore = new KeyValueStore(this, 'KeyValueStore');
		const seedKvs = new NodejsFunction(this, 'SeedKvsFn', {
			entry: path.join(__dirname, 'seed-kvs.mjs'),
			runtime: Runtime.NODEJS_22_X,
			timeout: cdk.Duration.seconds(30),
			// The KVS client and the SigV4a signer are not in the Lambda-provided SDK
			bundling: { externalModules: [] },
		});
		seedKvs.addToRolePolicy(
			new PolicyStatement({
				actions: [
					'cloudfront-keyvaluestore:DescribeKeyValueStore',
					'cloudfront-keyvaluestore:UpdateKeys',
				],
				resources: [keyValueStore.keyValueStoreArn],
			}),
		);
		nonceSigningSecret?.grantRead(seedKvs);
		if (config.generateAppClientSecret) {
			seedKvs.addToRolePolicy(
				new PolicyStatement({
					actions: ['cognito-idp:DescribeUserPoolClient'],
					resources: [userPool.userPoolArn],
				}),
			);
		}
		const seeded = new cdk.CustomResource(this, 'SeedKvs', {
			serviceToken: new Provider(this, 'SeedKvsProvider', {
				onEventHandler: seedKvs,
			}).serviceToken,
			properties: {
				KvsARN: keyValueStore.keyValueStoreArn,
				JwksUrl: `https://cognito-idp.${this.region}.amazonaws.com/${userPool.userPoolId}/.well-known/jwks.json`,
				NonceSecretArn: nonceSigningSecret?.secretArn,
				// SeedKvs reads the app client secret from Cognito
				...(config.generateAppClientSecret && {
					SecretUserPoolId: userPool.userPoolId,
					SecretClientId: client.userPoolClientId,
				}),
			},
		});

		const params: CloudFrontFunctionParams = {
			...config.authenticatorParams,
			region: this.region,
			userPoolId: userPool.userPoolId,
			userPoolAppId: client.userPoolClientId,
			userPoolDomain: userPoolDomainName,
			cognitoOriginId: COGNITO_ORIGIN_ID,
			jwksOriginId: JWKS_ORIGIN_ID,
			// The build never puts a secret in the code; SeedKvs writes the real ones.
			userPoolAppSecret: config.generateAppClientSecret
				? 'written by SeedKvs'
				: undefined,
			csrfProtection: nonceSigningSecret && {
				nonceSigningSecret: 'written by SeedKvs',
			},
			// Not debug as in function.ts: each entry costs compute, and CloudFront throttles
			// a function that uses too much
			logLevel: 'error',
		};
		const origin = S3BucketOrigin.withOriginAccessControl(websiteBucket, {
			originId: 'site',
		});
		// CloudFront throttles parallel function changes: one after the other
		let previous: Construct = seeded;
		const behavior = (
			handler: FunctionHandler,
			cachePolicy: ICachePolicy,
			id: string = handler,
			settings = params,
			store = keyValueStore,
		) => {
			const fn = new CloudFrontFunction(this, `${id}Function`, {
				comment: `${this.stackName} ${id}`,
				runtime: FunctionRuntime.JS_2_0,
				code: FunctionCode.fromInline(buildFunction(settings, handler)),
				keyValueStore: store,
			});
			fn.node.addDependency(previous);
			previous = fn;
			return {
				origin,
				viewerProtocolPolicy: ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
				allowedMethods: AllowedMethods.ALLOW_GET_HEAD_OPTIONS,
				cachePolicy,
				functionAssociations: [
					{ function: fn, eventType: FunctionEventType.VIEWER_REQUEST },
				],
			};
		};

		const distribution = new Distribution(this, 'WebDistribution', {
			comment: `${this.stackName} - ${config.testScenario}`,
			defaultRootObject: 'index.html',
			defaultBehavior: behavior('handle', CachePolicy.CACHING_OPTIMIZED),
			additionalBehaviors: {
				...Object.fromEntries(
					Object.entries(config.separateHandlers ?? {}).map(
						([pathPattern, handler]) => [
							pathPattern,
							behavior(handler, CachePolicy.CACHING_DISABLED),
						],
					),
				),
				// For playwright/tests/network-calls.ts
				...(config.testScenario === 'basic-auth' && {
					'/unreachable/*': behavior(
						'handle',
						CachePolicy.CACHING_DISABLED,
						'unreachable',
						{
							...params,
							cognitoOriginId: UNREACHABLE_ORIGIN_ID,
							jwksOriginId: UNREACHABLE_ORIGIN_ID,
						},
					),
					'/uncached/*': behavior(
						'handle',
						CachePolicy.CACHING_DISABLED,
						'uncached',
						params,
						new KeyValueStore(this, 'EmptyKeyValueStore'),
					),
				}),
			},
		});
		// The origins the functions call. Viewers never reach them: no behavior.
		// Origins.0 is the website bucket.
		const callOrigins = [
			[COGNITO_ORIGIN_ID, userPoolDomainName],
			[JWKS_ORIGIN_ID, `cognito-idp.${this.region}.amazonaws.com`],
			[UNREACHABLE_ORIGIN_ID, 'unreachable.invalid'],
		];
		callOrigins.forEach(([Id, DomainName], index) => {
			(distribution.node.defaultChild as CfnDistribution).addPropertyOverride(
				`DistributionConfig.Origins.${index + 1}`,
				{
					Id,
					DomainName,
					CustomOriginConfig: {
						OriginProtocolPolicy: 'https-only',
						OriginSSLProtocols: ['TLSv1.2'],
					},
				},
			);
		});
		distribution.node.addDependency(userPoolDomain);

		for (const construct of [userPool, distribution]) {
			cdk.Tags.of(construct).add('Project', 'CognitoAtEdgeTest');
			cdk.Tags.of(construct).add('TestScenario', config.testScenario);
		}

		// Callback and logout URLs, now that the distribution exists. The other
		// fields are addClient's defaults, which this call would otherwise reset.
		const url = `https://${distribution.distributionDomainName}`;
		const parseAuthPath = config.authenticatorParams.parseAuthPath;
		const updateClient = {
			service: 'CognitoIdentityServiceProvider',
			action: 'updateUserPoolClient',
			parameters: {
				UserPoolId: userPool.userPoolId,
				ClientId: client.userPoolClientId,
				CallbackURLs: [
					parseAuthPath ? `${url}/${parseAuthPath.replace(/^\//, '')}` : url,
				],
				LogoutURLs: [`${url}/`],
				AllowedOAuthFlows: ['implicit', 'code'],
				AllowedOAuthFlowsUserPoolClient: true,
				AllowedOAuthScopes: [
					'profile',
					'phone',
					'email',
					'openid',
					'aws.cognito.signin.user.admin',
				],
				SupportedIdentityProviders: ['COGNITO'],
			},
			physicalResourceId: PhysicalResourceId.of('client-urls'),
		};
		new AwsCustomResource(this, 'ClientUrls', {
			onCreate: updateClient,
			onUpdate: updateClient,
			policy: AwsCustomResourcePolicy.fromSdkCalls({
				resources: [userPool.userPoolArn],
			}),
			installLatestAwsSdk: false,
		});

		// The outputs that TestScenarioStack has, for the scripts and the tests
		for (const [name, value] of Object.entries({
			DistributionUrl: url,
			DistributionId: distribution.distributionId,
			UserPoolId: userPool.userPoolId,
			UserPoolClientId: client.userPoolClientId,
			UserPoolDomain: userPoolDomain.domainName,
			StackName: this.stackName,
		})) {
			new cdk.CfnOutput(this, `${name}Output`, { value }).overrideLogicalId(
				name,
			);
		}
	}
}
