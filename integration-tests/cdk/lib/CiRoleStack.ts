import * as cdk from 'aws-cdk-lib';
import {
	CfnOutput,
	CrossStackReferences,
	ReferenceStrength,
} from 'aws-cdk-lib';
import {
	OpenIdConnectProvider,
	Role,
	FederatedPrincipal,
	PolicyStatement,
	Effect,
} from 'aws-cdk-lib/aws-iam';
import { IFunction } from 'aws-cdk-lib/aws-lambda';
import { Construct } from 'constructs';
import { STACK_NAME_PREFIX } from './TestScenarioStack';

export interface CiRoleStackProps extends cdk.StackProps {
	/** GitHub org or user that owns the repo (e.g. 'awslabs'). */
	githubOrg: string;
	/** Repo name (e.g. 'cognito-at-edge'). */
	githubRepo: string;
	/**
	 * GitHub Environment that workflow jobs must reference to assume this role.
	 * The OIDC trust policy pins the `sub` claim to this environment, so only
	 * jobs that pass the environment's protection rules (required reviewers,
	 * deployment branch policy) can federate.
	 */
	githubEnvironment: string;
	/**
	 * Lambda@Edge functions the CI role may update and associate. They live in
	 * other stacks; this stack reads their ARNs with weak references (see the
	 * constructor), so it must be in the same account and region as them.
	 */
	edgeFunctions: IFunction[];
	/**
	 * ARN of an existing GitHub Actions OIDC provider in this account. IAM
	 * allows only one provider per URL, so pass this if the account already
	 * has one; otherwise the stack creates it.
	 */
	existingOidcProviderArn?: string;
}

/**
 * Bootstrap for the integration-tests GitHub Actions workflow.
 *
 * Creates:
 *   - The GitHub Actions OIDC provider (or references an existing one).
 *   - A CI IAM role scoped to the specific repo + environment, with only the
 *     permissions that scripts/deploy-lambda.ts, scripts/create-test-users.ts,
 *     and scripts/delete-test-users.ts actually need.
 *
 * Its lifecycle differs from the test scenario stacks: it is deployed once
 * by an administrator, and the role ARN is stored in the GitHub environment.
 * The test stacks are destroyed and redeployed freely, so it references their
 * functions weakly (see the constructor).
 */
export class CiRoleStack extends cdk.Stack {
	public readonly roleArn: string;

	constructor(scope: Construct, id: string, props: CiRoleStackProps) {
		super(scope, id, props);

		// Read the test stacks' function ARNs with Fn::GetStackOutput instead
		// of Export/ImportValue. A strong reference would stop the test stacks
		// from being destroyed or changed while this stack imports from them.
		// See https://github.com/aws/aws-cdk/blob/main/packages/aws-cdk-lib/README.md#reference-strength
		CrossStackReferences.of(this).consume(ReferenceStrength.WEAK);

		const oidcProviderArn =
			props.existingOidcProviderArn ??
			new OpenIdConnectProvider(this, 'GitHubOidcProvider', {
				url: 'https://token.actions.githubusercontent.com',
				clientIds: ['sts.amazonaws.com'],
			}).openIdConnectProviderArn;

		// Pin `sub` to the exact repo + environment. When a job references an
		// environment, GitHub sets `sub` to this value regardless of the event
		// that triggered the run, so the environment's protection rules become
		// the gate. Wildcards here would let any workflow in the repo assume
		// this role. See
		// https://docs.github.com/en/actions/reference/security/oidc#example-subject-claims
		const sub = `repo:${props.githubOrg}/${props.githubRepo}:environment:${props.githubEnvironment}`;

		const role = new Role(this, 'CiRole', {
			roleName: 'CognitoAtEdgeTest-CiRole',
			description: `Assumed by GitHub Actions running on ${props.githubOrg}/${props.githubRepo} in environment ${props.githubEnvironment}. Scoped to CognitoAtEdgeTest-* resources.`,
			assumedBy: new FederatedPrincipal(
				oidcProviderArn,
				{
					StringEquals: {
						'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
						'token.actions.githubusercontent.com:sub': sub,
					},
				},
				'sts:AssumeRoleWithWebIdentity',
			),
			// Keep session length short. The workflow doesn't need more than
			// this and short sessions limit exfiltrated-credential lifetime.
			maxSessionDuration: cdk.Duration.hours(1),
		});

		// Read stack outputs. scripts/lib/stack-outputs.ts queries this to
		// discover the Lambda function name, CloudFront distribution ID, and
		// user pool ID at runtime.
		role.addToPolicy(
			new PolicyStatement({
				effect: Effect.ALLOW,
				actions: ['cloudformation:DescribeStacks'],
				resources: [
					`arn:aws:cloudformation:${this.region}:${this.account}:stack/${STACK_NAME_PREFIX}*/*`,
				],
			}),
		);

		// Update Lambda@Edge function code and publish new versions.
		// Lambda@Edge functions live in us-east-1 regardless of where they run.
		// GetFunction is polled by waitUntilFunctionUpdatedV2. CloudFront also
		// requires GetFunction, EnableReplication* and DisableReplication* to
		// swap the Lambda@Edge version associated with a distribution; the
		// trailing `*` on the replication actions is required by CloudFront.
		// See https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/lambda-edge-permissions.html
		//
		// Functions are listed exactly, not by a `CognitoAtEdgeTest-*` prefix:
		// the test stacks also contain CloudFormation-named CDK helper functions
		// (BucketDeployment, AutoDeleteObjects) whose names start with the stack
		// name. Each function is listed with and without a version qualifier,
		// because the replication actions and GetFunction target `Name:N`.
		const functionArns = props.edgeFunctions.flatMap((fn) => [
			fn.functionArn,
			`${fn.functionArn}:*`,
		]);
		role.addToPolicy(
			new PolicyStatement({
				effect: Effect.ALLOW,
				actions: [
					'lambda:UpdateFunctionCode',
					'lambda:PublishVersion',
					'lambda:GetFunction',
					'lambda:EnableReplication*',
					'lambda:DisableReplication*',
				],
				resources: functionArns,
			}),
		);

		// Read and update the test distributions to associate the new
		// Lambda@Edge version. Scoped by resource tag so this role can only touch
		// distributions tagged Project=CognitoAtEdgeTest in TestScenarioStack.
		role.addToPolicy(
			new PolicyStatement({
				effect: Effect.ALLOW,
				actions: [
					'cloudfront:GetDistribution',
					'cloudfront:GetDistributionConfig',
					'cloudfront:UpdateDistribution',
				],
				resources: [`arn:aws:cloudfront::${this.account}:distribution/*`],
				conditions: {
					StringEquals: {
						'aws:ResourceTag/Project': 'CognitoAtEdgeTest',
					},
				},
			}),
		);

		// Cognito user CRUD for test-user setup/teardown. Scoped by resource tag
		// to the pools tagged Project=CognitoAtEdgeTest in TestScenarioStack, so
		// the role cannot touch other user pools in the account.
		role.addToPolicy(
			new PolicyStatement({
				effect: Effect.ALLOW,
				actions: [
					'cognito-idp:AdminCreateUser',
					'cognito-idp:AdminSetUserPassword',
					'cognito-idp:AdminDeleteUser',
					'cognito-idp:ListUsers',
				],
				resources: [
					`arn:aws:cognito-idp:${this.region}:${this.account}:userpool/*`,
				],
				conditions: {
					StringEquals: {
						'aws:ResourceTag/Project': 'CognitoAtEdgeTest',
					},
				},
			}),
		);

		// ListUserPools does not support resource-level permissions.
		role.addToPolicy(
			new PolicyStatement({
				effect: Effect.ALLOW,
				actions: ['cognito-idp:ListUserPools'],
				resources: ['*'],
			}),
		);

		this.roleArn = role.roleArn;

		new CfnOutput(this, 'RoleArn', {
			value: role.roleArn,
			description:
				'ARN to configure in the GitHub Actions workflow via aws-actions/configure-aws-credentials.',
		});
	}
}
