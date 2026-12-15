import * as cdk from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { Code, Function, Runtime } from 'aws-cdk-lib/aws-lambda';
import { CiRoleStack } from '../integration-tests/cdk/lib/CiRoleStack';

const ACCOUNT = '123456789012';
const ENV = { account: ACCOUNT, region: 'us-east-1' };
const PRODUCERS = ['TestScenarioA', 'TestScenarioB'];

// Stand-ins for TestScenarioStack, which bundles the handler and needs dist/.
function producerStacks(app: cdk.App): cdk.Stack[] {
	return PRODUCERS.map((id) => {
		const stack = new cdk.Stack(app, id, { env: ENV });
		new Function(stack, 'AuthLambda', {
			runtime: Runtime.NODEJS_24_X,
			handler: 'index.handler',
			code: Code.fromInline('exports.handler = async () => {};'),
		});
		return stack;
	});
}

function synthAll(props: { existingOidcProviderArn?: string } = {}): {
	ci: Template;
	producers: Template[];
} {
	const app = new cdk.App();
	const producers = producerStacks(app);
	const stack = new CiRoleStack(app, 'TestCiRole', {
		env: ENV,
		githubOrg: 'awslabs',
		githubRepo: 'cognito-at-edge',
		githubEnvironment: 'integration-tests',
		edgeFunctions: producers.map((p) => {
			const fn = p.node.findChild('AuthLambda');
			if (!(fn instanceof Function)) {
				throw new Error(`${p.stackName}/AuthLambda is not a Function`);
			}
			return fn;
		}),
		...props,
	});
	return {
		ci: Template.fromStack(stack),
		producers: producers.map((p) => Template.fromStack(p)),
	};
}

function synth(props: { existingOidcProviderArn?: string } = {}): Template {
	return synthAll(props).ci;
}

// Fn::GetStackOutput reads an output from another stack without an export.
function stackOutput(stackName: string): object {
	return {
		'Fn::GetStackOutput': {
			StackName: stackName,
			Region: 'us-east-1',
			OutputName: expect.any(String) as string,
		},
	};
}

type Statement = {
	Action: string | string[];
	Resource: unknown;
	Condition?: unknown;
};

function ciRoleStatements(template: Template): Statement[] {
	const policies = template.findResources('AWS::IAM::Policy', {
		Properties: { Roles: [{ Ref: Match.stringLikeRegexp('^CiRole') }] },
	});
	return Object.values(policies).flatMap(
		(p) =>
			(p as { Properties: { PolicyDocument: { Statement: Statement[] } } })
				.Properties.PolicyDocument.Statement,
	);
}

function statementFor(template: Template, action: string): Statement {
	const statement = ciRoleStatements(template).find((s) =>
		([] as string[]).concat(s.Action).includes(action),
	);
	if (!statement) throw new Error(`No statement grants ${action}`);
	return statement;
}

describe('CiRoleStack', () => {
	test('trusts only the integration-tests environment of the repo', () => {
		const roles = synth().findResources('AWS::IAM::Role', {
			Properties: {
				RoleName: 'CognitoAtEdgeTest-CiRole',
				MaxSessionDuration: 3600,
				AssumeRolePolicyDocument: {
					Statement: [
						Match.objectEquals({
							Action: 'sts:AssumeRoleWithWebIdentity',
							Effect: 'Allow',
							Principal: Match.anyValue(),
							Condition: {
								StringEquals: {
									'token.actions.githubusercontent.com:aud':
										'sts.amazonaws.com',
									'token.actions.githubusercontent.com:sub':
										'repo:awslabs/cognito-at-edge:environment:integration-tests',
								},
							},
						}),
					],
				},
			},
		});
		expect(Object.keys(roles)).toHaveLength(1);
	});

	test('limits Lambda access to the exact edge functions and their versions', () => {
		const statement = statementFor(synth(), 'lambda:UpdateFunctionCode');
		expect(statement.Action).toStrictEqual([
			'lambda:UpdateFunctionCode',
			'lambda:PublishVersion',
			'lambda:GetFunction',
			'lambda:EnableReplication*',
			'lambda:DisableReplication*',
		]);
		expect(statement.Resource).toStrictEqual(
			PRODUCERS.flatMap((name) => [
				stackOutput(name),
				{ 'Fn::Join': ['', [stackOutput(name), ':*']] },
			]),
		);
		expect(statement.Condition).toBeUndefined();
	});

	test('references the edge functions weakly, without exports', () => {
		const outputs = synthAll().producers.map((producer) =>
			Object.values(producer.findOutputs('*')),
		);
		expect(outputs).toStrictEqual(
			PRODUCERS.map(() => [
				{ Value: { 'Fn::GetAtt': [expect.any(String), 'Arn'] } },
			]),
		);
	});

	test.each([
		['cloudfront:UpdateDistribution'],
		['cloudfront:GetDistributionConfig'],
		['cognito-idp:AdminCreateUser'],
		['cognito-idp:AdminDeleteUser'],
		['cognito-idp:ListUsers'],
	])('requires the Project tag for %s', (action) => {
		expect(statementFor(synth(), action).Condition).toStrictEqual({
			StringEquals: { 'aws:ResourceTag/Project': 'CognitoAtEdgeTest' },
		});
	});

	test('grants no wildcard resource except the actions without resource-level permissions', () => {
		const wildcardActions = ciRoleStatements(synth())
			.filter((s) => ([] as unknown[]).concat(s.Resource).includes('*'))
			.flatMap((s) => ([] as string[]).concat(s.Action));
		expect(wildcardActions).toStrictEqual(['cognito-idp:ListUserPools']);
	});

	test('creates the GitHub OIDC provider by default', () => {
		const providers = synth().findResources(
			'Custom::AWSCDKOpenIdConnectProvider',
		);
		expect(Object.keys(providers)).toHaveLength(1);
	});

	test('reuses an existing OIDC provider when given', () => {
		const providerArn = `arn:aws:iam::${ACCOUNT}:oidc-provider/token.actions.githubusercontent.com`;
		const template = synth({ existingOidcProviderArn: providerArn });
		const roles = template.findResources('AWS::IAM::Role', {
			Properties: {
				RoleName: 'CognitoAtEdgeTest-CiRole',
				AssumeRolePolicyDocument: {
					Statement: [
						Match.objectLike({ Principal: { Federated: providerArn } }),
					],
				},
			},
		});
		expect(
			Object.keys(
				template.findResources('Custom::AWSCDKOpenIdConnectProvider'),
			),
		).toHaveLength(0);
		expect(Object.keys(roles)).toHaveLength(1);
	});
});
