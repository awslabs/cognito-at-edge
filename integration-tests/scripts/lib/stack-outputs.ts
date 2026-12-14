/**
 * Resolves CDK stack outputs by querying CloudFormation directly.
 * Scenarios come from integration-tests/scenarios.ts, shared with the CDK app.
 */
import {
	CloudFormationClient,
	DescribeStacksCommand,
} from '@aws-sdk/client-cloudformation';
import { SCENARIOS as TEST_SCENARIOS } from '../../scenarios.ts';

const cfn = new CloudFormationClient({ region: 'us-east-1' });

export interface ScenarioDefinition {
	name: string;
	stackName: string;
}

export const SCENARIOS: ScenarioDefinition[] = TEST_SCENARIOS.map((s) => ({
	name: s.testScenario,
	stackName: s.stackName,
}));

export interface StackOutput {
	DistributionUrl: string;
	DistributionId: string;
	UserPoolId: string;
	UserPoolClientId: string;
	UserPoolDomain: string;
	LambdaFunctionName: string;
}

/** Query CloudFormation for a stack's outputs. */
export async function getStackOutputs(
	scenario: ScenarioDefinition,
): Promise<StackOutput | undefined> {
	console.log(`  Querying CloudFormation stack: ${scenario.stackName}`);

	const result = await cfn.send(
		new DescribeStacksCommand({ StackName: scenario.stackName }),
	);
	const outputs = result.Stacks?.[0]?.Outputs;
	if (!outputs) return undefined;

	const get = (key: string) =>
		outputs.find((o) => o.OutputKey === key)?.OutputValue;

	const distributionUrl = get('DistributionUrl');
	const distributionId = get('DistributionId');
	const userPoolId = get('UserPoolId');
	const userPoolClientId = get('UserPoolClientId');
	const userPoolDomain = get('UserPoolDomain');
	const lambdaFunctionName = get('LambdaFunctionName');

	if (
		!distributionUrl ||
		!distributionId ||
		!userPoolId ||
		!userPoolClientId ||
		!userPoolDomain ||
		!lambdaFunctionName
	) {
		return undefined;
	}

	return {
		DistributionUrl: distributionUrl,
		DistributionId: distributionId,
		UserPoolId: userPoolId,
		UserPoolClientId: userPoolClientId,
		UserPoolDomain: userPoolDomain,
		LambdaFunctionName: lambdaFunctionName,
	};
}
