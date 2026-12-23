/**
 * Resolves CDK stack outputs by querying CloudFormation directly.
 * Scenarios come from integration-tests/scenarios.ts, shared with the CDK app.
 */
import {
	CloudFormationClient,
	DescribeStacksCommand,
} from '@aws-sdk/client-cloudformation';
import { SCENARIOS as TEST_SCENARIOS } from '../../scenarios.ts';
import { TARGET, targetStackName, unsupportedReason } from '../../target.ts';

const cfn = new CloudFormationClient({ region: 'us-east-1' });

export interface ScenarioDefinition {
	name: string;
	stackName: string;
	/** Path patterns of the scenario's separate handlers, if any. */
	separateHandlerPaths: string[];
}

export const SCENARIOS: ScenarioDefinition[] = TEST_SCENARIOS.filter((s) => {
	const reason = unsupportedReason(s);
	if (reason) console.log(`Not run on ${TARGET}: ${s.testScenario}, ${reason}`);
	return !reason;
}).map((s) => ({
	name: s.testScenario,
	stackName: targetStackName(s.stackName),
	separateHandlerPaths: Object.keys(s.separateHandlers ?? {}),
}));

export interface StackOutput {
	DistributionUrl: string;
	DistributionId: string;
	UserPoolId: string;
	UserPoolClientId: string;
	UserPoolDomain: string;
	/** Empty for the CloudFront Functions stacks. */
	LambdaFunctionName: string;
	/**
	 * Functions on the other cache behaviors, by path pattern (see
	 * TestScenarioProps.separateHandlers). Empty for most scenarios.
	 */
	SeparateHandlerFunctions: Record<string, string>;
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
	const separateHandlerFunctions = get('SeparateHandlerFunctions');

	if (
		!distributionUrl ||
		!distributionId ||
		!userPoolId ||
		!userPoolClientId ||
		!userPoolDomain ||
		(!lambdaFunctionName && TARGET === 'lambda-edge')
	) {
		return undefined;
	}

	return {
		DistributionUrl: distributionUrl,
		DistributionId: distributionId,
		UserPoolId: userPoolId,
		UserPoolClientId: userPoolClientId,
		UserPoolDomain: userPoolDomain,
		LambdaFunctionName: lambdaFunctionName ?? '',
		SeparateHandlerFunctions: separateHandlerFunctions
			? (JSON.parse(separateHandlerFunctions) as Record<string, string>)
			: {},
	};
}
