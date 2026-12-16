/**
 * Deploys the Lambda@Edge function code and updates CloudFront distributions:
 * the function on the default cache behavior, and for scenarios with
 * separate handlers, the function on each of their cache behaviors.
 *
 * This script replaces `cdk deploy` for CI, requiring only:
 *   - lambda:UpdateFunctionCode
 *   - lambda:PublishVersion
 *   - lambda:GetFunction (update waiter, and CloudFront association)
 *   - lambda:EnableReplication*, lambda:DisableReplication* (CloudFront association)
 *   - cloudformation:DescribeStacks
 *   - cloudfront:GetDistribution
 *   - cloudfront:GetDistributionConfig
 *   - cloudfront:UpdateDistribution
 *
 * Prerequisites: Infrastructure must already be deployed via `cdk deploy`.
 *
 * The bundle includes each scenario's authenticatorParams from scenarios.ts
 * (see cdk/lib/function.ts), so this deploys changes to them too. Changes to
 * the stacks' resources, including parseAuthPath (the app client's callback
 * URL), still need `cdk deploy`.
 *
 * Run with: node --experimental-strip-types integration-tests/scripts/deploy-lambda.ts
 */
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execSync, execFileSync } from 'child_process';
import {
	LambdaClient,
	UpdateFunctionCodeCommand,
	PublishVersionCommand,
	waitUntilFunctionUpdatedV2,
} from '@aws-sdk/client-lambda';
import {
	CloudFrontClient,
	GetDistributionConfigCommand,
	UpdateDistributionCommand,
	GetDistributionCommand,
} from '@aws-sdk/client-cloudfront';
import type {
	CacheBehavior,
	DefaultCacheBehavior,
} from '@aws-sdk/client-cloudfront';
import { SCENARIOS, getStackOutputs } from './lib/stack-outputs.ts';

const REGION = 'us-east-1';
const lambda = new LambdaClient({ region: REGION });
// The scenarios update their distributions in parallel, and CloudFront's
// control plane API throttles bursts of calls from one account
// (`Throttling: Rate exceeded`). Retry with more attempts than the default
// 3, and let adaptive mode slow this client down once it is throttled.
const cloudfront = new CloudFrontClient({
	region: REGION,
	maxAttempts: 10,
	retryMode: 'adaptive',
});

/** Bundle the Lambda function using esbuild (same as CDK's NodejsFunction). */
function bundleLambda(): Buffer {
	// The file must be index.js: NodejsFunction sets each function's handler
	// to `index.<export>` (`index.handler`, `index.handleSignIn`, ...). A fresh
	// directory per run, because `zip` adds to an
	// existing archive instead of replacing it.
	const dir = mkdtempSync(join(tmpdir(), 'cognito-at-edge-lambda-'));
	const outfile = join(dir, 'index.js');
	execSync(
		[
			'npx esbuild',
			'integration-tests/cdk/lib/function.ts',
			'--bundle',
			'--platform=node',
			'--target=node24',
			'--external:@aws-sdk/*',
			`--outfile=${outfile}`,
		].join(' '),
		{ stdio: 'inherit' },
	);

	const zipPath = join(dir, 'lambda.zip');
	execFileSync('zip', ['-j', zipPath, outfile]);
	return readFileSync(zipPath);
}

async function updateLambdaFunction(
	fnName: string,
	zipBuffer: Buffer,
	label: string,
): Promise<string> {
	console.log(`[${label}] Updating Lambda function: ${fnName}`);

	await lambda.send(
		new UpdateFunctionCodeCommand({
			FunctionName: fnName,
			ZipFile: zipBuffer,
		}),
	);

	// UpdateFunctionCode returns before the update finishes; PublishVersion
	// fails with ResourceConflictException until LastUpdateStatus=Successful.
	await waitUntilFunctionUpdatedV2(
		{ client: lambda, maxWaitTime: 300 },
		{ FunctionName: fnName },
	);

	// Lambda@Edge requires a published version (not $LATEST)
	const publishResult = await lambda.send(
		new PublishVersionCommand({ FunctionName: fnName }),
	);

	const versionArn = publishResult.FunctionArn;
	if (!versionArn) throw new Error('Failed to get published version ARN');

	console.log(`[${label}] Published version: ${versionArn}`);
	return versionArn;
}

/**
 * Point the viewer-request association of the default cache behavior at
 * `defaultLambdaArn`, and of each other behavior at the ARN for its path
 * pattern in `behaviorLambdaArns`, in a single distribution update.
 */
async function updateDistribution(
	distributionId: string,
	defaultLambdaArn: string,
	behaviorLambdaArns: Record<string, string>,
	label: string,
): Promise<void> {
	console.log(`[${label}] Updating distribution: ${distributionId}`);

	// Get current config
	const configResult = await cloudfront.send(
		new GetDistributionConfigCommand({ Id: distributionId }),
	);
	const config = configResult.DistributionConfig;
	const etag = configResult.ETag;
	if (!config || !etag) throw new Error('Failed to get distribution config');

	setViewerRequestLambda(
		config.DefaultCacheBehavior,
		defaultLambdaArn,
		'default',
	);
	for (const [pathPattern, lambdaArn] of Object.entries(behaviorLambdaArns)) {
		const behavior = config.CacheBehaviors?.Items?.find(
			(b) => b.PathPattern === pathPattern,
		);
		if (!behavior) {
			throw new Error(`No cache behavior found for ${pathPattern}`);
		}
		setViewerRequestLambda(behavior, lambdaArn, pathPattern);
	}

	await cloudfront.send(
		new UpdateDistributionCommand({
			Id: distributionId,
			DistributionConfig: config,
			IfMatch: etag,
		}),
	);

	console.log(
		`[${label}] Distribution update initiated, waiting for deployment...`,
	);
	await waitForDeployment(distributionId, label);
}

function setViewerRequestLambda(
	behavior: CacheBehavior | DefaultCacheBehavior | undefined,
	lambdaArn: string,
	name: string,
): void {
	const viewerRequestAssoc = behavior?.LambdaFunctionAssociations?.Items?.find(
		(a) => a.EventType === 'viewer-request',
	);
	if (!viewerRequestAssoc) {
		throw new Error(
			`No viewer-request Lambda association found on the ${name} behavior`,
		);
	}
	viewerRequestAssoc.LambdaFunctionARN = lambdaArn;
}

async function waitForDeployment(
	distributionId: string,
	label: string,
	timeoutMs = 15 * 60 * 1000,
): Promise<void> {
	const start = Date.now();
	const pollInterval = 15_000;

	while (Date.now() - start < timeoutMs) {
		const result = await cloudfront.send(
			new GetDistributionCommand({ Id: distributionId }),
		);
		const status = result.Distribution?.Status;

		if (status === 'Deployed') {
			console.log(`[${label}] Distribution deployed successfully.`);
			return;
		}

		const elapsed = Math.round((Date.now() - start) / 1000);
		console.log(`[${label}] Status: ${status} (${elapsed}s elapsed)`);
		await new Promise((r) => setTimeout(r, pollInterval));
	}

	throw new Error(
		`Distribution ${distributionId} did not deploy within ${timeoutMs / 60000} minutes`,
	);
}

async function main() {
	// 1. Build the library (Lambda imports from dist/)
	console.log('Building cognito-at-edge library...');
	execSync('npm run build', { stdio: 'inherit' });

	// 2. Bundle the Lambda function
	console.log('\nBundling Lambda function...');
	const zipBuffer = bundleLambda();
	console.log(`Bundle size: ${(zipBuffer.length / 1024).toFixed(1)} KB\n`);

	// 3. Update scenarios in parallel — each targets an independent Lambda +
	// distribution, and the dominant cost is CloudFront's 5-15 min replication wait.
	const results = await Promise.allSettled(
		SCENARIOS.map(async (scenario) => {
			const label = scenario.name;

			const stack = await getStackOutputs(scenario);
			if (!stack) {
				console.warn(`[${label}] Could not resolve outputs, skipping`);
				return;
			}
			// A stack deployed before the scenario got (all) its separate
			// handlers has no cache behavior for the missing paths, so the
			// default behavior's handle() would answer them and the tests
			// would not exercise the separate handlers.
			const missing = scenario.separateHandlerPaths.filter(
				(p) => !(p in stack.SeparateHandlerFunctions),
			);
			if (missing.length) {
				throw new Error(
					`[${label}] ${scenario.stackName} has no function for ${missing.join(', ')}: run npx cdk deploy ${scenario.stackName}`,
				);
			}

			// All of a stack's functions run the same bundle (function.ts),
			// each with its own handler export.
			const [versionArn, ...behaviorVersionArns] = await Promise.all(
				[
					stack.LambdaFunctionName,
					...Object.values(stack.SeparateHandlerFunctions),
				].map((fnName) => updateLambdaFunction(fnName, zipBuffer, label)),
			);
			const behaviorLambdaArns = Object.fromEntries(
				Object.keys(stack.SeparateHandlerFunctions).map((pathPattern, i) => [
					pathPattern,
					behaviorVersionArns[i],
				]),
			);
			await updateDistribution(
				stack.DistributionId,
				versionArn,
				behaviorLambdaArns,
				label,
			);
			console.log(`[${label}] Done`);
		}),
	);

	const failed = results.filter((r) => r.status === 'rejected');
	if (failed.length) {
		for (const f of failed) console.error(f.reason);
		throw new Error(
			`${failed.length}/${results.length} scenario deploys failed`,
		);
	}

	console.log('\nAll distributions updated.');
}

main().catch((err: unknown) => {
	console.error('\nDeploy failed:', err);
	process.exit(1);
});
