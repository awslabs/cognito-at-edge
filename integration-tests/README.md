# cognito-at-edge Integration Tests

Automated integration tests for the **cognito-at-edge** package using Playwright and AWS CDK.

## Overview

This directory contains:

- **cdk/**: AWS CDK infrastructure for test environments
- **playwright/**: Playwright browser tests
- **scripts/**: Helper scripts for user management, set up and tear down.

### Test Scenarios

Current:

- **basic-auth**: authentication flow without an app client secret
- **client-secret**: authentication flow with an app client secret, `disableCookieDomain`, a custom `cookiePath`, a `parseAuthPath` of `/oauth2/idpresponse`, and a logout configuration

Planned:

- Token refresh flow
- Logout flow
- CSRF protection
- Cookie settings variations
- Performance metrics

## Quick Start (Local Testing)

### Prerequisites

- Node.js 22+ (for native TypeScript support)
- AWS CLI configured with credentials
- AWS account for testing

### 1. Install Dependencies

```bash
npm install
```

### 2. Deploy Test Infrastructure

Deploy both test stacks (one-time setup, ~30-40 minutes):

```bash
# Bootstrap the AWS account and region for CDK usage, if not already done
npx cdk bootstrap

# Deploy all stacks at once
npm run deploy:test

# Or deploy stacks individually
npx cdk deploy CognitoAtEdgeTest-BasicAuth
npx cdk deploy CognitoAtEdgeTest-ClientSecret
```

Each stack provisions a CloudFront distribution, a Lambda@Edge function, an S3 bucket with a placeholder `index.html`, a Cognito User Pool + Domain, and a User Pool Client (with a Secrets Manager secret for the stack used to test app client secret). Each stack takes ~15-20 minutes on first deploy; most of that is CloudFront propagation.

### 3. Update Lambda Code (Subsequent Runs)

After the initial deployment, use the faster SDK-based update:

```bash
npm run deploy:test:lambda
```

This bundles the Lambda function, updates the code, publishes a new version, and updates CloudFront without running CloudFormation.

### 4. Create Test Users

```bash
npm run test:integration:setup
```

This installs Playwright browsers and creates temporary Cognito users, writing credentials to `integration-tests/test-environment.json`.

### 5. Run Tests

```bash
# Run all tests
npm run test:integration

# Run with browser visible (debugging)
npm run test:integration:headed

# Run Playwright UI mode
npm run test:integration:ui
```

### 6. Cleanup

```bash
# Delete test users (keeps infrastructure)
npm run test:integration:teardown

# Destroy infrastructure entirely (optional)
npm run destroy:test

# Or destroy a single stack
npx cdk destroy CognitoAtEdgeTest-BasicAuth
npx cdk destroy CognitoAtEdgeTest-ClientSecret
```

## Architecture

### Persistent Infrastructure

One persistent CDK stack per test scenario is deployed once via `cdk deploy --all`. Each stack contains CloudFront + Lambda@Edge + S3 + Cognito resources and is reused across test runs (~2-3 minutes per run vs 15-20 minutes for a fresh deployment).

All stacks are defined in a single CDK app at `cdk/bin/cdk.ts`. Run `npx cdk list` to see the current set.

### SDK-Based Lambda Deploy

For CI and iterative local development, `scripts/deploy-lambda.ts` uses the AWS SDK to update Lambda code and CloudFront associations directly, bypassing CloudFormation entirely. This requires far fewer IAM permissions than a full CDK deployment role:

- `lambda:UpdateFunctionCode`, `lambda:PublishVersion`
- `cloudformation:DescribeStacks` (to read stack outputs)
- `cloudfront:ListDistributions`, `cloudfront:GetDistribution*`, `cloudfront:UpdateDistribution`

### Stack Output Discovery

Scripts query CloudFormation at runtime via `scripts/lib/stack-outputs.ts`. No `--outputs-file` JSON files needed. Scenario definitions (names + stack names) are the single source of truth.

### Lambda@Edge Configuration

Lambda@Edge doesn't support environment variables. The CDK stack stores Authenticator config in SSM Parameter Store at `/{functionName}/config`. The Lambda handler (`cdk/lib/function.ts`) reads this on cold start and caches the Authenticator instance.

## Troubleshooting

**`cdk deploy` fails with "Stack already exists"**: the stack is already deployed. Use `npm run deploy:test:lambda` for iterative updates, or `npx cdk destroy` before redeploying.

**`cdk deploy` fails with "Cognito domain already exists"**: the domain prefix is derived as `cae-<testScenario>-<accountId>` in `cdk/lib/TestScenarioStack.ts`, so collisions across accounts are unlikely. If you hit one, update the prefix format there and redeploy.
