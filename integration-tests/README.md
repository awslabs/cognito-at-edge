# cognito-at-edge Integration Tests

Automated integration tests for the **cognito-at-edge** package using Playwright and AWS CDK.

## Overview

This directory contains:

- **cdk/**: AWS CDK infrastructure for test environments
- **playwright/**: Playwright browser tests
- **scripts/**: Helper scripts for user management, set up and tear down.

### Test Scenarios

Current:

- **basic-auth**: authentication flow without an app client secret, with default settings apart from a logout configuration
- **client-secret**: authentication flow with an app client secret, `disableCookieDomain`, a custom `cookiePath`, a `parseAuthPath` of `/oauth2/idpresponse`, and a logout configuration
- **managed-login**: the same settings as basic-auth, with the user pool domain on Cognito's managed login instead of the classic hosted UI
- **csrf-protection**: the same settings as basic-auth, plus `csrfProtection`. Tests the nonce, nonceHmac and pkce cookies across login, that the callback is rejected when its state or CSRF cookies don't match, and a deep link with several query parameters. The `nonceSigningSecret` is a Secrets Manager secret that the stack generates on first deploy. The SSM config gets it through a CloudFormation dynamic reference, so it is never in the repo or the synthesized template, but it is stored in plain text in the SSM config parameter, like the app client secret
- **separate-handlers**: the authentication gateway setup, with `handleSignIn`, `handleParseAuth`, `handleRefreshToken` and `handleSignOut` each on its own cache behavior (`/signIn`, `/parseAuth`, `/refreshToken`, `/logout`) and Lambda@Edge function, and `handle()` on the default behavior to protect the content

Every scenario also tests refreshing the session when the id token is invalid and returning to a deep link (path and query string) after login, and that logout clears the cookies and revokes the refresh token (`playwright/tests/session-tests.ts`). Logout is tested with and without an app client secret, because revoking the refresh token takes a different request in each case.

Every scenario runs in Chromium, Firefox and WebKit, emulating the `Desktop Chrome`, `Desktop Firefox` and `Desktop Safari` devices. Playwright's WebKit is close to Safari's engine but is not Safari, so it catches most Safari cookie and redirect differences, not all of them.

Planned:

- Cookie settings variations
- Performance metrics

### CloudFront Functions Target

The same scenarios and spec files also run against the [CloudFront Functions build](../cloudfront-functions/README.md), on their own stacks (`CognitoAtEdgeCffTest-*`). `INTEGRATION_TARGET=cloudfront-functions` selects them, and these scripts set it (see `target.ts`). `network-calls.ts` has the tests that only make sense there: Cognito unreachable, and a key missing from the KeyValueStore.

```bash
npm run deploy:test:cff
npm run test:integration:cff:setup
npm run test:integration:cff -- --project 'csrf-protection-*'
npm run test:integration:cff:teardown
npm run destroy:test:cff
```

- For **client-secret** and **csrf-protection**, a custom resource writes the secret to the function's KeyValueStore. It is not in the template or in the function's code.
- The tests that show a known bug of the Lambda@Edge library call `knownLambdaEdgeBug()`. They are expected to fail on Lambda@Edge, and must pass on CloudFront Functions.
- A test environment file holds one target at a time: run the setup again when you switch.

### Adding a Test Scenario

1. Add an entry to `SCENARIOS` in `scenarios.ts`. The CDK app, the scripts, `playwright.config.ts` and the Lambda@Edge handler all read this list. The stack name must start with `CognitoAtEdgeTest-` (`STACK_NAME_PREFIX` in `cdk/lib/environment.ts`); the type of `stackName` enforces it.
2. Add the tests as `playwright/tests/<testScenario>.spec.ts`. Playwright creates one project per scenario and browser, named `<testScenario>-<browser>` (for example `basic-auth-webkit`), and runs that file against the scenario's distribution. Tests get the scenario name from the `scenario` fixture, not from the project name. To mark a test as failing in one browser only, use the `browserName` fixture: `test.fail(browserName === 'webkit', '<reason and issue link>')`.
3. Deploy the new stack with `npm run deploy:test`. Later changes to the scenario's `authenticatorParams` only need `npm run deploy:test:lambda`, which CI runs, because the handler bundles them (see [Lambda@Edge Configuration](#lambdaedge-configuration)). Changes that touch the stack's resources need `npm run deploy:test`: the other fields, such as `generateAppClientSecret` or `managedLogin`, and `parseAuthPath`, which also sets the app client's callback URL.
4. Redeploy the CI role so it can update the new Lambda@Edge functions: `npx cdk deploy CognitoAtEdge-CiRole`, with the same administrator credentials as in [One-Time Setup](#one-time-setup). Until then, CI runs fail with an access denied error on the new functions.

## Quick Start (Local Testing)

### Prerequisites

- Node.js 22.22.1+ (CI uses Node.js 24)
- AWS credentials for a test account, in any form the AWS CLI and SDK pick up (profile, environment variables, SSO)
- The `zip` command (`deploy:test:lambda` packages the bundle with it)
- The system libraries Playwright's browsers need. On Ubuntu and Debian, install them once with `sudo npx playwright install-deps chromium firefox webkit`; Playwright prints the missing ones when it installs the browsers. Other Linux distributions, such as Amazon Linux, can run Chromium and Firefox but usually not WebKit: run the WebKit projects in CI, or in the Playwright Docker image (see [Run Tests](#5-run-tests)). There, `npm run test:integration:setup` prints a "Host system is missing dependencies to run browsers" warning with an `apt-get` command. It is expected and needs no fix: the missing libraries are WebKit's, and Playwright's WebKit build also needs a newer glibc than Amazon Linux 2023 has (2.38, against 2.34), so installing packages would not make it run. The setup still succeeds.

### 1. Install Dependencies

```bash
npm install
```

### 2. Deploy Test Infrastructure

Deploy all test scenario stacks (one-time setup, ~30-40 minutes):

```bash
# Build the library: the CDK app bundles the Lambda@Edge handler from dist/,
# and every cdk command, including bootstrap, synthesizes the app
npm run build

# Bootstrap the AWS account and region for CDK usage, if not already done
npx cdk bootstrap

# Build the library and deploy all test scenario stacks
npm run deploy:test

# Or deploy stacks individually, after npm run build
npx cdk deploy CognitoAtEdgeTest-BasicAuth
npx cdk deploy CognitoAtEdgeTest-ClientSecret
npx cdk deploy CognitoAtEdgeTest-ManagedLogin
npx cdk deploy CognitoAtEdgeTest-CsrfProtection
npx cdk deploy CognitoAtEdgeTest-SeparateHandlers
```

Each stack provisions a CloudFront distribution, a Lambda@Edge function (one per cache behavior for separate-handlers), an S3 bucket with a placeholder `index.html`, a Cognito User Pool + Domain, a User Pool Client (with an app client secret for the client-secret scenario), a Secrets Manager secret holding the nonce signing secret for the csrf-protection scenario, and an SSM parameter with the Authenticator settings derived from these resources. The parameter is a plain `String`, not a `SecureString` or a Secrets Manager secret, so the app client secret and the nonce signing secret in it are readable by anyone in the account with `ssm:GetParameter` on it; the handler redacts them when it logs the configuration. Each stack takes ~15-20 minutes on first deploy; most of that is CloudFront propagation.

### 3. Update Lambda Code (Subsequent Runs)

After the initial deployment, use the faster SDK-based update:

```bash
npm run deploy:test:lambda
```

This builds the library, bundles the Lambda function, updates the code, publishes a new version, and updates CloudFront without running CloudFormation.

### 4. Create Test Users

```bash
npm run test:integration:setup
```

This installs the Chromium, Firefox and WebKit builds Playwright uses (without system libraries, see [Prerequisites](#prerequisites)) and creates temporary Cognito users, writing credentials to `integration-tests/test-environment.json`.

### 5. Run Tests

```bash
# Run all tests
npm run test:integration

# Run with browser visible (debugging)
npm run test:integration:headed

# Run Playwright UI mode
npm run test:integration:ui

# Run one scenario in every browser, one browser for every scenario, or one of each
npm run test:integration -- --project 'basic-auth-*'
npm run test:integration -- --project '*-webkit'
npm run test:integration -- --project basic-auth-webkit
```

Locally, all projects run in parallel, including the same scenario in different browsers. They share one test user per scenario, which is safe: each test logs in from its own browser context and gets its own refresh token, and logout revokes only that token.

If WebKit cannot run on your machine, run the tests in the Playwright Docker image matching the `@playwright/test` version in `package-lock.json`. The tests only need `test-environment.json`, not AWS credentials, so create the users on the host first:

```bash
npm run test:integration:setup
docker run --rm --ipc=host -v "$PWD":/work -w /work \
  mcr.microsoft.com/playwright:v<version>-noble \
  npx playwright test --project '*-webkit'
```

### 6. Cleanup

```bash
# Delete test users (keeps infrastructure)
npm run test:integration:teardown

# Destroy infrastructure entirely (optional)
npm run destroy:test

# Or destroy a single stack
npx cdk destroy --exclusively CognitoAtEdgeTest-BasicAuth
npx cdk destroy --exclusively CognitoAtEdgeTest-ClientSecret
npx cdk destroy --exclusively CognitoAtEdgeTest-ManagedLogin
npx cdk destroy --exclusively CognitoAtEdgeTest-CsrfProtection
npx cdk destroy --exclusively CognitoAtEdgeTest-SeparateHandlers
```

Keep `--exclusively`: the CI role stack depends on the test stacks, and without it `cdk destroy` also destroys the stacks that depend on the ones you name.

## Continuous Integration

The [Integration tests workflow](../.github/workflows/integration-tests.yml) runs the suite in GitHub Actions against the persistent test stacks.

### Triggering

The workflow never uses `pull_request_target`, following GitHub Actions security guidance: code from a PR only gets AWS credentials after a maintainer approves the run on the `integration-tests` GitHub Environment.

**PRs from a branch in this repo** (contributors with write access):

1. A maintainer applies the `run-integration-tests` label.
2. The run waits for review on the `integration-tests` environment. A required reviewer checks the PR's current commit, including any changes to `.github/workflows/`, `package.json`, `package-lock.json` and `integration-tests/`, then approves it (Review deployments → Approve and deploy).
3. Results are posted as a PR comment and as the `integration-tests/result` commit status on the PR's head commit, which [merge enforcement](#merge-enforcement) requires.

While the label is on, every push starts a new run that waits for approval again. Remove the label to stop testing a PR.

**PRs from a fork**: GitHub does not issue OIDC tokens to fork PR workflows, so the job is skipped. Nothing from the fork is pushed to this repository: a maintainer runs the workflow on `main`, so the workflow file always comes from `main`, and it checks out the reviewed fork commit by SHA. To test a fork's commit, a maintainer:

1. Reviews the PR at a specific commit, and notes its full 40-character SHA.
2. Runs the workflow manually: Actions → Integration tests → Run workflow, on branch `main`, with `pr_number` set to the fork PR's number and `sha` set to the reviewed commit. The run fails without waiting for approval unless both are set, `sha` is a full lowercase SHA, and the branch is `main`.
3. Approves the environment deployment only if the run's summary (the `validate-inputs` job) shows that SHA and PR number. A later push to the PR cannot change what this run tests.
4. Repeats from step 1 for each new commit the contributor pushes. The results comment warns when the PR's head is no longer the tested commit, and the new head has no `integration-tests/result` status until it is tested.

**Push to `main`**: each merge queues a run, also behind the environment approval.

> **Before approving a run**: the code under test runs with the CI role's AWS credentials, and for PR runs the workflow file itself comes from the PR branch (for manual runs it comes from `main`). Review the exact commit before approving. Dependency lifecycle scripts are skipped (`npm ci --ignore-scripts`), but the test, setup and deploy scripts all come from that commit.

### Workflow Steps

1. For manual runs, check the `pr_number` and `sha` inputs before waiting for approval. Then check out the commit under test (`sha` for manual runs) and install dependencies with lifecycle scripts disabled.
2. Assume the CI role via AWS OIDC (no long-lived credentials in GitHub).
3. Deploy Lambda code with `npm run deploy:test:lambda`. This uses `scripts/deploy-lambda.ts` to update the Lambda + CloudFront directly via the AWS SDK, avoiding a full `npx cdk deploy` in CI. See [SDK-Based Lambda Deploy](#sdk-based-lambda-deploy) for the IAM permissions this requires.
4. Create temporary Cognito users with `npm run test:integration:setup`.
5. Run Playwright tests with `npm run test:integration`: every scenario in Chromium, Firefox and WebKit, one test at a time (`workers: 1` on CI). The browsers and their system libraries are installed before the job gets AWS credentials (`npx playwright install --with-deps`).
6. Delete temporary users with `npm run test:integration:teardown` (always runs, even on test failure).
7. Upload the Playwright HTML report (with failure screenshots) and `test-results.json` as the `integration-test-results` artifact, kept 3 days. On this public repository any signed-in GitHub user can download it. Traces and videos, which record form input and network traffic, are turned off when `CI` is set. The tests keep passwords and tokens out of step titles and assertion messages, but a failure screenshot can still show the username, and the page snapshot in `error-context.md` the password. Those passwords and tokens belong to the temporary users, which step 6 deletes before the upload. If it fails, the job fails, and the next run's teardown deletes the leftover users.

8. For PR runs and manual runs with `pr_number`, a separate `report` job without AWS access posts the `integration-tests/result` commit status (on the PR's head commit, or on `sha` for manual runs) and a summary comment on the PR (pass/fail counts, duration, run link). It is the only job with `statuses: write`, and it does not run when the test job is skipped.

Runs share the test stacks, so the test job never runs two at once. It uses job-level `concurrency: integration-tests` with `queue: max`, so waiting runs queue up instead of the newest one cancelling the others, and runs whose test job is skipped never join the queue.

### One-Time Setup

Do these steps in order. The environment's protection rules must exist before the role does: a job that references a missing environment creates it with no protection rules, and anyone who can push a workflow to this repository could then assume the role (its name, `CognitoAtEdgeTest-CiRole`, is fixed, and the account ID is visible in the Cognito domain prefix).

1. **Create and protect the GitHub Environment**: Settings → Environments → New environment, named `integration-tests`:
   - **Required reviewers**: the maintainers team. Enable **Prevent self-review** so whoever triggered a run cannot approve it.
   - **Allow administrators to bypass configured protection rules**: turn this off. GitHub enables it by default, and it would let a repository admin start a run without anyone else's approval.
   - **Deployment branches and tags**: selected branches and tags, with the rules `main` and `refs/pull/*/merge`. GitHub matches these rules against the run's `GITHUB_REF`, which is `refs/pull/<number>/merge` for PR runs. Fork PR runs also match the last rule, but they never get an OIDC token and the job skips them.

2. **Deploy the CI role** with credentials that can create IAM resources in the test account:

   ```bash
   npx cdk deploy CognitoAtEdge-CiRole
   ```

   This creates the GitHub Actions OIDC provider and the `CognitoAtEdgeTest-CiRole` role (`cdk/lib/CiRoleStack.ts`). The stack reads the Lambda@Edge function ARNs from the test stacks' outputs, so CDK deploys the test stacks first if they are not up to date. An account can have only one provider for `token.actions.githubusercontent.com`. If one already exists, pass its ARN as `existingOidcProviderArn` in `cdk/bin/cdk.ts`. Note the `RoleArn` stack output.

   The role trusts only jobs from `awslabs/cognito-at-edge` that reference the `integration-tests` environment. Its permissions are limited to reading the `CognitoAtEdgeTest-*` stacks, updating the Lambda@Edge functions of each test stack by exact ARN, updating distributions tagged `Project=CognitoAtEdgeTest`, listing user pools, and managing users in user pools tagged `Project=CognitoAtEdgeTest`.

3. **Set the environment variable** `AWS_ROLE_ARN` on the `integration-tests` environment to the `RoleArn` output from step 2. The role ARN is not a secret.

4. **Create the label** `run-integration-tests` (Issues → Labels).

5. **Require the integration tests for merging**, as described in [Merge Enforcement](#merge-enforcement).

> **Warning**: delete the CI role stack (`npx cdk destroy --exclusively CognitoAtEdge-CiRole`) before you delete or rename the `integration-tests` environment. The role trusts any job that references an environment with that name, and the next job that references the missing environment recreates it without protection rules. To set the environment up again, follow these steps from step 1.

### Merge Enforcement

The workflow alone doesn't block merging an untested PR. Add a ruleset (Settings → Rules → Rulesets) or branch protection rule on `main` with, next to the existing **Require review from Code Owners**:

- **Require status checks to pass**, with the status check `integration-tests/result` restricted to the **GitHub Actions** app as its source, so that only a workflow run can satisfy it.
- **Require approval of the most recent reviewable push**, so that whoever pushed last cannot approve their own push.
- **Dismiss stale pull request approvals when new commits are pushed**.

Require `integration-tests/result`, not the test job's check: GitHub treats a skipped job as passing, so unlabelled PRs and fork PRs, where the job is skipped, would satisfy it. The status is posted only by a run that tested the commit, so a new push leaves the new head without it and blocks merging until that head is tested.

As a result, every PR, including Dependabot PRs, needs a labelled or manual integration test run, approved on the `integration-tests` environment, before it can merge.

The status is only as trustworthy as the workflow file that posts it. For PR runs from a branch in this repository that file comes from the PR, so a PR that changes `.github/workflows/` could post the status without running the tests. Code Owners review of `.github/` (see `CODEOWNERS`) and the approval rules above make sure a maintainer reviews such a change before it merges.

## Architecture

### Persistent Infrastructure

One persistent CDK stack per test scenario is deployed once via `npm run deploy:test`. Each stack contains CloudFront + Lambda@Edge + S3 + Cognito resources and is reused across test runs (~2-3 minutes per run vs 15-20 minutes for a fresh deployment).

All stacks, including the `CognitoAtEdge-CiRole` stack for CI, are defined in a single CDK app at `cdk/bin/cdk.ts`. Run `npx cdk list` to see the current set. The `deploy:test` and `destroy:test` scripts select the test scenario stacks with the `CognitoAtEdgeTest-*` pattern, which does not match the CI role stack (`CognitoAtEdge-CiRole`).

The CI role stack references the test stacks' functions weakly (`Fn::GetStackOutput` instead of a CloudFormation export), so the test stacks can be destroyed and redeployed without touching it. The function names are fixed, so the ARNs in the role's policy stay valid across redeploys. The stack still depends on the test stacks, which is why `destroy:test` uses `--exclusively`.

### SDK-Based Lambda Deploy

For CI and iterative local development, `scripts/deploy-lambda.ts` uses the AWS SDK to update Lambda code and CloudFront associations directly, bypassing CloudFormation entirely. This requires far fewer IAM permissions than a full CDK deployment role:

- `lambda:UpdateFunctionCode`, `lambda:PublishVersion`, `lambda:GetFunction`
- `lambda:EnableReplication*`, `lambda:DisableReplication*` (required by CloudFront to swap the associated Lambda@Edge version)
- `cloudformation:DescribeStacks` (to read stack outputs)
- `cloudfront:GetDistribution`, `cloudfront:GetDistributionConfig`, `cloudfront:UpdateDistribution`

### Stack Output Discovery

Scripts query CloudFormation at runtime via `scripts/lib/stack-outputs.ts`. No `--outputs-file` JSON files needed. The scenario names and stack names come from `scenarios.ts`, the same list the CDK app uses.

### Lambda@Edge Configuration

Lambda@Edge doesn't support environment variables. The Authenticator config comes from two places:

- The scenario's `authenticatorParams` in `scenarios.ts`, bundled into the handler (`cdk/lib/function.ts`). The handler finds its scenario from its function name, `CognitoAtEdgeTest-<testScenario>`, or `CognitoAtEdgeTest-<testScenario>-<handler>` for a separate handler. Every function runs the same bundle: `function.ts` exports `handler` (`handle()`, on the default behavior) and one export per separate handler. Both `cdk deploy` and `npm run deploy:test:lambda` bundle the handler, so CI always tests the scenario config of the commit under test.
- The values derived from the stack's resources (`region`, `userPoolId`, `userPoolAppId`, `userPoolAppSecret`, `userPoolDomain`, and `csrfProtection` with its generated `nonceSigningSecret`), which the CDK stack stores in SSM Parameter Store at `/CognitoAtEdgeTest-<testScenario>/config`, one parameter per scenario that all its functions read. Only `cdk deploy` writes them.

The handler reads the parameter on cold start, merges the two, and caches the Authenticator instance.

`scripts/deploy-lambda.ts` updates every function of a stack and points each cache behavior at its new version, in one distribution update. It finds the separate handlers' functions in the `SeparateHandlerFunctions` stack output (path pattern to function name).

## Troubleshooting

**`cdk deploy` fails with "Stack already exists"**: the stack is already deployed. Use `npm run deploy:test:lambda` for iterative updates, or `npx cdk destroy` before redeploying.

**`cdk deploy` fails with "Cognito domain already exists"**: the domain prefix is derived as `cae-<testScenario>-<accountId>` in `cdk/lib/TestScenarioStack.ts`, so collisions across accounts are unlikely. If you hit one, update the prefix format there and redeploy.
