import { defineConfig, devices } from '@playwright/test';
import { existsSync, readFileSync } from 'fs';
import { SCENARIOS } from './integration-tests/scenarios';
import { unsupportedReason } from './integration-tests/target';

const ENV_PATH = './integration-tests/test-environment.json';

if (!existsSync(ENV_PATH)) {
	console.error(
		`\n✗ ${ENV_PATH} not found. Run "npm run test:integration:setup" first.\n`,
	);
	process.exit(1);
}

const envData = JSON.parse(readFileSync(ENV_PATH, 'utf-8')) as Partial<
	Record<string, { distributionUrl?: string }>
>;

function getBaseURL(scenario: string): string | undefined {
	return envData[scenario]?.distributionUrl;
}

/**
 * Browsers every scenario runs in, with the device each one emulates. Project
 * names are `<testScenario>-<name>`, so `--project 'basic-auth-*'` selects one
 * scenario and `--project '*-webkit'` one browser.
 */
const BROWSERS = [
	{ name: 'chromium', device: 'Desktop Chrome' },
	{ name: 'firefox', device: 'Desktop Firefox' },
	{ name: 'webkit', device: 'Desktop Safari' },
] as const;

/**
 * Playwright configuration for cognito-at-edge integration tests.
 * See https://playwright.dev/docs/test-configuration
 */
export default defineConfig({
	testDir: './integration-tests/playwright/tests',

	// Maximum time one test can run
	timeout: 60000,

	// Run tests in files in parallel
	fullyParallel: true,

	// Fail the build on CI if you accidentally left test.only in the source code
	forbidOnly: !!process.env.CI,

	// Retry on CI only
	retries: process.env.CI ? 1 : 0,

	// Opt out of parallel tests on CI
	workers: process.env.CI ? 1 : undefined,

	// Reporter to use
	reporter: [
		['html', { outputFolder: 'playwright-report' }],
		['json', { outputFile: 'test-results.json' }],
		['list'],
	],

	// Shared settings for all the projects below
	use: {
		// Traces and videos record form input and network traffic, including the
		// temporary test password and Cognito tokens. CI uploads the report as a
		// downloadable artifact, so keep them local-only.
		trace: process.env.CI ? 'off' : 'retain-on-failure',

		// Screenshot on failure
		screenshot: 'only-on-failure',

		video: process.env.CI ? 'off' : 'retain-on-failure',
	},

	// One project per scenario and browser, running
	// playwright/tests/<testScenario>.spec.ts. The fixtures read the scenario
	// from `metadata`, since the project name also contains the browser.
	projects: SCENARIOS.filter((s) => !unsupportedReason(s)).flatMap(
		({ testScenario }) =>
			BROWSERS.map(({ name, device }) => ({
				name: `${testScenario}-${name}`,
				testMatch: `**/${testScenario}.spec.ts`,
				metadata: { scenario: testScenario },
				use: {
					...devices[device],
					baseURL: getBaseURL(testScenario),
				},
			})),
	),
});
