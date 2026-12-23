// End-to-end test of the deployed test stack: node e2e.mjs [--wait-expiry]
// Reads cdk-outputs.json (written by npm run deploy). The test user's password is read from
// Secrets Manager and only typed into the hosted UI; tokens are printed as 8 characters at most.
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
	SecretsManagerClient,
	GetSecretValueCommand,
} from '@aws-sdk/client-secrets-manager';
import '@aws-sdk/signature-v4a';
import {
	CloudFrontKeyValueStoreClient,
	DeleteKeyCommand,
	DescribeKeyValueStoreCommand,
	GetKeyCommand,
	PutKeyCommand,
} from '@aws-sdk/client-cloudfront-keyvaluestore';
import { chromium } from 'playwright';

const outputs = Object.values(
	JSON.parse(readFileSync(new URL('cdk-outputs.json', import.meta.url))),
)[0];
const SITE = `https://${outputs.DistributionDomain}`;
const BASE = `CognitoIdentityServiceProvider.${outputs.ClientId}`;
const LOGIN = `__Host-${BASE}`; // cookies of a login attempt: .nonce and .pkce
const USER = outputs.TestUsername;
const WAIT_EXPIRY = process.argv.includes('--wait-expiry');

const results = [];
function check(name, ok, detail = '') {
	results.push({ name, ok });
	console.log(
		`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`,
	);
}
const kvs = new CloudFrontKeyValueStoreClient({ region: 'us-east-1' });
const KvsARN = outputs.KeyValueStoreArn;
async function kvsWrite(command, input) {
	const { ETag } = await kvs.send(new DescribeKeyValueStoreCommand({ KvsARN }));
	await kvs.send(new command({ KvsARN, IfMatch: ETag, ...input }));
}
// KVS changes reach each edge host on its own schedule; poll until the expected status is
// seen on 5 requests in a row, so the next checks do not land on a host that lags.
async function waitFor(path, cookies, status, seconds = 180) {
	let streak = 0;
	let last;
	for (let i = 0; i < seconds && streak < 5; i++) {
		last = await get(path, cookies);
		streak = last.status === status ? streak + 1 : 0;
		if (streak === 0) await new Promise((resolve) => setTimeout(resolve, 2000));
	}
	return last;
}
const short = (token) => `${String(token).slice(0, 8)}...`;

// One request, no redirects followed, like curl without -L.
async function get(path, cookies = {}) {
	const cookie = Object.entries(cookies)
		.map(([name, value]) => `${name}=${value}`)
		.join('; ');
	const response = await fetch(SITE + path, {
		redirect: 'manual',
		headers: cookie ? { cookie } : {},
	});
	const setCookies = {};
	const attributes = {};
	response.headers.getSetCookie().forEach((line) => {
		const [pair, ...rest] = line.split('; ');
		const eq = pair.indexOf('=');
		setCookies[pair.slice(0, eq)] = pair.slice(eq + 1);
		attributes[pair.slice(0, eq)] = rest;
	});
	return {
		status: response.status,
		location: response.headers.get('location') || '',
		body: await response.text(),
		setCookies,
		attributes,
	};
}

const b64url = (value) => Buffer.from(value).toString('base64url');
const claimsOf = (token) =>
	JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
const headerOf = (token) =>
	JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
const attackerKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
// A token with the pool's kid and any claims, signed with a key that is not the pool's.
function forge(realToken, claims) {
	const header = b64url(JSON.stringify(headerOf(realToken)));
	const payload = b64url(JSON.stringify({ ...claimsOf(realToken), ...claims }));
	const signature = sign(
		'sha256',
		Buffer.from(`${header}.${payload}`),
		attackerKey.privateKey,
	).toString('base64url');
	return `${header}.${payload}.${signature}`;
}
const isAuthorize = (r) =>
	r.status === 302 &&
	r.location.startsWith(`https://${outputs.CognitoDomain}/oauth2/authorize?`);
const sessionCookies = (tokens) => ({
	[`${BASE}.LastAuthUser`]: USER,
	...(tokens.id ? { [`${BASE}.${USER}.idToken`]: tokens.id } : {}),
	...(tokens.refresh
		? { [`${BASE}.${USER}.refreshToken`]: tokens.refresh }
		: {}),
});

async function login(browser) {
	const password = (
		await new SecretsManagerClient({ region: 'us-east-1' }).send(
			new GetSecretValueCommand({ SecretId: outputs.TestUserPasswordSecret }),
		)
	).SecretString;
	const context = await browser.newContext();
	const page = await context.newPage();
	await page.goto(`${SITE}/`);
	check(
		'browser lands on the hosted UI',
		page.url().startsWith(`https://${outputs.CognitoDomain}/`),
		new URL(page.url()).pathname,
	);
	await page.locator('input[name="username"]:visible').fill(USER);
	await page.locator('input[name="password"]:visible').fill(password);
	await page.locator('[name="signInSubmitButton"]:visible').click();
	await page.waitForURL(`${SITE}/`, { timeout: 15000 });
	const heading = await page.locator('#protected').textContent();
	check('after login the protected page renders', Boolean(heading), heading);
	const cookies = Object.fromEntries(
		(await context.cookies(SITE)).map((c) => [c.name, c]),
	);
	return { context, page, cookies };
}

async function main() {
	console.log(`site ${SITE}`);

	// --- Unauthenticated -----------------------------------------------------------
	const anonymous = await get('/?from=e2e');
	const authorize = new URL(anonymous.location || 'https://invalid');
	check(
		'no cookie: 302 to the hosted UI with PKCE S256',
		isAuthorize(anonymous) &&
			authorize.searchParams.get('code_challenge_method') === 'S256' &&
			authorize.searchParams.get('redirect_uri') === `${SITE}/parseauth`,
		`${anonymous.status}`,
	);
	check(
		'no cookie: nonce and PKCE cookies set, host-only and HttpOnly',
		['nonce', 'pkce'].every((name) => {
			const attributes = anonymous.attributes[`${LOGIN}.${name}`] || [];
			return (
				attributes.includes('HttpOnly') &&
				attributes.includes('Path=/') &&
				!attributes.some((a) => a.startsWith('Domain'))
			);
		}),
	);

	// --- Browser login ---------------------------------------------------------------
	const browser = await chromium.launch({ headless: true });
	try {
		const { context, page, cookies } = await login(browser);
		const id = cookies[`${BASE}.${USER}.idToken`];
		const refresh = cookies[`${BASE}.${USER}.refreshToken`];
		check(
			'login set HttpOnly Secure token cookies',
			Boolean(id && refresh && id.httpOnly && id.secure && refresh.httpOnly),
			`idToken ${short(id && id.value)}`,
		);
		const access = cookies[`${BASE}.${USER}.accessToken`];
		check(
			'cookieSettingsOverrides: only the access token cookie differs',
			Boolean(access) &&
				!access.httpOnly &&
				access.sameSite === 'Strict' &&
				id.sameSite === 'Lax',
		);
		check(
			'disableCookieDomain: host-only cookies',
			id.domain === outputs.DistributionDomain,
		);
		check(
			'login cookies cleared after login',
			!cookies[`${LOGIN}.nonce`] && !cookies[`${LOGIN}.pkce`],
		);
		const idToken = id.value;
		const refreshToken = refresh.value;

		// --- Cookie checks (curl-style) ----------------------------------------------
		const ok = await get('/', sessionCookies({ id: idToken }));
		check(
			'valid id token: 200 protected page',
			ok.status === 200 && ok.body.includes('protected'),
			`${ok.status}`,
		);

		const tampered = forge(idToken, { 'cognito:username': 'admin' });
		check(
			'forged signature: 302 to the hosted UI',
			isAuthorize(await get('/', sessionCookies({ id: tampered }))),
		);
		const forgedRefresh = await get(
			'/?f=1',
			sessionCookies({ id: tampered, refresh: refreshToken }),
		);
		check(
			'forged signature + refresh token: verified, then refreshed in the same request',
			forgedRefresh.status === 302 &&
				forgedRefresh.location === `${SITE}/?f=1` &&
				Boolean(forgedRefresh.setCookies[`${BASE}.${USER}.idToken`]),
			`${forgedRefresh.status}`,
		);
		const wrongAud = forge(idToken, { aud: 'another-client' });
		check(
			'wrong audience: 302 to the hosted UI',
			isAuthorize(await get('/', sessionCookies({ id: wrongAud }))),
		);
		const none = `${b64url('{"alg":"none"}')}.${idToken.split('.')[1]}.`;
		check(
			'alg none: 302 to the hosted UI',
			isAuthorize(await get('/', sessionCookies({ id: none }))),
		);
		const expired = forge(idToken, { exp: Math.floor(Date.now() / 1000) - 60 });
		check(
			'expired token, no refresh token: 302 to the hosted UI',
			isAuthorize(await get('/', sessionCookies({ id: expired }))),
		);

		// --- Refresh: one cf.fetch to the Cognito token endpoint ----------------------
		const refreshed = await get(
			'/?r=1',
			sessionCookies({ id: expired, refresh: refreshToken }),
		);
		const newId = refreshed.setCookies[`${BASE}.${USER}.idToken`];
		check(
			'expired token + refresh token: 302 back with new cookies',
			refreshed.status === 302 &&
				refreshed.location === `${SITE}/?r=1` &&
				Boolean(newId),
			`${refreshed.status} new idToken ${short(newId)}`,
		);
		const afterRefresh = await get('/', sessionCookies({ id: newId }));
		check(
			'refreshed id token: 200',
			afterRefresh.status === 200,
			`${afterRefresh.status}`,
		);

		// --- JWKS on a KVS miss: one cf.fetch to the issuer -----------------------------
		const forgedKid = (() => {
			const header = b64url(
				JSON.stringify({ alg: 'RS256', kid: 'forged-kid' }),
			);
			const payload = idToken.split('.')[1];
			const signature = sign(
				'sha256',
				Buffer.from(`${header}.${payload}`),
				attackerKey.privateKey,
			).toString('base64url');
			return `${header}.${payload}.${signature}`;
		})();
		check(
			'unknown (forged) kid: JWKS fetched, kid not in it, 302 to the hosted UI',
			isAuthorize(await get('/', sessionCookies({ id: forgedKid }))),
		);
		const spent = await get(
			'/?k=1',
			sessionCookies({ id: forgedKid, refresh: refreshToken }),
		);
		check(
			'unknown kid + refresh token: the JWKS took the call, drops the token and comes back',
			spent.status === 302 &&
				spent.location === `${SITE}/?k=1` &&
				spent.setCookies[`${BASE}.${USER}.idToken`] === '',
			`${spent.status}`,
		);
		const forgedUnreachable = await get(
			'/unreachable/index.html',
			sessionCookies({ id: forgedKid }),
		);
		check(
			'unknown kid, JWKS endpoint unreachable: 503 keys_unavailable',
			forgedUnreachable.status === 503 &&
				forgedUnreachable.body.includes('keys_unavailable'),
			`${forgedUnreachable.status} ${forgedUnreachable.body}`,
		);
		const kidKey = `jwk.${headerOf(newId).kid}`;
		const saved = await kvs.send(new GetKeyCommand({ KvsARN, Key: kidKey }));
		await kvsWrite(DeleteKeyCommand, { Key: kidKey });
		try {
			// /unreachable/* cannot fetch the JWKS: a 503 there shows the edge no longer has the key.
			const missUnreachable = await waitFor(
				'/unreachable/index.html',
				sessionCookies({ id: newId }),
				503,
			);
			check(
				'kid missing from KVS, JWKS endpoint unreachable: 503 (fail closed)',
				missUnreachable.status === 503 &&
					missUnreachable.body.includes('keys_unavailable'),
				`${missUnreachable.status} ${missUnreachable.body}`,
			);
			const missFetched = await get('/', sessionCookies({ id: newId }));
			check(
				'kid missing from KVS: JWKS fetched, page served',
				missFetched.status === 200 && missFetched.body.includes('protected'),
				`${missFetched.status}`,
			);
		} finally {
			await kvsWrite(PutKeyCommand, { Key: kidKey, Value: saved.Value });
		}
		const restored = await waitFor(
			'/unreachable/index.html',
			sessionCookies({ id: newId }),
			200,
		);
		check(
			'kid back in KVS: served with no call (unreachable origin)',
			restored.status === 200,
			`${restored.status}`,
		);

		// --- Callback --------------------------------------------------------------------
		const loginCookies = Object.fromEntries(
			Object.entries(anonymous.setCookies).filter(([name]) =>
				name.startsWith(LOGIN),
			),
		);
		const stateValue = authorize.searchParams.get('state');
		const otherState = b64url(
			JSON.stringify({ nonce: 'x', redirect_uri: '/' }),
		);
		const mismatch = await get(
			`/parseauth?code=x&state=${otherState}`,
			loginCookies,
		);
		check(
			'callback, state of another login: 400',
			mismatch.status === 400 && mismatch.body === 'Bad Request',
			`${mismatch.status}`,
		);
		const badCode = await get(
			`/parseauth?code=not-a-code-cognito-issued&state=${stateValue}`,
			loginCookies,
		);
		check(
			'callback, code Cognito rejects: 400 (live call)',
			badCode.status === 400 && badCode.body === 'Bad Request',
			`${badCode.status} ${badCode.body}`,
		);

		// --- Cognito unreachable (/unreachable/* calls an origin that does not resolve) ---
		const unreachOk = await get(
			'/unreachable/index.html',
			sessionCookies({ id: newId }),
		);
		check(
			'Cognito unreachable, valid token: 200 (no call needed)',
			unreachOk.status === 200,
			`${unreachOk.status}`,
		);
		const unreachCb = await get(
			`/unreachable/parseauth?code=x&state=${stateValue}`,
			loginCookies,
		);
		check(
			'Cognito unreachable, callback: 503 auth_unavailable',
			unreachCb.status === 503 && unreachCb.body.includes('auth_unavailable'),
			`${unreachCb.status} ${unreachCb.body}`,
		);
		const unreachRefresh = await get(
			'/unreachable/index.html',
			sessionCookies({ id: expired, refresh: refreshToken }),
		);
		check(
			'Cognito unreachable, refresh: 503 auth_unavailable',
			unreachRefresh.status === 503,
			`${unreachRefresh.status} ${unreachRefresh.body}`,
		);

		// --- Optional: a real Cognito token past its exp (5 minute validity) ---------------
		if (WAIT_EXPIRY) {
			const waitMs = (claimsOf(newId).exp + 15) * 1000 - Date.now();
			console.log(
				`waiting ${Math.ceil(waitMs / 1000)} s for the id token to expire`,
			);
			await new Promise((resolve) => setTimeout(resolve, Math.max(0, waitMs)));
			check(
				'real expired token, no refresh: 302 to the hosted UI',
				isAuthorize(await get('/', sessionCookies({ id: newId }))),
			);
			const real = await get(
				'/',
				sessionCookies({ id: newId, refresh: refreshToken }),
			);
			check(
				'real expired token + refresh: 302 with new cookies',
				real.status === 302 &&
					Boolean(real.setCookies[`${BASE}.${USER}.idToken`]),
				`${real.status}`,
			);
		}

		// --- Logout: revoke, clear cookies, end the hosted UI session ------------------------
		await page.goto(`${SITE}/logout`);
		await page.waitForURL((url) => url.hostname === outputs.CognitoDomain, {
			timeout: 15000,
		});
		const left = (await context.cookies(SITE)).filter((c) =>
			c.name.startsWith(BASE),
		);
		check(
			'logout cleared the token cookies',
			left.length === 0,
			`${left.length} left`,
		);
		const loginForm = await page
			.locator('input[name="password"]:visible')
			.count();
		check(
			'after logout the hosted UI asks for the password again',
			loginForm > 0,
			new URL(page.url()).pathname,
		);
		const revoked = await get(
			'/',
			sessionCookies({ id: expired, refresh: refreshToken }),
		);
		check(
			'revoked refresh token: 302 to the hosted UI, cookies cleared',
			isAuthorize(revoked) &&
				revoked.setCookies[`${BASE}.${USER}.refreshToken`] === '',
			`${revoked.status}`,
		);
		await context.close();
	} finally {
		await browser.close();
	}

	const failed = results.filter((r) => !r.ok);
	console.log(
		`\n${results.length - failed.length}/${results.length} checks passed`,
	);
	process.exit(failed.length ? 1 : 0);
}

main().catch((error) => {
	console.error(error);
	process.exit(1);
});
