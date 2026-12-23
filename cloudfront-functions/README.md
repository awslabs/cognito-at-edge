# Cognito@Edge with CloudFront Functions

This folder generates CloudFront Functions (runtime `cloudfront-js-2.0`, viewer request) from the same settings as the Lambda@Edge `Authenticator`: one function per handler (`handle`, `handleSignIn`, `handleParseAuth`, `handleRefreshToken`, `handleSignOut`). No Lambda@Edge function is involved.

It is a separate implementation, held to the same behavior: the [integration tests](../integration-tests/README.md#cloudfront-functions-target) of this repository run the same scenarios and spec files against both. What differs is listed under [Differences](#differences-from-the-lambdaedge-version).

The functions:

- Read and write the same cookies as the `Authenticator` (`CognitoIdentityServiceProvider.<appId>.<username>.idToken` and so on), so you can move a site from one to the other without signing users out.
- Verify the ID token (or the access token, with `tokenUse: 'access'`) at the edge: RS256 signature, `iss`, `aud` (or `client_id`), `token_use` and `exp`. The user pool's public keys are cached in a CloudFront KeyValueStore, so a valid token whose key is cached is forwarded with no network call.
- Always send a nonce in `state` and a PKCE challenge (S256) to the hosted UI, and check them on the callback. With `csrfProtection` the nonce is also signed.
- Make at most one network call (`cf.fetch`) per request, as CloudFront Functions requires, and fail closed when that call fails.

## Usage

1. Write the settings of your `Authenticator` to a file, and add the IDs of the two origins the functions call:

   ```shell
   cat > settings.json <<'EOF'
   {
   	"region": "us-east-1",
   	"userPoolId": "us-east-1_tyo1a1FHH",
   	"userPoolAppId": "63gcbm2jmskokurt5ku9fhejc6",
   	"userPoolDomain": "my-prefix.auth.us-east-1.amazoncognito.com",
   	"parseAuthPath": "/parseauth",
   	"logoutConfiguration": { "logoutUri": "/logout", "logoutRedirectUri": "/" },
   	"httpOnly": true,
   	"sameSite": "Lax",
   	"cognitoOriginId": "cognito",
   	"jwksOriginId": "cognito-idp"
   }
   EOF
   node cloudfront-functions/build.js settings.json > function.js
   node cloudfront-functions/build.js settings.json handleSignIn > sign-in.js   # a separate handler
   ```

   From the npm package, use `node_modules/cognito-at-edge/cloudfront-functions/build.js`. From Node.js, for example in a CDK app: `require('cognito-at-edge/cloudfront-functions/build.js').buildFunction(settings, 'handleSignIn')`; the second argument is `'handle'` by default.

   The build fails on a setting it does not know, on one that a CloudFront Function cannot support, on a value of the wrong type, and when the code is over the 10 KB function size limit.

2. Add two custom origins (HTTPS only) to the distribution, with the IDs from the settings: `userPoolDomain` as `cognitoOriginId`, and `cognito-idp.<region>.amazonaws.com` as `jwksOriginId`. A CloudFront Function can only call origins of its own distribution. They need no cache behavior, so viewers never reach them. Network calls are not supported on distributions with continuous deployment, on multi-tenant distributions, or on the free pricing plan.
3. Create a KeyValueStore. Write each public key of the user pool to the key `jwk.<kid>`, with the value `{"n":"...","e":"..."}`. This is optional with `jwksOriginId`: it saves one network call per request. With `csrfProtection`, also write the secret, which the build keeps out of the code: `node cloudfront-functions/build.js settings.json --kvs` (or `keyValueStoreEntries(settings)`) prints the entries. [`test-stack/lambda/seed-kvs.mjs`](test-stack/lambda/seed-kvs.mjs) writes both from a custom resource, with the secret in AWS Secrets Manager.
4. Create the CloudFront Functions with runtime `cloudfront-js-2.0`, associate the KeyValueStore with each, and attach them to your cache behaviors as viewer-request functions. For the authentication gateway setup, put each separate handler on its own behavior and `handle` on the behaviors to protect.
5. In the app client, allow the authorization code grant, and add `https://<your domain><parseAuthPath>` (or `https://<your domain>` without `parseAuthPath`) as a callback URL. The app client must not have a client secret.

### Settings

The parameters of the [`Authenticator`](../README.md#authenticatorparams), with the same names and types. These are specific to the CloudFront Functions version:

| Setting             | Default    | Description                                                                                                                                                  |
| ------------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cognitoOriginId`   | (required) | ID of the distribution origin that points at `userPoolDomain`                                                                                                |
| `jwksOriginId`      | (none)     | ID of the distribution origin that points at `cognito-idp.<region>.amazonaws.com`. Without it a key missing from KVS is not fetched and the token is refused |
| `tokenUse`          | `id`       | Token to verify: `id`, as the Lambda@Edge version does, or `access`                                                                                          |
| `cognitoLogout`     | `false`    | Also end the hosted UI session on logout: redirect through `https://<userPoolDomain>/logout`, with `logoutRedirectUri` as `logout_uri`                       |
| `userPoolAppSecret` |            | Fails the build: see [Client secrets](#client-secrets)                                                                                                       |

### Function size

The limit is 10,240 bytes and cannot be raised. The build only includes what the handler and the settings need. In bytes, for typical setting values:

| Function                                | `handle` | `handleSignIn` | `handleParseAuth` | `handleRefreshToken` | `handleSignOut` |
| --------------------------------------- | -------- | -------------- | ----------------- | -------------------- | --------------- |
| Base                                    | 7,632    | 5,068          | 6,521             | 6,295                | 5,192           |
| + `csrfProtection`                      | 8,211    | 5,311          | 7,100             | 6,538                | 5,435           |
| + `cookieSettingsOverrides` (all three) | 8,465    | 5,565          | 7,354             | 6,792                | 5,689           |
| + `logLevel: 'error'`                   | 8,886    | 5,762          | 7,775             | 7,213                | 6,057           |
| + `logLevel: 'debug'` instead           | 9,561    | 6,192          | 8,244             | 7,621                | 6,437           |
| + `cognitoLogout`                       | 9,696    | 6,192          | 8,244             | 7,621                | 6,572           |

Long setting values add their own length.

## One call per request

The runtime allows one network call per invocation, and none once the function has generated random values. Verifying a signature does not count, so a request whose token does not verify can still use its call to refresh.

| Request                                                       | The call                                                    | What happens                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unexpired token, `kid` in KVS                                 | none                                                        | The signature is checked with the KVS key                                                                                                                                                                                                                                       |
| Unexpired token, `kid` not in KVS                             | `GET /<userPoolId>/.well-known/jwks.json` on `jwksOriginId` | The signature is checked with the fetched key. A JWKS that cannot be fetched is a `503`                                                                                                                                                                                         |
| Expired or invalid token, with a refresh token                | `POST /oauth2/token` (refresh)                              | New cookies, and a redirect to the same URL. A refresh token that Cognito rejects goes to the hosted UI                                                                                                                                                                         |
| Invalid token whose `kid` is not in KVS, with a refresh token | the JWKS, as above                                          | The call is spent: the function clears the token cookie and redirects to the same URL, where the next request refreshes                                                                                                                                                         |
| Callback with a code                                          | `POST /oauth2/token` (code)                                 | `state` and the login cookies are checked first; then the cookies are set                                                                                                                                                                                                       |
| Tokens just returned by the token endpoint                    | (the call is spent)                                         | They come from Cognito over the function's own TLS call. The function checks their claims, and the signature when the key is in KVS (`502` if either fails). If the `kid` is not in KVS, the next request fetches the JWKS and verifies the cookie before any content is served |
| Logout                                                        | `POST /oauth2/revoke`                                       | The cookies are cleared, even if the call fails                                                                                                                                                                                                                                 |

If Cognito cannot be reached (DNS or TLS failure, the fixed 1 second timeout, or an internal error), the callback and refresh paths return `503`. A viewer with a valid, unexpired token whose key is in KVS is not affected, because that path makes no call.

## Differences from the Lambda@Edge version

### Client secrets

`userPoolAppSecret` is not supported, on purpose. A Lambda@Edge function can read the secret from AWS Secrets Manager at run time. A CloudFront Function cannot: that takes a call of its own, and the one call is needed for the token endpoint. What is left is the function's code, a custom header on the origin, or the KeyValueStore. All three can be read with the AWS managed `ReadOnlyAccess` and `CloudFrontReadOnlyAccess` policies, which do not include `secretsmanager:GetSecretValue`. Use an app client without a secret: PKCE, which is always on, protects the code exchange. If you must use a client secret, use the Lambda@Edge version.

The `nonceSigningSecret` of `csrfProtection` is in the KeyValueStore, so the same people can read it. The stakes are lower: it is not a credential for any service, and someone who has it can only forge the signature of a nonce. To use that they would still have to set `__Host-` cookies in the victim's browser, which other subdomains cannot do. If read-only users of your account must not see it, limit `cloudfront-keyvaluestore:GetKey` and `ListKeys` on the store.

### Behavior

- **The nonce and PKCE are always on**, not only with `csrfProtection`, which adds the nonce signature and the 24 hour limit. Their cookies are always `HttpOnly` and `SameSite=Lax`, whatever `httpOnly` and `sameSite` are.
- **After login, users return to the page they asked for** with `csrfProtection` too ([#108](https://github.com/awslabs/cognito-at-edge/issues/108), [#120](https://github.com/awslabs/cognito-at-edge/issues/120)). `handleRefreshToken` works with an expired ID token ([#112](https://github.com/awslabs/cognito-at-edge/issues/112)) and redirects to the right URL ([#164](https://github.com/awslabs/cognito-at-edge/issues/164)).
- **The `redirect_uri` parameter of the separate handlers must be on the same host**, as a path or a URL. Anything else goes to the home page.
- **With `parseAuthPath`, only that path takes a code.** Without it, any path takes `?code=&state=` from a signed-out user, as in the Lambda@Edge version.
- **`cookiePath` is `/` by default.** The Lambda@Edge version leaves `Path` out, so the browser uses the directory of the request.
- **An unreachable Cognito is a `503`**, not a redirect to the hosted UI or a `400`. Each call has a fixed 1 second timeout.
- **The JWKS cache does not fill itself.** `aws-jwt-verify` keeps the keys in memory. A CloudFront Function cannot write to KVS, so a fetched key is used for that request only. Write the new keys to the store after Cognito rotates them to get back to zero calls. A token with an unknown `kid`, including a forged one, costs one JWKS fetch per request.
- **Logs go to CloudWatch Logs in us-east-1**, in `/aws/cloudfront/function/<name>`. `logLevel` has the same values and default, and the entries have pino's shape (`level`, `time`, `msg`), but not the same messages. Debug entries hold names and paths, not the request event. Tokens, codes, PKCE verifiers and cookie values are never logged. The build leaves out the entries below `logLevel`, so changing it takes a new build.

## Test stack

[`test-stack/`](test-stack/) is a CDK app with what the shared integration tests do not cover: failures of the network calls, keys missing from the KeyValueStore, forged and expired tokens, and per-token cookie settings. It deploys a user pool with a hosted UI domain and a test user (the password is generated in AWS Secrets Manager and set at deploy time), a private S3 bucket as the protected origin, a KeyValueStore seeded with the JWKS, and a distribution. A second behavior, `/unreachable/*`, runs a build of the function whose origins do not resolve.

```shell
cd cloudfront-functions/test-stack
npm install
npx playwright install chromium
npm run deploy           # us-east-1; tags from the optional "tags" context
npm run e2e              # add -- --wait-expiry to also wait for a real token to expire (about 5 minutes)
npm run destroy
```

The site objects are uploaded with `Cache-Control: private, no-store`: the function decides at request time, so a protected page the browser keeps in its own cache would still show after logout.

The end-to-end test needs `cloudfront-keyvaluestore` read and write permissions on the stack's KeyValueStore: it deletes the signing key to show the JWKS fetch, and restores it.
