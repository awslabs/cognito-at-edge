# Cognito@Edge with CloudFront Functions

This folder generates CloudFront Functions (runtime `cloudfront-js-2.0`, viewer request) from the same settings as the Lambda@Edge `Authenticator`: one function per handler (`handle`, `handleSignIn`, `handleParseAuth`, `handleRefreshToken`, `handleSignOut`). No Lambda@Edge function is involved.

It is a separate implementation, held to the same behavior: the [integration tests](../integration-tests/README.md#cloudfront-functions-target) of this repository run the same scenarios and spec files against both. What differs is listed under [Differences](#differences-from-the-lambdaedge-version).

The functions:

- Read and write the same cookies as the `Authenticator` (`CognitoIdentityServiceProvider.<appId>.<username>.idToken` and so on), so you can move a site from one to the other without signing users out.
- Verify the ID token (or the access token, with `tokenUse: 'access'`) at the edge: RS256 signature, `iss`, `aud` (or `client_id`), `token_use` and `exp`. The user pool's public keys are cached in a CloudFront KeyValueStore, so a valid token whose key is cached is forwarded with no network call.
- Always send a nonce in `state` and a PKCE challenge (S256) to the hosted UI, and check them on the callback. With `csrfProtection` the nonce is also signed.
- Make at most one network call (`cf.fetch`) per request, as CloudFront Functions requires, and fail closed when that call fails.

## Usage

Run the commands from the root of this repository. From the npm package, replace `cloudfront-functions/` with `node_modules/cognito-at-edge/cloudfront-functions/`.

1. Write the settings of your `Authenticator` to a file, add the IDs of the two origins the functions call, and build each function you need:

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
   ```

   This builds `handle`. For a separate handler, add its name: `build.js settings.json handleSignIn`. From Node.js, call `buildFunction(settings, 'handleSignIn')`. The build fails on a setting it does not know, on a value of the wrong type, and when the code is over the 10,240 bytes that CloudFront allows.

2. Create a KeyValueStore. Write the user pool's public keys to it, and your secrets if you use `csrfProtection` or `userPoolAppSecret` (the build keeps them out of the code). The public keys are optional, and save one network call per request. The secrets are required.

   ```shell
   {
     curl -s "https://cognito-idp.$REGION.amazonaws.com/$USER_POOL_ID/.well-known/jwks.json" |
       jq '.keys[] | {Key: ("jwk." + .kid), Value: ({n, e} | tojson)}'
     node cloudfront-functions/build.js settings.json --kvs |
       jq 'to_entries[] | {Key: .key, Value: .value}'
   } | jq -s . > entries.json
   aws cloudfront-keyvaluestore update-keys --kvs-arn "$KVS_ARN" --puts file://entries.json \
     --if-match "$(aws cloudfront-keyvaluestore describe-key-value-store --kvs-arn "$KVS_ARN" --query ETag --output text)"
   rm entries.json
   ```

3. Create each CloudFront Function with runtime `cloudfront-js-2.0`, associate the KeyValueStore with it, and attach it to a cache behavior as the viewer-request function: `handle` on the paths to protect, and each separate handler on its own path, with `handleParseAuth` on your `parseAuthPath`.

4. Add two HTTPS-only custom origins to the distribution. They need no cache behavior, so viewers never reach them.

   | Origin ID              | Domain                               |
   | ---------------------- | ------------------------------------ |
   | your `cognitoOriginId` | your `userPoolDomain`                |
   | your `jwksOriginId`    | `cognito-idp.<region>.amazonaws.com` |

   The CDK has no property for an origin without a behavior, so override the template. `Origins.0` is your site:

   ```js
   distribution.node.defaultChild.addPropertyOverride(
   	'DistributionConfig.Origins.1',
   	{
   		Id: 'cognito',
   		DomainName: settings.userPoolDomain,
   		CustomOriginConfig: { OriginProtocolPolicy: 'https-only' },
   	},
   );
   ```

   Network calls are not supported on distributions with continuous deployment, on multi-tenant distributions, or on the free pricing plan.

5. In the app client, allow the authorization code grant, and add `https://<your domain><parseAuthPath>` (or `https://<your domain>` without `parseAuthPath`) as a callback URL.

[`CloudFrontFunctionsScenarioStack.ts`](../integration-tests/cdk/lib/CloudFrontFunctionsScenarioStack.ts) is a complete CDK example.

**Moving from Lambda@Edge:** set `cookiePath` to the path your cookies have now. The Lambda@Edge version leaves `Path` out by default, and the browser then uses the directory of the callback. If the paths differ, logout does not clear the old cookies.

### Settings

The parameters of the [`Authenticator`](../README.md#authenticatorparams), with the same names and types. These are specific to the CloudFront Functions version:

| Setting           | Default    | Description                                                                        |
| ----------------- | ---------- | ---------------------------------------------------------------------------------- |
| `cognitoOriginId` | (required) | ID of the distribution origin that points at `userPoolDomain`                      |
| `jwksOriginId`    | (required) | ID of the distribution origin that points at `cognito-idp.<region>.amazonaws.com`. |
| `tokenUse`        | `id`       | Token to verify: `id`, as the Lambda@Edge version does, or `access`                |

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

If Cognito cannot be reached (DNS or TLS failure, the fixed 1 second timeout) or answers with a `429` or a server error, the callback and refresh paths return `503` and the cookies stay. A viewer with a valid, unexpired token whose key is in KVS is not affected, because that path makes no call.

### If Cognito rotates its keys

Users stay signed in: the function fetches a key that is not in the store, with one network call per request. To get back to no calls, write the current keys to the store again (step 2 of [Usage](#usage)). Then delete the old keys, which are trusted for as long as they are in the store:

```shell
aws cloudfront-keyvaluestore delete-key --kvs-arn "$KVS_ARN" --key "jwk.$OLD_KID" \
  --if-match "$(aws cloudfront-keyvaluestore describe-key-value-store --kvs-arn "$KVS_ARN" --query ETag --output text)"
```

A change to the store takes up to about 40 seconds to reach every edge location (measured).

## Differences from the Lambda@Edge version

### Secrets are in the KeyValueStore

`userPoolAppSecret` and the `nonceSigningSecret` of `csrfProtection` work as in the Lambda@Edge version, but the build never puts them in the function's code. Write them to the KeyValueStore, which encrypts them at rest (step 2 of [Usage](#usage)). The function sends the client secret only to `cognitoOriginId`, and never logs it. If a secret is missing from the store, sign-in and refresh fail (`503`, or `400` on the callback), and logout does not revoke the refresh token. With `logLevel: 'error'`, the log shows the missing key.

**Who can read them:** anyone with `cloudfront-keyvaluestore:GetKey` on the store. The AWS managed `ReadOnlyAccess` and `CloudFrontReadOnlyAccess` policies allow it. They do not allow reading a secret from AWS Secrets Manager, which a Lambda@Edge function can do at run time and a CloudFront Function cannot: that would take the one network call it needs for the token endpoint. So:

- Prefer an app client without a secret. PKCE, which is always on, protects the code exchange.
- If you need the client secret, deny `cloudfront-keyvaluestore:GetKey` and `ListKeys` on the store to everyone who must not see it. If you cannot, use the Lambda@Edge version.
- To rotate a secret, update the store. The functions do not need a new build.
- Cognito can also rotate the client secret by itself, when Secrets Manager manages it (every 7 days by default). Nothing copies the new secret to the store, so turn that off for this app client, or update the store after each rotation.

### Behavior

- **The nonce and PKCE are always on**, not only with `csrfProtection`, which adds the nonce signature and the 24 hour limit. Their cookies are always `HttpOnly` and `SameSite=Lax`, whatever `httpOnly` and `sameSite` are.
- **After login, users return to the page they asked for** with `csrfProtection` too ([#108](https://github.com/awslabs/cognito-at-edge/issues/108), [#120](https://github.com/awslabs/cognito-at-edge/issues/120)). `handleRefreshToken` works with an expired ID token ([#112](https://github.com/awslabs/cognito-at-edge/issues/112)) and redirects to the right URL ([#164](https://github.com/awslabs/cognito-at-edge/issues/164)).
- **The `redirect_uri` parameter of the separate handlers must be on the same host**, as a path or a URL. Anything else goes to the home page.
- **With `parseAuthPath`, `handle` only takes a code on that path.** Without it, any path takes `?code=&state=` from a signed-out user, as in the Lambda@Edge version.
- **`cookiePath` is `/` by default**, not the directory of the request. Cookies are set with `Max-Age`, not `Expires`.
- **An unavailable Cognito is a `503`**, not a redirect to the hosted UI or a `400`.
- **Very large tokens do not work.** In both versions, browsers drop an ID token cookie over about 4 KB, and the login starts over. Here, Cognito's whole response is also limited to 10 KB, a CloudFront Functions quota; above it, login and refresh get a `503`. Keep the number of groups and custom claims small.
- **Compute is limited.** CloudFront can answer `503` (`x-cache: FunctionThrottledError`) when a function keeps using too much of its allowed compute time, and recommends staying under 80%. A request with a valid token takes about 50% (median, measured live); a function that has just been deployed or gets little traffic can peak above 90%. `logLevel: 'debug'` adds to it: use it to investigate, not in production. Put an alarm on the `FunctionThrottles` metric.
- **The JWKS cache does not fill itself.** `aws-jwt-verify` keeps the keys in memory and fetches them again when it sees an unknown `kid`. A CloudFront Function cannot write to KVS, so a key it fetches is used for that request only. A token with an unknown `kid`, including a forged one, costs one JWKS fetch per request. See [If Cognito rotates its keys](#if-cognito-rotates-its-keys).
- **Logs go to CloudWatch Logs in us-east-1**, in `/aws/cloudfront/function/<name>`. `logLevel` has the same values and default, and the entries have pino's shape (`level`, `time`, `msg`), but not the same messages. Debug entries hold names and paths, not the request event. Tokens, codes, PKCE verifiers and cookie values are never logged. The build leaves out the entries below `logLevel`, so changing it takes a new build.
