# Changelog

## [1.5.6](https://github.com/awslabs/cognito-at-edge/tree/1.5.6) (2026-12-21)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.5.5...1.5.6)

**Fixed:**

- With `csrfProtection`, validate the CSRF cookies in `handle()` before exchanging the authorization code, as `handleParseAuth` does
- With `csrfProtection`, use PKCE (S256) for the authorization code exchange
- With `csrfProtection`, name the nonce, nonceHmac and pkce cookies with the `__Host-` prefix and set them at `Path=/`, and clear them on sign-out
- Accept a state nonce for 24 hours
- Return a generic 400 Bad Request when the callback can't be handled, in `handle()` and `handleParseAuth`
- Change log entries
- Reject a failed request to Cognito with a `CognitoRequestError`
- Sign out requests that have no cookies
- Keep the return path, including its query string, through the classic hosted UI
- Redirect to `/` when the state parameter doesn't hold a valid path
- Keep the query string when redirecting after a token refresh
- Bump aws-jwt-verify to v5 so that consumer types resolve

**Upgrade notes:**

- Logins in progress during the deployment get a 400 once, and start again.
- With `csrfProtection`, the CSRF cookies are always set at `Path=/`: `cookiePath` only applies to the token cookies.
- `handleParseAuth` rejects when `parseAuthPath` isn't set.
- The log entries change. Update anything that parses them.
- After a rollback to 1.5.5, logins started on 1.5.6 may not return to the page they started from.
- `engines` now declares Node.js 18 or later, which pino 9 already required.

**Merged pull requests:**

- chore: bump cross-spawn from 7.0.6 to 7.1.2 [\#161](https://github.com/awslabs/cognito-at-edge/pull/161) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump follow-redirects from 1.16.1 to 1.16.2 [\#159](https://github.com/awslabs/cognito-at-edge/pull/159) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump follow-redirects from 1.16.0 to 1.16.1 [\#156](https://github.com/awslabs/cognito-at-edge/pull/156) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump handlebars from 4.7.9 to 4.7.10 [\#155](https://github.com/awslabs/cognito-at-edge/pull/155) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump brace-expansion [\#153](https://github.com/awslabs/cognito-at-edge/pull/153) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump axios from 1.18.0 to 1.20.0 [\#151](https://github.com/awslabs/cognito-at-edge/pull/151) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump brace-expansion, eslint, @typescript-eslint/eslint-plugin, jest, @typescript-eslint/utils, @jest/transform, babel-jest and typescript-eslint [\#149](https://github.com/awslabs/cognito-at-edge/pull/149) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump browserslist from 4.28.1 to 4.28.8 [\#148](https://github.com/awslabs/cognito-at-edge/pull/148) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump @humanfs/node from 0.16.7 to 0.16.8 [\#147](https://github.com/awslabs/cognito-at-edge/pull/147) ([dependabot[bot]](https://github.com/apps/dependabot))

## [1.5.5](https://github.com/awslabs/cognito-at-edge/tree/1.5.5) (2026-08-18)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.5.4...1.5.5)

**Merged pull requests:**

- fix: remove double-encoding of the state param [\#145](https://github.com/awslabs/cognito-at-edge/pull/145) ([Pavelurv](https://github.com/Pavelurv))
- chore: bump axios from 1.16.0 to 1.18.0 [\#143](https://github.com/awslabs/cognito-at-edge/pull/143) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump form-data from 4.0.5 to 4.0.6 [\#142](https://github.com/awslabs/cognito-at-edge/pull/142) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump axios from 1.15.2 to 1.16.0 [\#141](https://github.com/awslabs/cognito-at-edge/pull/141) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump axios from 1.15.0 to 1.15.2 [\#140](https://github.com/awslabs/cognito-at-edge/pull/140) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump follow-redirects from 1.15.11 to 1.16.0 [\#139](https://github.com/awslabs/cognito-at-edge/pull/139) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump axios from 1.13.5 to 1.15.0 [\#138](https://github.com/awslabs/cognito-at-edge/pull/138) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump brace-expansion [\#137](https://github.com/awslabs/cognito-at-edge/pull/137) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump handlebars from 4.7.8 to 4.7.9 [\#136](https://github.com/awslabs/cognito-at-edge/pull/136) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump yaml from 2.8.2 to 2.8.3 [\#135](https://github.com/awslabs/cognito-at-edge/pull/135) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump picomatch [\#134](https://github.com/awslabs/cognito-at-edge/pull/134) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump flatted from 3.4.1 to 3.4.2 [\#133](https://github.com/awslabs/cognito-at-edge/pull/133) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump flatted from 3.3.3 to 3.4.1 [\#131](https://github.com/awslabs/cognito-at-edge/pull/131) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump minimatch [\#130](https://github.com/awslabs/cognito-at-edge/pull/130) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump ajv from 6.12.6 to 6.14.0 [\#129](https://github.com/awslabs/cognito-at-edge/pull/129) ([dependabot[bot]](https://github.com/apps/dependabot))
- Upgrade tooling including linting and formatting [\#127](https://github.com/awslabs/cognito-at-edge/pull/127) ([jeandek](https://github.com/jeandek))
- chore: bump axios from 1.12.0 to 1.13.5 [\#126](https://github.com/awslabs/cognito-at-edge/pull/126) ([dependabot[bot]](https://github.com/apps/dependabot))

## [1.5.4](https://github.com/awslabs/cognito-at-edge/tree/1.5.4) (2026-01-30)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.5.3...1.5.4)

**Merged pull requests:**

- chore: bump lodash from 4.17.21 to 4.17.23 [\#123](https://github.com/awslabs/cognito-at-edge/pull/123) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump js-yaml from 3.14.1 to 3.14.2 [\#119](https://github.com/awslabs/cognito-at-edge/pull/119) ([dependabot[bot]](https://github.com/apps/dependabot))
- Update pino to version 9.12.0 [\#116](https://github.com/awslabs/cognito-at-edge/pull/116) ([komiya-atsushi](https://github.com/komiya-atsushi))
- chore: bump axios from 1.11.0 to 1.12.0 [\#115](https://github.com/awslabs/cognito-at-edge/pull/115) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: upgrade vulnerable dependencies [\#113](https://github.com/awslabs/cognito-at-edge/pull/113) ([jeandek](https://github.com/jeandek))
- Upgrade dependencies [\#104](https://github.com/awslabs/cognito-at-edge/pull/104) ([borisfba](https://github.com/borisfba))

## [1.5.3](https://github.com/awslabs/cognito-at-edge/tree/1.5.3) (2024-08-14)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.5.2...1.5.3)

**Merged pull requests:**

- chore: bump axios from 1.6.7 to 1.7.4 [\#99](https://github.com/awslabs/cognito-at-edge/pull/99) ([dependabot[bot]](https://github.com/apps/dependabot))

## [1.5.2](https://github.com/awslabs/cognito-at-edge/tree/1.5.2) (2024-06-28)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.5.1...1.5.2)

**Merged pull requests:**

- chore: bump ws from 7.5.9 to 7.5.10 [\#97](https://github.com/awslabs/cognito-at-edge/pull/97) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump braces from 3.0.2 to 3.0.3 [\#96](https://github.com/awslabs/cognito-at-edge/pull/96) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: bump follow-redirects from 1.15.5 to 1.15.6 [\#95](https://github.com/awslabs/cognito-at-edge/pull/95) ([dependabot[bot]](https://github.com/apps/dependabot))

## [1.5.1](https://github.com/awslabs/cognito-at-edge/tree/1.5.1) (2024-03-04)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.5.0...1.5.1)

**Fixed:**

- Add support for custom cognito redirect path [\#87](https://github.com/awslabs/cognito-at-edge/pull/87) ([fknittel](https://github.com/fknittel))

**Merged pull requests:**

- Bump @babel/traverse from 7.20.13 to 7.24.0 [\#91](https://github.com/awslabs/cognito-at-edge/pull/91) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump tough-cookie from 4.1.2 to 4.1.3 [\#90](https://github.com/awslabs/cognito-at-edge/pull/90) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: update axios to 1.6.5 to resolve npm audit alarm [\#85](https://github.com/awslabs/cognito-at-edge/pull/85) ([elliotsegler](https://github.com/elliotsegler))

## [1.5.0](https://github.com/awslabs/cognito-at-edge/tree/1.5.0) (2023-07-24)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.4.0...1.5.0)

**Added:**

- Add additional handlers and CSRF protection [\#68](https://github.com/awslabs/cognito-at-edge/pull/68) ([vikas-reddy](https://github.com/vikas-reddy))

**Merged pull requests:**

- Improve types and type checks [\#71](https://github.com/awslabs/cognito-at-edge/pull/71) ([peternedap](https://github.com/peternedap))

## [1.4.0](https://github.com/awslabs/cognito-at-edge/tree/1.4.0) (2023-04-18)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.3.2...1.4.0)

**Added:**

- Use refetch token, if available [\#51](https://github.com/awslabs/cognito-at-edge/pull/51) ([maverick089](https://github.com/maverick089))

## [1.3.2](https://github.com/awslabs/cognito-at-edge/tree/1.3.2) (2023-02-20)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.3.1...1.3.2)

**Added:**

- Support SameSite cookie [\#50](https://github.com/awslabs/cognito-at-edge/pull/50) ([ckifer](https://github.com/ckifer))

**Fixed:**

- Unhandled error if cookies disabled [\#52](https://github.com/awslabs/cognito-at-edge/issues/52)
- Handle missing cookies in request [\#53](https://github.com/awslabs/cognito-at-edge/pull/53) ([foxbox-doug](https://github.com/foxbox-doug))

## [1.3.1](https://github.com/awslabs/cognito-at-edge/tree/1.3.1) (2022-12-05)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.3.0...1.3.1)

**Fixed:**

- Incorrect Regex of idToken With Subdomains [\#43](https://github.com/awslabs/cognito-at-edge/issues/43)

## [1.3.0](https://github.com/awslabs/cognito-at-edge/tree/1.3.0) (2022-11-22)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.2.2...1.3.0)

**Added:**

- feat: httpOnly param [\#41](https://github.com/awslabs/cognito-at-edge/pull/41) ([tsop14](https://github.com/tsop14))

## [1.2.2](https://github.com/awslabs/cognito-at-edge/tree/1.2.2) (2022-04-12)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.2.1...1.2.2)

**Fixed:**

- Fix type mismatch of the status code [\#35](https://github.com/awslabs/cognito-at-edge/pull/35) ([piotrekwitkowski](https://github.com/piotrekwitkowski))
- fix: update regex to account for idToken being last key value pair in cookie string [\#33](https://github.com/awslabs/cognito-at-edge/pull/33) ([timbakkum](https://github.com/timbakkum))

**Merged pull requests:**

- Update axios and aws-jwt-verify dependencies [\#30](https://github.com/awslabs/cognito-at-edge/pull/30) ([ottokruse](https://github.com/ottokruse))

## [1.2.1](https://github.com/awslabs/cognito-at-edge/tree/1.2.1) (2022-01-17)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.2.0...1.2.1)

**Fixed:**

- Add npmignore to include dist files in npm releases [\#28](https://github.com/awslabs/cognito-at-edge/pull/28) ([pedromgarcia](https://github.com/pedromgarcia))

## [1.2.0](https://github.com/awslabs/cognito-at-edge/tree/1.2.0) (2022-01-14)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.1.1...1.2.0)

**Added:**

- Add typescript support [\#26](https://github.com/awslabs/cognito-at-edge/pull/26) ([piotrekwitkowski](https://github.com/piotrekwitkowski))

**Closed issues:**

- Switch to typescript [\#20](https://github.com/awslabs/cognito-at-edge/issues/20)

## [1.1.1](https://github.com/awslabs/cognito-at-edge/tree/1.1.1) (2022-01-10)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.1.0...1.1.1)

**Fixed:**

- Double Decoding of the QueryParams [\#23](https://github.com/awslabs/cognito-at-edge/issues/23)
- Add Cache-Control headers to redirect responses [\#18](https://github.com/awslabs/cognito-at-edge/issues/18)
- Fix for double query params decoding [\#24](https://github.com/awslabs/cognito-at-edge/pull/24) ([akhudiakov97](https://github.com/akhudiakov97))
- Add cache-control & pragma headers to redirect responses [\#19](https://github.com/awslabs/cognito-at-edge/pull/19) ([ineale2](https://github.com/ineale2))

**Merged pull requests:**

- Use aws-jwt-verify to verify JSON Web Tokens [\#15](https://github.com/awslabs/cognito-at-edge/pull/15) ([ottokruse](https://github.com/ottokruse))

## [1.1.0](https://github.com/awslabs/cognito-at-edge/tree/1.1.0) (2021-10-05)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/1.0.0...1.1.0)

Merge PRs by external contributors to add support for new use cases

**Added:**

- added optional disableCookieDomain parameter [\#11](https://github.com/awslabs/cognito-at-edge/pull/11) ([jwwheeleriv](https://github.com/jwwheeleriv))
- add authentication to the fetch tokens from code [\#9](https://github.com/awslabs/cognito-at-edge/pull/9) ([yoavya](https://github.com/yoavya))

**Closed issues:**

- Cookie domain attribute should optionally be disabled [\#10](https://github.com/awslabs/cognito-at-edge/issues/10)
- Cognito client Id with secret [\#7](https://github.com/awslabs/cognito-at-edge/issues/7)

## [1.0.0](https://github.com/awslabs/cognito-at-edge/tree/1.0.0) (2021-06-28)

[Full Changelog](https://github.com/awslabs/cognito-at-edge/compare/9ad4d41623deafb8c217b9071fe2e63a4d4f30c7...1.0.0)

Initial open-source release of `cognito-at-edge`.

**Merged pull requests:**

- Update README and package.json and add a PR template [\#3](https://github.com/awslabs/cognito-at-edge/pull/3) ([jeandek](https://github.com/jeandek))
- Add unit test cases to achieve full coverage [\#2](https://github.com/awslabs/cognito-at-edge/pull/2) ([jeandek](https://github.com/jeandek))
- Readme updates [\#1](https://github.com/awslabs/cognito-at-edge/pull/1) ([jenirain](https://github.com/jenirain))

\* _This Changelog was automatically generated by [github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)_
