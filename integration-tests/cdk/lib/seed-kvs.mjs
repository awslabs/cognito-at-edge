// Custom resource: writes what the CloudFront Function reads from its KeyValueStore.
//   - the user pool's public keys (JWKS), one key per kid: 'jwk.<kid>' -> { "n": ..., "e": ... }
//     (a KVS value is 1 KB at most, so the whole JWKS does not fit in one key)
//   - with NonceSecretArn, 'nonceSigningSecret' from that Secrets Manager secret. Only the
//     secret's ARN is in the template.
//   - with SecretUserPoolId and SecretClientId, 'userPoolAppSecret': that app client's secret,
//     read from Cognito
import '@aws-sdk/signature-v4a'; // the KVS data plane is signed with SigV4a
import {
	CognitoIdentityProviderClient,
	DescribeUserPoolClientCommand,
} from '@aws-sdk/client-cognito-identity-provider';
import {
	CloudFrontKeyValueStoreClient,
	DescribeKeyValueStoreCommand,
	UpdateKeysCommand,
} from '@aws-sdk/client-cloudfront-keyvaluestore';
import {
	GetSecretValueCommand,
	SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';

const kvs = new CloudFrontKeyValueStoreClient({});

export async function handler(event) {
	if (event.RequestType === 'Delete') {
		return { PhysicalResourceId: event.PhysicalResourceId };
	}
	const { KvsARN, JwksUrl, NonceSecretArn, SecretUserPoolId, SecretClientId } =
		event.ResourceProperties;
	const response = await fetch(JwksUrl);
	if (!response.ok) {
		throw new Error(`JWKS ${JwksUrl} returned ${response.status}`);
	}
	const { keys } = await response.json();
	const puts = keys.map((k) => ({
		Key: `jwk.${k.kid}`,
		Value: JSON.stringify({ n: k.n, e: k.e }),
	}));
	if (NonceSecretArn) {
		const { SecretString } = await new SecretsManagerClient({}).send(
			new GetSecretValueCommand({ SecretId: NonceSecretArn }),
		);
		puts.push({ Key: 'nonceSigningSecret', Value: SecretString });
	}
	if (SecretClientId) {
		const { UserPoolClient } = await new CognitoIdentityProviderClient({}).send(
			new DescribeUserPoolClientCommand({
				UserPoolId: SecretUserPoolId,
				ClientId: SecretClientId,
			}),
		);
		puts.push({ Key: 'userPoolAppSecret', Value: UserPoolClient.ClientSecret });
	}
	const { ETag } = await kvs.send(new DescribeKeyValueStoreCommand({ KvsARN }));
	await kvs.send(new UpdateKeysCommand({ KvsARN, IfMatch: ETag, Puts: puts }));
	console.log(`wrote ${puts.length} keys`);
	return { PhysicalResourceId: `${KvsARN}/jwks` };
}
