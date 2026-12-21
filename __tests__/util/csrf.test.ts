import { createHash } from 'crypto';
import {
	CSRF_CONFIG,
	generateNonce,
	generatePkceVerifier,
	isNonceFresh,
	signaturesMatch,
	urlSafe,
} from '../../src/util/csrf';

describe('signaturesMatch', () => {
	test('should match identical signatures', () => {
		expect(signaturesMatch('abcdef', 'abcdef')).toBe(true);
	});

	test('should not match different signatures of the same length', () => {
		expect(signaturesMatch('abcdef', 'abcdeg')).toBe(false);
	});

	test('should not match signatures of a different length', () => {
		expect(signaturesMatch('abcdef', 'abc')).toBe(false);
		expect(signaturesMatch('abc', 'abcdef')).toBe(false);
	});

	test('should not match a missing or empty signature', () => {
		expect(signaturesMatch('abcdef', undefined)).toBe(false);
		expect(signaturesMatch('abcdef', '')).toBe(false);
	});
});

describe('isNonceFresh', () => {
	const now = 1_700_000_000;

	test('should accept a nonce created now', () => {
		expect(isNonceFresh(`${now}Tabc`, now)).toBe(true);
	});

	test('should accept a nonce with a fractional timestamp', () => {
		expect(isNonceFresh(`${now - 10.5}Tabc`, now)).toBe(true);
	});

	test('should accept a nonce exactly nonceMaxAge old', () => {
		expect(isNonceFresh(`${now - CSRF_CONFIG.nonceMaxAge}Tabc`, now)).toBe(
			true,
		);
	});

	test('should reject a nonce older than nonceMaxAge', () => {
		expect(isNonceFresh(`${now - CSRF_CONFIG.nonceMaxAge - 1}Tabc`, now)).toBe(
			false,
		);
		expect(isNonceFresh('0Tabc', now)).toBe(false);
	});

	test('should accept a nonce slightly in the future (clock skew)', () => {
		expect(
			isNonceFresh(`${now + CSRF_CONFIG.nonceMaxClockSkew}Tabc`, now),
		).toBe(true);
	});

	test('should reject a nonce further in the future than the clock skew', () => {
		expect(
			isNonceFresh(`${now + CSRF_CONFIG.nonceMaxClockSkew + 1}Tabc`, now),
		).toBe(false);
	});

	test.each([
		'',
		'abc',
		'Tabc',
		`${now}`,
		`-${now}Tabc`,
		`1e9Tabc`,
		`${now}.Tabc`,
		` ${now}Tabc`,
		`0x10Tabc`,
	])('should reject malformed nonce %p', (nonce) => {
		expect(isNonceFresh(nonce, now)).toBe(false);
	});

	test('should only read the timestamp before the first T', () => {
		// The random part of a nonce can contain "T"
		expect(isNonceFresh(`${now}TaTbT`, now)).toBe(true);
	});

	test('should accept a freshly generated nonce', () => {
		expect(isNonceFresh(generateNonce())).toBe(true);
	});
});

describe('generatePkceVerifier', () => {
	test('should return the S256 code challenge of the verifier', () => {
		const { pkce, pkceHash } = generatePkceVerifier();

		expect(pkce).toHaveLength(CSRF_CONFIG.pkceLength);
		expect(pkceHash).toBe(
			urlSafe.stringify(createHash('sha256').update(pkce).digest('base64')),
		);
	});
});
