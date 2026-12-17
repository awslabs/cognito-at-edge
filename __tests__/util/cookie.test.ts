import {
	CookieAttributes,
	parseCookies,
	parseRawCookies,
	serializeCookie,
	SAME_SITE_VALUES,
	getCookieDomain,
} from '../../src/util/cookie';

describe('parse tests', () => {
	test('should parse valid cookie string', () => {
		const cookieString = [
			'test.cookie.one=test.value.one',
			'test.cookie.two=test.value.two',
		].join(';');

		expect(parseCookies(cookieString)).toStrictEqual([
			{ name: 'test.cookie.one', value: 'test.value.one' },
			{ name: 'test.cookie.two', value: 'test.value.two' },
		]);
	});

	test('should parse valid cookie string with URI encoded characters', () => {
		const cookieString =
			'%F0%9F%91%BB%28%29%3C%3E%40%2C%3B%3A%5C%22%2F%5B%5D%3F%3D%7B%7D%20=%20%22%2C%3B=%5C%F0%9F%91%BB';

		expect(parseCookies(cookieString)).toStrictEqual([
			{ name: '👻()<>@,;:\\"/[]?={} ', value: ' ",;=\\👻' },
		]);
	});

	test('should try to parse cookie even with not-encoded illegal characters', () => {
		const cookieString = '(🤪)<>@,:\\"/[%1Y]?{}%=,\\%"; :=,\\%\\';

		expect(parseCookies(cookieString)).toStrictEqual([
			{ name: '(🤪)<>@,:\\"/[%1Y]?{}%', value: ',\\%"' },
			{ name: ':', value: ',\\%\\' },
		]);
	});

	test('should skip cookies without separator', () => {
		const cookieString = ['1.name=value', 'somestring', '2.name=value'].join(
			';',
		);

		expect(parseCookies(cookieString)).toStrictEqual([
			{ name: '1.name', value: 'value' },
			{ name: '2.name', value: 'value' },
		]);
	});

	test('should return empty array when input parameter is empty string', () => {
		expect(parseCookies('')).toStrictEqual([]);
	});
});

describe('parseRawCookies', () => {
	test('should keep the names and values as sent', () => {
		expect(parseRawCookies('%5F_Host-name=%20value')).toStrictEqual([
			{ name: '%5F_Host-name', value: '%20value' },
		]);
	});

	test('should trim only the spaces and tabs around names and values', () => {
		expect(
			parseRawCookies(' \tname1=value1 \t;\u00A0name2=value2\uFEFF;name3= \t'),
		).toStrictEqual([
			{ name: 'name1', value: 'value1' },
			{ name: '\u00A0name2', value: 'value2\uFEFF' },
			{ name: 'name3', value: '' },
		]);
	});

	test('should parse a long run of spaces inside a value in linear time', () => {
		const value = `a${' '.repeat(100_000)}b`;

		const start = performance.now();
		const cookies = parseRawCookies(`name=${value}`);

		// A trim that backtracks takes seconds here, a linear one about 1 ms.
		expect(performance.now() - start).toBeLessThan(1000);
		expect(cookies).toStrictEqual([{ name: 'name', value }]);
	});

	test('should skip cookies without separator', () => {
		expect(
			parseRawCookies('1.name=value; somestring; 2.name=value'),
		).toStrictEqual([
			{ name: '1.name', value: 'value' },
			{ name: '2.name', value: 'value' },
		]);
	});

	test('should return empty array when input parameter is empty string', () => {
		expect(parseRawCookies('')).toStrictEqual([]);
	});
});

describe('serialize tests', () => {
	test('should correctly serialize cookie without attributes', () => {
		expect(serializeCookie('name', 'value')).toStrictEqual('name=value');
	});

	test('should correctly serialize cookie with defined attributes', () => {
		const attributes: CookieAttributes = {
			domain: 'example.com',
			path: '/path/path',
			expires: new Date(0),
			maxAge: 1,
			secure: true,
			httpOnly: true,
		};

		expect(serializeCookie('name', 'value', attributes)).toStrictEqual(
			'name=value; Domain=example.com; Path=/path/path; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=1; Secure; HttpOnly',
		);
	});

	test('should skip undefined attributes on serialization', () => {
		const attributes: CookieAttributes = {
			domain: undefined,
			maxAge: 1,
			secure: true,
			httpOnly: true,
		};

		expect(serializeCookie('name', 'value', attributes)).toStrictEqual(
			'name=value; Max-Age=1; Secure; HttpOnly',
		);
	});

	test('should encode characters not compliant with RFC 6265 and correctly decode it on parse', () => {
		const name = '\t(%)<>@,;🤪:\\"/[]?={ключ} ';
		const value = ' ,<;>\t😉%=\\значение';

		const serialized = serializeCookie(name, value);

		expect(serialized).toStrictEqual(
			'%09%28%25%29%3C%3E%40%2C%3B%F0%9F%A4%AA%3A%5C%22%2F%5B%5D%3F%3D%7B%D0%BA%D0%BB%D1%8E%D1%87%7D%20=%20%2C<%3B>%09%F0%9F%98%89%25=%5C%D0%B7%D0%BD%D0%B0%D1%87%D0%B5%D0%BD%D0%B8%D0%B5',
		);

		expect(parseCookies(serialized)).toStrictEqual([{ name, value }]);
	});

	test('should have correct SAME_SITE_VALUES', () => {
		expect(SAME_SITE_VALUES).toHaveLength(3);
		expect(SAME_SITE_VALUES).toStrictEqual(['Strict', 'Lax', 'None']);
	});
});

describe('getCookieDomain', () => {
	test('should return cloudfront domain when disableCookieDomain is not set and cookieDomain is not set', () => {
		expect(getCookieDomain('example.aws.com', false)).toBe('example.aws.com');
	});

	test('should return custom domain when cookieDomain is set', () => {
		expect(getCookieDomain('example.aws.com', false, 'aws.com')).toBe(
			'aws.com',
		);
	});

	test('should return undefined when disableCookieDomain is set', () => {
		expect(getCookieDomain('example.aws.com', true)).toBeUndefined();
	});
});
