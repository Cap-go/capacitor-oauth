import { describe, expect, test } from 'bun:test';

import { expectedIssuerFor, normalizeDiscoveryUrl, validateDiscoveryDocument } from '../src/discovery';

const discoveryUrl = 'https://issuer.example.com/.well-known/openid-configuration';

function doc(overrides = {}) {
  return {
    issuer: 'https://issuer.example.com',
    authorization_endpoint: 'https://issuer.example.com/authorize',
    token_endpoint: 'https://issuer.example.com/token',
    ...overrides,
  };
}

describe('normalizeDiscoveryUrl', () => {
  test('appends the well-known path to an issuer base URL', () => {
    expect(normalizeDiscoveryUrl('https://issuer.example.com/')).toBe(discoveryUrl);
  });

  test('keeps a full discovery URL', () => {
    const full = 'https://issuer.example.com/realms/main/.well-known/openid-configuration';
    expect(normalizeDiscoveryUrl(full)).toBe(full);
  });

  test('requires a value', () => {
    expect(() => normalizeDiscoveryUrl('  ')).toThrow('discoveryUrl is required');
  });

  test('rejects non-https schemes', () => {
    expect(() => normalizeDiscoveryUrl('http://issuer.example.com')).toThrow('https');
    expect(() => normalizeDiscoveryUrl('ftp://issuer.example.com')).toThrow('https');
    expect(() => normalizeDiscoveryUrl('http://issuer.example.com/.well-known/openid-configuration')).toThrow('https');
  });
});

describe('expectedIssuerFor', () => {
  test('strips the well-known suffix and trailing slashes', () => {
    expect(expectedIssuerFor('https://issuer.example.com/')).toBe('https://issuer.example.com');
    expect(expectedIssuerFor('https://issuer.example.com/realms/main/.well-known/openid-configuration')).toBe(
      'https://issuer.example.com/realms/main',
    );
  });
});

describe('expectedIssuerFor with the suffix inside the issuer path', () => {
  const cases = [
    [
      'https://issuer.example.com/tenant/.well-known/openid-configuration/realm',
      'interior match before a later realm segment',
    ],
    ['https://issuer.example.com/.well-known/openid-configuration/tenant', 'interior match right after the host'],
    ['https://issuer.example.com/tenant/.well-known/openid-configuration-v2', 'similar segment ending the issuer path'],
  ];

  for (const [issuer, label] of cases) {
    test('keeps the issuer path for ' + label, () => {
      const full = issuer + '/.well-known/openid-configuration';
      expect(expectedIssuerFor(full)).toBe(issuer);
      expect(expectedIssuerFor(full + '/')).toBe(issuer);
      expect(normalizeDiscoveryUrl(issuer)).toBe(full);
      expect(expectedIssuerFor(issuer)).toBe(issuer);
      expect(() => validateDiscoveryDocument(doc({ issuer }), full)).not.toThrow();
      expect(() => validateDiscoveryDocument(doc({ issuer: 'https://issuer.example.com/tenant' }), full)).toThrow(
        'issuer mismatch',
      );
    });
  }
});

describe('discovery URLs with a query string', () => {
  test('appends the suffix to the path and keeps the query', () => {
    expect(normalizeDiscoveryUrl('https://issuer.example.com/realms/main?tenant=a')).toBe(
      'https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a',
    );
    expect(normalizeDiscoveryUrl('https://issuer.example.com/?tenant=a')).toBe(
      'https://issuer.example.com/.well-known/openid-configuration?tenant=a',
    );
  });

  test('does not add a second suffix when the path already ends with it', () => {
    const full = 'https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a';
    expect(normalizeDiscoveryUrl(full)).toBe(full);
    expect(
      normalizeDiscoveryUrl('https://issuer.example.com/realms/main/.well-known/openid-configuration/?tenant=a'),
    ).toBe(full);
  });

  test('compares the issuer without the query', () => {
    const withSuffix = 'https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a';
    const withoutSuffix = 'https://issuer.example.com/realms/main?tenant=a';
    for (const url of [withSuffix, withoutSuffix]) {
      expect(expectedIssuerFor(url)).toBe('https://issuer.example.com/realms/main');
      expect(() =>
        validateDiscoveryDocument(doc({ issuer: 'https://issuer.example.com/realms/main' }), url),
      ).not.toThrow();
      expect(() =>
        validateDiscoveryDocument(doc({ issuer: 'https://issuer.example.com/realms/main?tenant=a' }), url),
      ).toThrow('issuer mismatch');
    }
  });
});

describe('validateDiscoveryDocument', () => {
  test('accepts a matching issuer with https endpoints', () => {
    expect(() => validateDiscoveryDocument(doc(), discoveryUrl)).not.toThrow();
    expect(() => validateDiscoveryDocument(doc({ issuer: 'https://issuer.example.com/' }), discoveryUrl)).not.toThrow();
  });

  test('rejects an issuer mismatch', () => {
    for (const issuer of [
      'https://evil.example.com',
      'https://issuer.example.com/other',
      'http://issuer.example.com',
    ]) {
      expect(() => validateDiscoveryDocument(doc({ issuer }), discoveryUrl)).toThrow('issuer mismatch');
    }
  });

  test('rejects a missing issuer', () => {
    expect(() => validateDiscoveryDocument(doc({ issuer: undefined }), discoveryUrl)).toThrow('missing issuer');
    expect(() => validateDiscoveryDocument(doc({ issuer: '' }), discoveryUrl)).toThrow('missing issuer');
    expect(() => validateDiscoveryDocument(doc({ issuer: 42 }), discoveryUrl)).toThrow('missing issuer');
  });

  test('rejects non-https endpoints', () => {
    for (const bad of [
      'http://issuer.example.com/token',
      'ftp://issuer.example.com/token',
      '//issuer.example.com/token',
      'not a url',
    ]) {
      expect(() => validateDiscoveryDocument(doc({ token_endpoint: bad }), discoveryUrl)).toThrow();
    }
    for (const field of [
      'authorization_endpoint',
      'end_session_endpoint',
      'userinfo_endpoint',
      'revocation_endpoint',
      'jwks_uri',
    ]) {
      expect(() => validateDiscoveryDocument(doc({ [field]: 'http://issuer.example.com/x' }), discoveryUrl)).toThrow(
        'https',
      );
    }
  });
});
