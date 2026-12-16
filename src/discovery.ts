const WELL_KNOWN_SUFFIX = '/.well-known/openid-configuration';

const ENDPOINT_FIELDS = [
  'authorization_endpoint',
  'token_endpoint',
  'end_session_endpoint',
  'userinfo_endpoint',
  'revocation_endpoint',
  'jwks_uri',
] as const;

function trimTrailingSlashes(value: string): string {
  return value.replace(/\/+$/, '');
}

/**
 * Returns the URL that must be fetched for a discovery request. Accepts a full
 * `/.well-known/openid-configuration` URL or an issuer base URL. Only the URL
 * path is inspected: the suffix is appended when the path does not already end
 * with it, and any query string is kept on the discovery URL.
 */
export function normalizeDiscoveryUrl(discoveryUrl: string): string {
  const trimmed = discoveryUrl.trim();
  if (!trimmed) {
    throw new Error('discoveryUrl is required');
  }
  assertHttpsUrl(trimmed, 'discoveryUrl');
  const parsed = new URL(trimmed);
  const path = trimTrailingSlashes(parsed.pathname);
  parsed.pathname = path.endsWith(WELL_KNOWN_SUFFIX) ? path : `${path}${WELL_KNOWN_SUFFIX}`;
  parsed.hash = '';
  return parsed.toString();
}

/**
 * Throws unless `value` is an absolute https URL with a host.
 */
export function assertHttpsUrl(value: string, label: string): void {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`Invalid ${label}: ${value}`);
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    throw new Error(`${label} must be an https URL: ${value}`);
  }
}

/**
 * The issuer implied by a discovery URL: the URL without its terminal
 * `/.well-known/openid-configuration` path suffix and without any query string.
 * An earlier occurrence inside the issuer path is kept.
 */
export function expectedIssuerFor(discoveryUrl: string): string {
  const parsed = new URL(normalizeDiscoveryUrl(discoveryUrl));
  const path = parsed.pathname.slice(0, parsed.pathname.length - WELL_KNOWN_SUFFIX.length);
  return trimTrailingSlashes(`${parsed.origin}${path}`);
}

/**
 * Validates a fetched discovery document (OpenID Connect Discovery 1.0, section 4.3).
 * The document `issuer` must match the issuer implied by the discovery URL and every
 * endpoint in the document must be an https URL. Throws when a check fails.
 */
export function validateDiscoveryDocument(raw: Record<string, unknown>, discoveryUrl: string): void {
  const issuer = typeof raw.issuer === 'string' ? raw.issuer : '';
  if (!issuer) {
    throw new Error('OIDC discovery document is missing issuer');
  }
  const expected = expectedIssuerFor(discoveryUrl);
  if (trimTrailingSlashes(issuer) !== expected) {
    throw new Error(`OIDC discovery issuer mismatch: expected ${expected} but the document reports ${issuer}`);
  }
  for (const field of ENDPOINT_FIELDS) {
    const value = raw[field];
    if (typeof value === 'string') {
      assertHttpsUrl(value, `OIDC discovery ${field}`);
    }
  }
}
