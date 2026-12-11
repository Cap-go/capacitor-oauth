import { WebPlugin } from '@capacitor/core';

import type {
  AuthenticateOptions,
  AuthenticateResult,
  DiscoverConfigurationOptions,
  LogoutOptions,
  OAuthPlugin,
  OidcDiscoveryDocument,
  PluginVersionResult,
  RefreshTokenOptions,
} from './definitions';

const PENDING_REDIRECT_STORAGE_KEY = 'capgo_oauth_pending_redirect';

interface PendingRedirectState {
  state: string;
  codeVerifier?: string;
  clientId: string;
  clientSecret?: string;
  redirectUrl: string;
  accessTokenEndpoint?: string;
  additionalTokenParameters?: Record<string, string>;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generateRandomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function generateCodeChallenge(codeVerifier: string): Promise<string> {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(digest));
}

function normalizeDiscoveryUrl(discoveryUrl: string): string {
  const trimmed = discoveryUrl.trim();
  if (!trimmed) {
    throw new Error('discoveryUrl is required');
  }
  if (trimmed.includes('/.well-known/openid-configuration')) {
    return trimmed;
  }
  return `${trimmed.replace(/\/+$/, '')}/.well-known/openid-configuration`;
}

function parseCallbackParams(callbackUrl: string): URLSearchParams {
  const parsed = new URL(callbackUrl);
  const merged = new URLSearchParams(parsed.search);
  if (parsed.hash && parsed.hash.length > 1) {
    const hashParams = new URLSearchParams(parsed.hash.slice(1));
    hashParams.forEach((value, key) => {
      if (!merged.has(key)) {
        merged.set(key, value);
      }
    });
  }
  return merged;
}

function parseTokenResponse(
  raw: Record<string, unknown>,
  fallbackCode?: string,
  fallbackState?: string,
): AuthenticateResult {
  const accessToken = typeof raw.access_token === 'string' ? raw.access_token : '';
  const result: AuthenticateResult = {
    accessToken,
    rawResponse: raw,
  };
  if (typeof raw.refresh_token === 'string') {
    result.refreshToken = raw.refresh_token;
  }
  if (typeof raw.id_token === 'string') {
    result.idToken = raw.id_token;
  }
  if (typeof raw.token_type === 'string') {
    result.tokenType = raw.token_type;
  }
  if (typeof raw.expires_in === 'number') {
    result.expiresIn = raw.expires_in;
  } else if (typeof raw.expires_in === 'string' && raw.expires_in.trim() !== '') {
    const parsed = Number(raw.expires_in);
    if (!Number.isNaN(parsed)) {
      result.expiresIn = parsed;
    }
  }
  if (typeof raw.scope === 'string') {
    result.scope = raw.scope;
  }
  if (fallbackCode) {
    result.authorizationCode = fallbackCode;
  }
  if (fallbackState) {
    result.state = fallbackState;
  }
  return result;
}

export class OAuthWeb extends WebPlugin implements OAuthPlugin {
  async discoverConfiguration(options: DiscoverConfigurationOptions): Promise<OidcDiscoveryDocument> {
    const url = normalizeDiscoveryUrl(options.discoveryUrl);
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
      },
    });
    if (!response.ok) {
      throw new Error(`OIDC discovery request failed with HTTP ${response.status}`);
    }
    const raw = (await response.json()) as Record<string, unknown>;
    const issuer = typeof raw.issuer === 'string' ? raw.issuer : '';
    const authorizationEndpoint = typeof raw.authorization_endpoint === 'string' ? raw.authorization_endpoint : '';
    if (!authorizationEndpoint) {
      throw new Error('OIDC discovery document is missing authorization_endpoint');
    }
    const document: OidcDiscoveryDocument = {
      issuer,
      authorizationEndpoint,
      rawDocument: raw,
    };
    if (typeof raw.token_endpoint === 'string') {
      document.tokenEndpoint = raw.token_endpoint;
    }
    if (typeof raw.end_session_endpoint === 'string') {
      document.endSessionEndpoint = raw.end_session_endpoint;
    }
    if (typeof raw.userinfo_endpoint === 'string') {
      document.userinfoEndpoint = raw.userinfo_endpoint;
    }
    if (typeof raw.revocation_endpoint === 'string') {
      document.revocationEndpoint = raw.revocation_endpoint;
    }
    if (typeof raw.jwks_uri === 'string') {
      document.jwksUri = raw.jwks_uri;
    }
    return document;
  }

  async authenticate(options: AuthenticateOptions): Promise<AuthenticateResult> {
    if (!options.clientId) {
      throw new Error('clientId is required');
    }
    if (!options.redirectUrl) {
      throw new Error('redirectUrl is required');
    }

    const usePopup = options.webUsePopup !== false;

    if (!usePopup) {
      const resumed = await this.tryCompletePendingRedirect();
      if (resumed) {
        return resumed;
      }
    }

    let authorizationBaseUrl = options.authorizationBaseUrl;
    let accessTokenEndpoint = options.accessTokenEndpoint;

    if (options.discoveryUrl && (!authorizationBaseUrl || !accessTokenEndpoint)) {
      const discovery = await this.discoverConfiguration({ discoveryUrl: options.discoveryUrl });
      authorizationBaseUrl = authorizationBaseUrl ?? discovery.authorizationEndpoint;
      accessTokenEndpoint = accessTokenEndpoint ?? discovery.tokenEndpoint;
    }

    if (!authorizationBaseUrl) {
      throw new Error('authorizationBaseUrl or discoveryUrl is required');
    }

    const responseType = options.responseType ?? 'code';
    const pkceEnabled = options.pkceEnabled !== false;
    const state = options.state ?? generateRandomBase64Url(32);

    let codeVerifier: string | undefined;
    let codeChallenge: string | undefined;

    if (pkceEnabled && responseType.split(/\s+/).includes('code')) {
      codeVerifier = generateRandomBase64Url(64);
      codeChallenge = await generateCodeChallenge(codeVerifier);
    }

    const authUrl = new URL(authorizationBaseUrl);
    authUrl.searchParams.set('client_id', options.clientId);
    authUrl.searchParams.set('redirect_uri', options.redirectUrl);
    authUrl.searchParams.set('response_type', responseType);
    authUrl.searchParams.set('state', state);

    if (options.scope) {
      authUrl.searchParams.set('scope', options.scope);
    }
    if (codeChallenge) {
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
    }
    if (options.additionalParameters) {
      for (const [key, value] of Object.entries(options.additionalParameters)) {
        authUrl.searchParams.set(key, value);
      }
    }

    if (!usePopup) {
      const pending: PendingRedirectState = {
        state,
        codeVerifier,
        clientId: options.clientId,
        clientSecret: options.clientSecret,
        redirectUrl: options.redirectUrl,
        accessTokenEndpoint,
        additionalTokenParameters: options.additionalTokenParameters,
      };
      sessionStorage.setItem(PENDING_REDIRECT_STORAGE_KEY, JSON.stringify(pending));
      window.location.assign(authUrl.toString());
      return new Promise<AuthenticateResult>(() => {
        // Navigation is in progress; the flow completes on redirect return.
      });
    }

    const callbackUrl = await this.openAuthPopup(
      authUrl.toString(),
      options.redirectUrl,
      options.webPopupWidth ?? 500,
      options.webPopupHeight ?? 650,
    );

    return this.finishAuthorizationCallback(callbackUrl, {
      state,
      codeVerifier,
      clientId: options.clientId,
      clientSecret: options.clientSecret,
      redirectUrl: options.redirectUrl,
      accessTokenEndpoint,
      additionalTokenParameters: options.additionalTokenParameters,
    });
  }

  async refreshToken(options: RefreshTokenOptions): Promise<AuthenticateResult> {
    if (!options.refreshToken) {
      throw new Error('refreshToken is required');
    }
    if (!options.clientId) {
      throw new Error('clientId is required');
    }

    let tokenEndpoint = options.accessTokenEndpoint;
    if (!tokenEndpoint && options.discoveryUrl) {
      const discovery = await this.discoverConfiguration({ discoveryUrl: options.discoveryUrl });
      tokenEndpoint = discovery.tokenEndpoint;
    }
    if (!tokenEndpoint) {
      throw new Error('accessTokenEndpoint or discoveryUrl is required');
    }

    const body = new URLSearchParams();
    body.set('grant_type', 'refresh_token');
    body.set('refresh_token', options.refreshToken);
    body.set('client_id', options.clientId);
    if (options.clientSecret) {
      body.set('client_secret', options.clientSecret);
    }
    if (options.scope) {
      body.set('scope', options.scope);
    }
    if (options.additionalParameters) {
      for (const [key, value] of Object.entries(options.additionalParameters)) {
        body.set(key, value);
      }
    }

    const raw = await this.postTokenEndpoint(tokenEndpoint, body);
    return parseTokenResponse(raw);
  }

  async logout(options: LogoutOptions): Promise<void> {
    let endSessionEndpoint = options.endSessionEndpoint;
    if (!endSessionEndpoint && options.discoveryUrl) {
      const discovery = await this.discoverConfiguration({ discoveryUrl: options.discoveryUrl });
      endSessionEndpoint = discovery.endSessionEndpoint;
    }
    if (!endSessionEndpoint) {
      throw new Error('endSessionEndpoint or discoveryUrl is required');
    }

    const logoutUrl = new URL(endSessionEndpoint);
    if (options.idTokenHint) {
      logoutUrl.searchParams.set('id_token_hint', options.idTokenHint);
    }
    if (options.postLogoutRedirectUri) {
      logoutUrl.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
    }
    if (options.clientId) {
      logoutUrl.searchParams.set('client_id', options.clientId);
    }
    if (options.state) {
      logoutUrl.searchParams.set('state', options.state);
    }
    if (options.additionalParameters) {
      for (const [key, value] of Object.entries(options.additionalParameters)) {
        logoutUrl.searchParams.set(key, value);
      }
    }

    if (options.postLogoutRedirectUri) {
      try {
        await this.openAuthPopup(logoutUrl.toString(), options.postLogoutRedirectUri, 500, 650);
        return;
      } catch {
        // Fall through if popup was closed after logout.
        return;
      }
    }

    window.location.assign(logoutUrl.toString());
  }

  async getPluginVersion(): Promise<PluginVersionResult> {
    return {
      version: 'web',
    };
  }

  private async tryCompletePendingRedirect(): Promise<AuthenticateResult | null> {
    const stored = sessionStorage.getItem(PENDING_REDIRECT_STORAGE_KEY);
    if (!stored) {
      return null;
    }
    const params = parseCallbackParams(window.location.href);
    if (!params.has('code') && !params.has('access_token') && !params.has('error')) {
      return null;
    }
    sessionStorage.removeItem(PENDING_REDIRECT_STORAGE_KEY);
    const pending = JSON.parse(stored) as PendingRedirectState;
    return this.finishAuthorizationCallback(window.location.href, pending);
  }

  private async finishAuthorizationCallback(
    callbackUrl: string,
    pending: PendingRedirectState,
  ): Promise<AuthenticateResult> {
    const params = parseCallbackParams(callbackUrl);

    const oauthError = params.get('error');
    if (oauthError) {
      const description = params.get('error_description');
      throw new Error(description ? `${oauthError}: ${description}` : oauthError);
    }

    const returnedState = params.get('state') ?? undefined;
    if (pending.state && returnedState !== pending.state) {
      throw new Error('OAuth state mismatch (possible CSRF attack)');
    }

    const code = params.get('code') ?? undefined;
    const implicitAccessToken = params.get('access_token') ?? undefined;

    if (code && pending.accessTokenEndpoint) {
      const body = new URLSearchParams();
      body.set('grant_type', 'authorization_code');
      body.set('code', code);
      body.set('redirect_uri', pending.redirectUrl);
      body.set('client_id', pending.clientId);
      if (pending.clientSecret) {
        body.set('client_secret', pending.clientSecret);
      }
      if (pending.codeVerifier) {
        body.set('code_verifier', pending.codeVerifier);
      }
      if (pending.additionalTokenParameters) {
        for (const [key, value] of Object.entries(pending.additionalTokenParameters)) {
          body.set(key, value);
        }
      }
      const raw = await this.postTokenEndpoint(pending.accessTokenEndpoint, body);
      return parseTokenResponse(raw, code, returnedState);
    }

    const rawParams: Record<string, unknown> = {};
    params.forEach((value, key) => {
      rawParams[key] = value;
    });

    if (implicitAccessToken) {
      return parseTokenResponse(rawParams, code, returnedState);
    }

    if (code) {
      return {
        accessToken: '',
        authorizationCode: code,
        state: returnedState,
        rawResponse: rawParams,
      };
    }

    throw new Error('Authorization callback did not contain a code or access_token');
  }

  private async postTokenEndpoint(tokenEndpoint: string, body: URLSearchParams): Promise<Record<string, unknown>> {
    const response = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });
    const text = await response.text();
    let parsed: Record<string, unknown> = {};
    if (text) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        const form = new URLSearchParams(text);
        form.forEach((value, key) => {
          parsed[key] = value;
        });
      }
    }
    if (!response.ok) {
      const error = typeof parsed.error === 'string' ? parsed.error : `HTTP ${response.status}`;
      const description = typeof parsed.error_description === 'string' ? parsed.error_description : text;
      throw new Error(
        description ? `Token request failed (${error}): ${description}` : `Token request failed (${error})`,
      );
    }
    return parsed;
  }

  private openAuthPopup(authUrl: string, redirectUrl: string, width: number, height: number): Promise<string> {
    const left = Math.round(window.screenX + (window.outerWidth - width) / 2);
    const top = Math.round(window.screenY + (window.outerHeight - height) / 2);
    const features = `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`;

    const popup = window.open(authUrl, 'capgo_oauth_popup', features);
    if (!popup) {
      return Promise.reject(new Error('Failed to open OAuth popup window (blocked by browser)'));
    }

    const targetRedirect = new URL(redirectUrl, window.location.origin);

    return new Promise<string>((resolve, reject) => {
      let settled = false;

      const cleanup = (): void => {
        window.clearInterval(intervalId);
        window.removeEventListener('message', onMessage);
      };

      const finish = (callbackUrl: string): void => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          popup.close();
        } catch {
          // Ignore cross-origin close errors.
        }
        resolve(callbackUrl);
      };

      const fail = (err: Error): void => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      const onMessage = (event: MessageEvent): void => {
        if (event.origin !== targetRedirect.origin) {
          return;
        }
        const data = event.data as { type?: string; url?: string } | null;
        if (data?.type === 'capgo-oauth-callback' && typeof data.url === 'string') {
          finish(data.url);
        }
      };

      window.addEventListener('message', onMessage);

      const intervalId = window.setInterval(() => {
        if (popup.closed) {
          fail(new Error('User cancelled authentication'));
          return;
        }
        try {
          const currentHref = popup.location.href;
          if (currentHref?.startsWith(`${targetRedirect.origin}${targetRedirect.pathname}`)) {
            finish(currentHref);
          }
        } catch {
          // Still on the cross-origin identity provider page; wait for redirect.
        }
      }, 200);
    });
  }
}
