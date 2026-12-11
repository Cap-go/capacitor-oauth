import './style.css';

import { Capacitor } from '@capacitor/core';
import { OAuth } from '@capgo/capacitor-oauth';

// @capgo/capacitor-updater has no Capacitor 9 release yet. No-op stand-in until it does.
const CapacitorUpdater = {
  notifyAppReady: async () => undefined,
};

const output = document.getElementById('plugin-output');
const discoveryInput = document.getElementById('discovery-url');
const clientIdInput = document.getElementById('client-id');
const redirectInput = document.getElementById('redirect-url');
const scopeInput = document.getElementById('scope');

const discoverButton = document.getElementById('run-discover');
const authButton = document.getElementById('run-auth');
const refreshButton = document.getElementById('run-refresh');
const logoutButton = document.getElementById('run-logout');
const versionButton = document.getElementById('get-version');

let lastRefreshToken = '';
let lastIdToken = '';

const setOutput = (value) => {
  output.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
};

if (Capacitor.isNativePlatform()) {
  void CapacitorUpdater.notifyAppReady().catch((error) => {
    console.error('CapacitorUpdater.notifyAppReady failed', error);
  });
}

discoverButton.addEventListener('click', async () => {
  try {
    const doc = await OAuth.discoverConfiguration({
      discoveryUrl: discoveryInput.value.trim(),
    });
    setOutput(doc);
  } catch (error) {
    setOutput(`Error: ${error?.message ?? error}`);
  }
});

authButton.addEventListener('click', async () => {
  try {
    const result = await OAuth.authenticate({
      discoveryUrl: discoveryInput.value.trim(),
      clientId: clientIdInput.value.trim(),
      redirectUrl: redirectInput.value.trim(),
      scope: scopeInput.value.trim(),
      pkceEnabled: true,
    });
    if (result.refreshToken) {
      lastRefreshToken = result.refreshToken;
    }
    if (result.idToken) {
      lastIdToken = result.idToken;
    }
    setOutput(result);
  } catch (error) {
    setOutput(`Error: ${error?.message ?? error}`);
  }
});

refreshButton.addEventListener('click', async () => {
  try {
    if (!lastRefreshToken) {
      setOutput('Authenticate first to obtain a refresh token.');
      return;
    }
    const result = await OAuth.refreshToken({
      discoveryUrl: discoveryInput.value.trim(),
      clientId: clientIdInput.value.trim(),
      refreshToken: lastRefreshToken,
    });
    if (result.refreshToken) {
      lastRefreshToken = result.refreshToken;
    }
    setOutput(result);
  } catch (error) {
    setOutput(`Error: ${error?.message ?? error}`);
  }
});

logoutButton.addEventListener('click', async () => {
  try {
    await OAuth.logout({
      discoveryUrl: discoveryInput.value.trim(),
      idTokenHint: lastIdToken || undefined,
      postLogoutRedirectUri: redirectInput.value.trim(),
      clientId: clientIdInput.value.trim(),
    });
    lastRefreshToken = '';
    lastIdToken = '';
    setOutput('Logged out successfully.');
  } catch (error) {
    setOutput(`Error: ${error?.message ?? error}`);
  }
});

versionButton.addEventListener('click', async () => {
  try {
    const result = await OAuth.getPluginVersion();
    setOutput(result);
  } catch (error) {
    setOutput(`Error: ${error?.message ?? error}`);
  }
});
