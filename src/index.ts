import { registerPlugin } from '@capacitor/core';

import type { OAuthPlugin } from './definitions';

const OAuth = registerPlugin<OAuthPlugin>('OAuth', {
  web: () => import('./web').then((m) => new m.OAuthWeb()),
});

export * from './definitions';
export { OAuth };
