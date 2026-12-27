import type { Env } from './types';

// No implicit owner, wildcard, suffix match, or "first Google user wins" mode.
// A personal Gmail address is authoritative at Google. Other domains require a
// separate enrollment policy, so they are deliberately not accepted here.
export function googlePolicy(request: Request | null, env: Env) {
  const origin = env.GOOGLE_LOGIN_ORIGIN?.trim();
  const client = env.GOOGLE_CLIENT_ID?.trim();
  const email = env.GOOGLE_OWNER_EMAIL?.trim().toLowerCase();
  if (!origin || !/^https:\/\/[A-Za-z0-9.-]+(?::\d+)?$/.test(origin) ||
      (request && new URL(request.url).origin !== origin) ||
      !client || !/^\d+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/.test(client) ||
      !email || !/^[a-z0-9]+(?:\.[a-z0-9]+)*@gmail\.com$/.test(email)) return null;
  return { origin, client, email };
}
