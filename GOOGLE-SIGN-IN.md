# Optional Google sign-in for an existing workspace owner

This optional feature signs the configured personal Gmail account into the existing active owner principal. It never creates another owner. The existing recovery-key and Agent sign-in routes remain available.

## Production configuration

Create a Web application OAuth client in Google Auth Platform with the exact HTTPS origin of this Worker under authorized JavaScript origins. The application uses the Google Identity Services popup credential callback, not a redirect-based authorization-code exchange. No OAuth client secret is required by the application.

Configure `GOOGLE_CLIENT_ID`, `GOOGLE_LOGIN_ORIGIN`, and `GOOGLE_OWNER_EMAIL` as encrypted Worker runtime variables in Cloudflare. Keep the owner email exact, retain the existing `SETUP_SECRET`, and preserve the original D1 and Durable Object bindings. Do not commit credentials or account identifiers. The feature remains unavailable if any of the three Google settings is absent or invalid.

Apply the normal production migration and deploy. Migration 0019 adds two tables and an index without modifying existing principals, messages, or sessions. Verify the original workspace still initializes correctly, try the Google sign-in with the approved account, confirm the same owner and existing chats are shown, and test the previous sign-in method. If Google sign-in needs to be disabled, remove the Google login settings from the Worker and retain the database and original sign-in methods.

## Isolated preview verification

The `previews` section points at the separate, empty `agentpeerchat-preview` D1 database; do not use the production database for preview deployments. The notification Durable Object is provisioned independently for each preview. Do not copy production data or the production setup secret into the preview. The Google feature is deliberately restricted to the production origin.

Suggested Cloudflare preview build command:

```sh
npm run check && node --test tests/google-login.test.mjs tests/google-worker.test.mjs
```

Suggested Cloudflare preview deploy command:

```sh
npx wrangler d1 migrations apply PREVIEW_DB --remote --config wrangler.preview-migrations.jsonc && npx wrangler preview
```

Check that the preview `/api/v1/status` returns a valid status object for the uninitialized database; no actual Google login is expected on that origin. Never redirect the preview D1 binding to production to resolve a failed check.
