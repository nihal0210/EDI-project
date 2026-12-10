# Watchtower Firebase Extension — Pre-install Notes

This extension forwards server-side Firebase Authentication lifecycle events (`signup` on user creation, `logout` on user deletion) and server-side content-grant events (`resource_access` / `content_play`) to your Watchtower backend using an `sk_` key.

## Important Limitations

1. **Client IP & Failed Logins:** Standard Firebase Auth triggers run on Google Cloud servers and do not receive the end user's IP address or failed password attempts. Pair this extension with `@watchtower/sdk` in your web or mobile app for client IP, device ID, session ID, and failed-login signals.
2. **Blaze Plan for Cloud Deployment:** Deploying Cloud Functions and Firebase Extensions to production Firebase requires the pay-as-you-go Blaze plan. All local development and automated tests run free of charge using the Firebase Emulator Suite (`firebase emulators:start --only auth,functions`).
3. **Privacy:** The extension forwards only pseudonymous `uid` values and provider metadata — never passwords, tokens, or email addresses.
