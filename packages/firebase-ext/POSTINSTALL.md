# Watchtower Firebase Extension — Post-install Guide

1. Confirm events from `source: "extension"` appear in your Watchtower dashboard Overview and Graph Explorer when a user signs up or requests a content grant.
2. Point your host app's content-grant requests at the `issueContentGrant` HTTPS endpoint with `Authorization: Bearer <Firebase ID Token>` and JSON body `{ "resource": "course42/video1", "event_type": "content_play" }`.
3. Optional write-back (revoking refresh tokens, disabling users, or setting custom claims) is off by default and must be explicitly enabled in your Watchtower project settings with a Firebase service account.
