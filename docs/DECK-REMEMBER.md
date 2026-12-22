# Remember this Deck v1

Available on standalone consoles starting with 0.495.67. Configured
clusters return HTTP 404 `unsupported`.

## Pairing

Use the original verified HTTPS Console origin and paths under
`/api/auth/device/`. Do not forward credentials on redirects. Keep bearer
tokens and device codes out of URLs, logs, telemetry and screenshots.

1. POST `start` with `{"client":"deck","remember_version":1}`. Require an
   integer `remember_version` of 1 in the challenge. Its `expires_in` is
   the five-minute pairing window. Unsupported versions, non-HTTPS Console
   configuration and extra fields fail with HTTP 400. On older consoles
   offer temporary legacy pairing explicitly.
2. Display the usual QR, short code and Console origin. The signed-in owner
   compares them at `/pair` and approves or denies. Only the owner chooses
   access and duration. The defaults are read-only and temporary (8 hours).
   Remembered choices are 1, 7 or 30 days for either scope.
3. POST `poll` or `cancel` with the unchanged
   `{"client":"deck","device_code":"…"}` body. Follow the advertised
   polling interval and existing pending, slow-down and denial handling.
   Redemption is single-use. Start over if its response was lost.
4. A successful poll returns `client` (`deck`), `scope` (`read` or `write`),
   `token_type` (`Bearer`), `access_token` and the following fields.

| Field | Meaning |
| --- | --- |
| `remember_version` | Integer 1 |
| `remembered` | Boolean, true only for an approved persistent duration |
| `expires_in` | Granted seconds from issuance, 28800 temporary or 86400, 604800, 2592000 remembered |
| `expires` | Absolute Unix expiration in seconds, no sliding renewal |
| `device_id` | 16 lowercase hex characters identifying this grant in API tokens |

## Capability discovery

Use the existing bearer alone. Read tokens start with `arcr_` and write
tokens with `arcw_`, followed by 64 lowercase hex characters. There is no
additional installation key. GET `capabilities` after redemption and before
restoring a saved session. Check that `client`, `scope`, `remember_version`,
`device_id`, `remembered` and `expires` match the approved grant. Disable
actions on missing, unknown, inconsistent or stale capabilities.

| Paired scope | fleet_read | jobs_write | preview | submit | lookup |
| --- | --- | --- | --- | --- | --- |
| read | true | false | false | false | false |
| write | true | true | false | false | false |

`jobs_write` permits ordinary Console jobs within the owner's current
permissions. Each operation still checks authorization for its target.
**Write tokens also allow sign-in and general jobs without a separate
per-action review.** Show this scope clearly before enabling controls.

The final three flags describe only the dedicated service-start endpoints.
Only paired read access can sponsor a [separate management review](UPDATING.md#deck-service-approval-and-capability-discovery).
That grant lasts at most five minutes, cannot outlive its parent and must
never be saved. A management 401 alone does not invalidate its parent.

Legacy `{"client":"deck"}` retains the existing eight-hour read-only
approval, redemption and discovery shapes. Never infer write or persistent
access from a legacy response.

## Storage, expiry and revocation

Only store a validated bearer if `remembered` is explicitly true. Use
protected storage scoped to the original HTTPS origin and local profile.
Keep temporary credentials in memory. The Console checks the configured
origin, tenant and owner identity. The device ID identifies the grant.
Anyone who copies its bearer can use it on another device.

The owner can delete the matching grant by ID under Settings → AAA → API
tokens. This also ends sign-in sessions backed by that token. On expiry
or HTTP 401 `invalid_token` from paired discovery, clear that bearer and
require pairing again. A 401 also covers revocation and changed identity.
Keep actions disabled during connectivity failures without treating them
as revocation. Forgetting local storage alone leaves the server grant valid.
