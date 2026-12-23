# Session hardening

## Session model

- Access tokens: 30 minutes
- Refresh tokens: 7 days
- Refresh operations rotate refresh and CSRF tokens
- Old refresh tokens are invalid after rotation
- Cookies use HttpOnly and SameSite=Lax
- Secure cookies can be enabled for HTTPS/TLS reverse proxy deployments

## Logout

`POST /api/logout`

Accepts access_token and/or refresh_token.
Deletes matching server sessions and sends a clearing cookie.

## Active sessions

`GET /api/sessions`

Returns active sessions for the current user without secret values.

## Revoke all sessions

`POST /api/sessionsrevoke`

Deletes all sessions for the current authenticated user.
Requires CSRF token when authenticated through a session cookie.

## Refresh

`POST /api/refresh`

Returns:

- new access_token
- new refresh_token
- new csrf_token
- expires_at

The old refresh token is invalidated.

## Cleanup

Expired refresh sessions are removed by refresh, logout and session list operations.
