# NetPulse production HTTPS profile

## Use

```text
docker compose --profile production up -d --build
```

Open:

```text
https://localhost
```

HTTP is redirected to HTTPS.

## Development certificate

The profile uses Caddy `local_certs` for local HTTPS on `localhost`.

For a real deployment, replace `local_certs` and `localhost` with a trusted domain and certificate provider configuration.

## Security headers

The Caddy profile adds:

- HSTS
- X-Frame-Options
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- no Server header

## Ports

- 80: local HTTP redirect
- 443: HTTPS
- NetPulse 8770: internal Docker network only

## Health

```text
curl -k https://localhost/healthz
curl http://localhost/healthz
```
