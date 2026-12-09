# <img src="assets/logo.svg" alt="idefix" height="48">

A tiny mock OpenID Connect provider for development and tests. One YAML file
declares clients and users; the login page lists the users, you click one.

Not for production: anyone can sign in as anyone.

## Run

```sh
docker run --rm -p 8080:8080 -v $PWD/idefix.yaml:/etc/idefix/config.yaml:ro ghcr.io/codicus-labs/idefix
```

Or use a binary from the [releases](https://github.com/codicus-labs/idefix/releases):
`idefix -config idefix.yaml`.

[idefix.yaml](idefix.yaml) shows every option. For completion and checks in
your editor, start the config with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/codicus-labs/idefix/main/schema/idefix.schema.json
```

## Endpoints

Below the issuer URL:

| Path | |
| --- | --- |
| `/.well-known/openid-configuration` | Discovery (also at `/.well-known/oauth-authorization-server`) |
| `/keys` | JWKS |
| `/authorize` | User picker |
| `/token` | `authorization_code`, `refresh_token`, `password`, `client_credentials` |
| `/userinfo` | User claims |
| `/introspect`, `/revoke` | RFC 7662, RFC 7009 |
| `/logout` | RP-initiated logout |
| `/healthz` | Liveness |

## Good to know

- **Flows:** authorization code only, with PKCE (`require_pkce` makes it
  mandatory) and `query` or `form_post` responses.
- **Skip the picker:** `login_hint=<user id>` signs in at once;
  `prompt=none` reuses the last login or an `id_token_hint`.
- **Tokens without a browser:** the password grant; any password works
  unless the user has one.

  ```sh
  curl -u my-app:my-app-secret -d grant_type=password -d username=alice -d password=x -d scope=openid localhost:8080/token
  ```

- **Claims:** all user claims go into every token, unless `claims_by_scope`
  or `scope_claims` limit them to the granted scopes.
- **Access tokens** are JWTs with `aud` set to the client's `audience`, or
  narrowed by `resource` / `audience` in the request.
- **CORS** is open on all API endpoints, for single-page apps.
- **Signing key:** set `signing_key_file` (in Docker under `/data`) to keep
  tokens valid across restarts.
- **In-memory:** codes, refresh tokens and sessions are gone after a restart.
- **Not supported:** implicit and hybrid flows, request objects, PAR, the
  `claims` parameter.
- **Docker Compose:** browser and backend must use the same issuer URL, e.g.
  `http://idefix:8080` with `idefix` mapped to `127.0.0.1` in `/etc/hosts`.

## Development

Tools and tasks come from [mise](https://mise.jdx.dev): `mise tasks` lists
them.

| Task | |
| --- | --- |
| `mise run dev` | idefix from source on :8080 |
| `mise run demo` | [example app](example/) on :3000 |
| `mise run check` | lint, unit and e2e tests, schema |
| `mise run browser` | Playwright tests (once: `mise run browser:install`) |
| `mise run generate` | regenerate the schema after changing `internal/config` |
| `mise run snapshot` | local release build |

`IDEFIX_E2E_IMAGE=<image> mise run e2e` runs the e2e tests against an image.
Releases: [docs/releasing.md](docs/releasing.md).
