# idefix

A tiny mock OpenID Connect provider for local development and tests. One YAML
file declares the clients and users; the login page lists the users and you
click one, no password involved.

Not for production: anyone who reaches the login page can sign in as anyone.

## Run

With Docker, using the image for `linux/amd64` and `linux/arm64`:

```sh
docker run --rm -p 8080:8080 \
  -v $PWD/idefix.yaml:/etc/idefix/config.yaml:ro \
  ghcr.io/codicus-labs/idefix
```

Or download a binary from the
[releases](https://github.com/codicus-labs/idefix/releases), or run from
source:

```sh
go run ./cmd/idefix -config idefix.yaml
```

`idefix -version` prints the version.

The config path comes from `-config`, else `$IDEFIX_CONFIG`, else
`idefix.yaml`. See [idefix.yaml](idefix.yaml) for every option. Keep
machine-specific configs, such as one with your own issuer URL, in
`*.local.yaml`: Git ignores those.

## Editor support

[schema/idefix.schema.json](schema/idefix.schema.json) describes the config
file. Editors with the YAML language server (VS Code's YAML extension,
JetBrains IDEs, Neovim, Helix) then complete keys, show their docs on hover
and flag mistakes, once the file starts with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/codicus-labs/idefix/main/schema/idefix.schema.json
```

To validate a config from the command line:

```sh
mise exec -- jsonschema validate schema/idefix.schema.json my-config.yaml
```

The schema is generated from the config structs in
[internal/config](internal/config/config.go): their doc comments become the
descriptions, their `jsonschema` struct tags the constraints. After changing
them, run `go generate ./internal/config`; `go test` fails while the schema
is stale.

When it loads a config, idefix checks the essentials too: unknown keys,
required fields, duplicate IDs and claims the server sets itself. The schema
also checks types, such as `email_verified` being a boolean.

## Endpoints

All below the issuer URL, including its path if it has one.

| Path                                    | Purpose                                         |
| --------------------------------------- | ----------------------------------------------- |
| `/.well-known/openid-configuration`     | OIDC discovery                                  |
| `/.well-known/oauth-authorization-server` | The same document for OAuth clients (RFC 8414) |
| `/keys`                                 | JWKS (RS256)                                    |
| `/authorize`                            | User picker; authorization code flow            |
| `/token`                                | `authorization_code`, `refresh_token`, `password`, `client_credentials` |
| `/userinfo`                             | Claims of the user behind an access token       |
| `/introspect`                           | Token introspection (RFC 7662)                  |
| `/revoke`                               | Token revocation (RFC 7009)                     |
| `/logout`                               | Redirects to a registered `post_logout_redirect_uri` |
| `/healthz`                              | Liveness                                        |

For an issuer with a path, the RFC 8414 document is also served at
`/.well-known/oauth-authorization-server/<path>`, where the RFC puts it.

## Behaviour

- Only `response_type=code`, with `response_mode` `query` or `form_post`.
- PKCE (`S256`, `plain`) is checked when the authorization request sent a
  challenge; `require_pkce: true` makes `S256` mandatory for a client.
- Authorization responses carry `iss` (RFC 9207).
- Clients with a `secret` authenticate with `client_secret_basic` or
  `client_secret_post`; clients without one are public.
- Discovery, `/keys`, `/token`, `/userinfo`, `/introspect` and `/revoke`
  allow cross-origin requests from any origin, so single-page apps can use
  them.
- A user's claims go into the ID token, the access token and the userinfo
  response. By default all of them, whatever the scopes; with
  `claims_by_scope` or `scope_claims` only those the granted scopes cover.
- Any confidential client may introspect any token, as resource servers do.
  A client may revoke only its own tokens. Revoking a refresh token leaves
  the access tokens issued with it valid until they expire.
- Access tokens are RS256 JWTs, so APIs can verify them against `/keys`. Their
  `aud` is the client's `audience`, or its ID. A request can ask for a
  narrower audience with `resource` (RFC 8707) or `audience`.
- ID tokens are issued only for the `openid` scope.
- `login_hint=<user id>` skips the picker, which suits automated tests.
  `prompt=none` without it fails with `login_required`.
- Codes and refresh tokens live in memory. Refresh tokens are not rotated.

## Tokens for tests

The password grant gets a user's tokens without a browser. A user's
`password` is checked when set; otherwise any password works.

```sh
curl -s -u my-app:my-app-secret -d grant_type=password \
  -d username=alice -d password=alice -d scope=openid \
  http://localhost:8080/token
```

`client_credentials` gets a token for a service, with the client ID as `sub`.

## Signing key

With `signing_key_file`, idefix loads the key from that file, or generates one
and saves it there on first start, so tokens stay valid across restarts.
Without it, every start generates a new key. Clients that cache the JWKS then
fail until they restart too.

In Docker, `/data` is writable for this:

```sh
docker run -p 8080:8080 -v idefix-data:/data \
  -v $PWD/idefix.yaml:/etc/idefix/config.yaml:ro ghcr.io/codicus-labs/idefix
```

## Docker Compose: one issuer for browser and backend

Browser and backend must reach idefix at the same URL, because the issuer in
the tokens has to match the one the backend expects. `http://localhost:8080`
works for the browser but not inside another container; `http://idefix:8080`
works the other way round. Give both the same name: set the issuer to
`http://idefix:8080` and map `idefix` to `127.0.0.1` in the host's
`/etc/hosts`, or put both behind a reverse proxy with a real hostname.

## Example app

[example/](example/) is a small web app that signs in through idefix with
`coreos/go-oidc` and `golang.org/x/oauth2`: code flow with PKCE, ID token
verification, userinfo and logout. It has its own `go.mod`, so idefix keeps
its single dependency.

```sh
go run ./cmd/idefix -config idefix.yaml   # idefix on :8080
cd example && go run .                     # app on http://localhost:3000
```

The app reads `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `APP_URL`
and `LISTEN`; the defaults match the `my-app` client in `idefix.yaml`.

## Releasing

See [docs/releasing.md](docs/releasing.md).
