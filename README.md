> **Moved:** this repository now lives at https://gitlab.com/codicus-labs/idefix. This GitHub copy is archived and read-only.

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

The schema accepts a string with a `${...}` placeholder for options that
idefix reads as a boolean or duration, such as `require_pkce: ${PKCE:-true}`,
and for options with a format, such as `issuer`; idefix checks the value it
expands to. It does not for claims: a claim set from a variable is a string,
so a boolean or number claim such as `email_verified` is written out.

## Configure by environment

idefix takes the first of these as its config:

1. the file given by `-config`
2. the content of `IDEFIX_CONFIG_YAML`, for a container without a checkout
3. the file named by `IDEFIX_CONFIG` (the image sets `/etc/idefix/config.yaml`)
4. `idefix.yaml` in the working directory

In the config's values, `${NAME}` is replaced by the environment variable
and fails with an error if it is not set; `${NAME:-default}` uses the
default if it is unset or empty. `$$` is a literal `$`, in a default too;
any other `$` stays as it is. Keys and comments are left alone.

A variable's value is used as it is and never becomes YAML: a secret
`null`, `true`, `~`, or one with quotes or line breaks arrives as exactly
that string. Options that are booleans or durations (`token_ttl`,
`claims_by_scope`, `require_pkce`) are read from it, and idefix does not
start if it is empty, `null` or not such a value; the error names the
option and line, not the value. A claim set from a variable is a string.
Inside `[...]` or `{...}` quote the placeholder, as braces are YAML syntax
there: `redirect_uris: ["${APP_URL}/callback"]`.

Anchors (`&`), aliases (`*`) and merge keys (`<<`) are not supported, with
or without variables, and neither are tags on keys: a key is a plain
string, such as `secret` or `"<<"` quoted. idefix does not start with any
of them, and the error names the line. Write repeated values and clients
out, or generate the config. One exception is accepted: the YAML library
cannot tell a key with the bare tag `!` (`! secret`) from one without a
tag, so it passes; it does not change the key.

A key that looks like a number or boolean, such as `42` or `true` in a
claim object, is the string of its text. The config is a single YAML
document: idefix does not start if a `---` is followed by another one.

Then these variables override the option of the same name; empty ones count
as not set:

| Variable | Option |
| --- | --- |
| `IDEFIX_ISSUER` | `issuer` |
| `IDEFIX_LISTEN` | `listen` |
| `IDEFIX_BACKCHANNEL_URL` | `backchannel_url` |

So one config serves a tunnel or another port too:
`IDEFIX_ISSUER=https://auth.example.dev IDEFIX_LISTEN=:9000 idefix`.

A Compose fragment, without a config file (`app` stands for your service):

```yaml
services:
  idefix:
    image: ghcr.io/codicus-labs/idefix:1
    ports: ["8080:8080"]
    environment:
      IDEFIX_ISSUER: http://localhost:8080
      # Passed on from the host; idefix reads it below.
      MY_APP_SECRET: ${MY_APP_SECRET:-dev-secret}
      IDEFIX_CONFIG_YAML: |
        clients:
          - id: my-app
            secret: $${MY_APP_SECRET}
            redirect_uris: [http://localhost:3000/callback]
        users:
          - id: alice
  app:
    image: your-app
    depends_on:
      idefix: {condition: service_healthy}
```

Compose expands `${…}` itself, so `$${MY_APP_SECRET}` leaves the reference
for idefix, which gets the variable from the container's environment.

## Health check

`idefix healthcheck` reads the same config, asks `/healthz` (below the
issuer's path) at the `listen` address and exits 0 only for a 200; it
follows no redirects. For a wildcard address such as `:8080` it tries
`127.0.0.1` and `[::1]`. A `listen` port of 0 cannot be checked. The image
runs it as its `HEALTHCHECK`, so Compose's `service_healthy` works without a
shell or curl. It sees the config from the mounted file and the variables
above, not from a `-config` argument to the container.

## Servers fetch discovery from the internal address

The browser reaches idefix at the issuer URL. An app's server often
cannot: in a container `localhost` is the container itself, and a pod may
only reach idefix next to it. `backchannel_url` lets discovery list the
endpoints only servers call (`token_endpoint`, `userinfo_endpoint`,
`jwks_uri`, `introspection_endpoint`, `revocation_endpoint`) at another
origin. `issuer`, `iss` in tokens, `authorization_endpoint` and
`end_session_endpoint` never change. The issuer's path is kept, so with
issuer `https://app.example/mock-oidc` and `backchannel_url:
http://127.0.0.1:4398` the token endpoint is
`http://127.0.0.1:4398/mock-oidc/token`, where idefix serves it. This suits
confidential server clients only, not SPAs: a browser cannot reach the
internal URLs.

- **A fixed origin**, `backchannel_url: http://127.0.0.1:4398`: every
  discovery response lists the server endpoints there.
- **`backchannel_url: dynamic`**: a discovery request through another
  origin than the issuer's gets the server endpoints at its own origin,
  built from the `Host` header and whether the request came over TLS.
  Through the issuer's origin, discovery is as without a backchannel; so is
  it for a `Host` header that is not a plain host and port. Origins compare
  by scheme, host (case and IPv6 spelling aside) and effective port, so
  `app.example` and `app.example:443` are the same HTTPS origin, while
  `[::ffff:127.0.0.1]` is not `127.0.0.1`. One
  exception, an assumption rather than proof: idefix serves no TLS itself,
  so a plain HTTP request for the authority of an HTTPS issuer is taken to
  come through a proxy that ended TLS, and gets the issuer's endpoints. A
  direct plain request for that authority looks the same and gets them
  too. `Forwarded` and `X-Forwarded-*` headers are ignored, as anyone can
  send them.

`dynamic` is not the default because it trusts the `Host` header. A reverse
proxy in front of idefix must pass on the issuer's authority, port
included: with issuer `https://app.example:8443`, the `Host` must be
`app.example:8443`, or idefix takes the request for an internal one and
the apps behind the proxy get internal URLs. nginx sends its upstream's
name unless told otherwise, `$host` drops the port, and `$http_host` is
whatever the client sent, whichever `server` block took the request. So
set the `Host` to the issuer's authority, fixed:
`proxy_set_header Host app.example:8443;`. Like Keycloak's
`hostname-backchannel-dynamic`.

**Caches.** In dynamic mode the server endpoints depend on the `Host`
header, so dynamic discovery is sent with `Cache-Control: no-store`;
discovery with a fixed or no `backchannel_url` is unchanged. Do not put a
cache in front of idefix that ignores this. Fetch discovery for internal
servers only on a route you trust, and let a public proxy reject
authorities it does not serve. A client that caches discovery by issuer
alone must not share that cache between the internal and the public
view: both views have the same issuer, and no HTTP header can fix that.

With Compose, the browser uses `localhost` and the app's container
`http://idefix:8080` (a fragment, with your app in place of `your-app`):

```yaml
services:
  idefix:
    image: ghcr.io/codicus-labs/idefix:1
    ports: ["8080:8080"]
    volumes: ["./idefix.yaml:/etc/idefix/config.yaml:ro"]
    environment:
      IDEFIX_ISSUER: http://localhost:8080
      IDEFIX_BACKCHANNEL_URL: dynamic
  app:
    image: your-app
    ports: ["3000:3000"]
    environment:
      # The issuer for the browser, discovery for the server.
      OIDC_ISSUER: http://localhost:8080
      OIDC_DISCOVERY_URL: http://idefix:8080/.well-known/openid-configuration
    depends_on:
      idefix: {condition: service_healthy}
```

Discovery from `http://idefix:8080` lists `http://idefix:8080/token` and
the like; from the host, `curl localhost:8080/.well-known/openid-configuration`
lists `http://localhost:8080/token`.

In a pod or a process manager, where the app proxies the browser to idefix
below its own URL and its server calls idefix directly:

```sh
IDEFIX_ISSUER="$APP_URL/mock-oidc" IDEFIX_LISTEN=127.0.0.1:4398 \
  IDEFIX_BACKCHANNEL_URL=http://127.0.0.1:4398 idefix -config idefix.yaml
```

The app's server then fetches discovery from
`http://127.0.0.1:4398/mock-oidc/.well-known/openid-configuration`.

**Not every client accepts this.** OpenID Connect Discovery 1.0 §4.3
requires the `issuer` in the response to equal the issuer URL that
`/.well-known/openid-configuration` was appended to. Discovery fetched at
the internal address names the public issuer, so strict clients reject it,
for example a plain `oidc.NewProvider` in
[go-oidc](https://github.com/coreos/go-oidc). Lenient ones accept it, but
what they check afterwards depends on the client and its version, so check
yours. better-auth's `genericOAuth` with a `discoveryUrl`, for example,
accepts it. Read from its source, not tested here: in 1.7.29, a discovery
document with `issuer` and `jwks_uri`, as idefix sends, sets up a check of
the ID token's signature and of `iss` against that document's `issuer`,
whose trust comes from the internal URL it was fetched from; 1.6.0 only
decodes the ID token's claims. go-oidc with the relaxed check below does
verify the ID token, as idefix's tests show. For a strict client:

- relax only the discovery check, as go-oidc's
  `oidc.InsecureIssuerURLContext(ctx, publicIssuer)` does;
- configure its endpoints directly instead of discovering them; or
- fetch discovery from the public issuer, routed to idefix by DNS or a
  proxy, with a fixed `backchannel_url`: that satisfies the issuer check,
  and is fully conformant only if the backchannel uses HTTPS too.

**HTTP here is a local mock exception.** OIDC requires HTTPS for the issuer
and the endpoints; clients that enforce it reject `http://` endpoints, and
on a shared network tokens and secrets travel in clear text. Keep the
backchannel on loopback or a private container network, or use TLS for
strict clients.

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

- **Client authentication:** `client_secret_basic` or `client_secret_post`.
  In the `Authorization` header, idefix form-decodes the id and secret as
  RFC 6749 §2.3.1 asks (`%3A` is `:`, `+` is a space), and also takes them
  as sent, so `curl -u` works with a raw secret such as `100%+raw`. The id
  names the client whose id is its decoded form, and only if there is none
  the one with the id as sent: with clients `a b` and `a+b`, the header id
  `a+b` is `a b`, and `a+b` must be sent as `a%2Bb`. A colon in the id has
  to be sent as `%3A`.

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
  Or, for confidential server clients, use `backchannel_url` (see above).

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
