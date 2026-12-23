# gloauth: an LDAP server with a light OpenID Connect provider

gloauth is a secure, easy-to-use LDAP server with configurable backends, and an OpenID Connect provider that signs users in to applications against the same accounts. It began as a fork of [GLAuth](https://github.com/glauth/glauth), and is developed as its own software.

* Centrally manage accounts across your infrastructure
* Centrally manage SSH keys, Linux accounts, and passwords for cloud servers.
* Lightweight alternative to OpenLDAP and Active Directory for development, or a homelab.
* Store your user directory in a file, local or in S3; SQL database; or proxy to existing LDAP servers.
* Two Factor Authentication (transparent to applications)
* Multiple backends can be chained to inject features

Use it to centralize account management across your Linux servers, your OSX machines, and your support applications (Jenkins, Apache/Nginx, Graylog2, and many more!).

### How it differs from GLAuth
gloauth is developed as its own software rather than to contribute back to GLAuth. It differs in that:

- Every backend is compiled into one binary, with no cgo: `config`, `ldap`, `owncloud`, `sqlite`, `mysql`, `postgres` and `unix`. `unix` serves the host's `passwd`, `shadow` and `group` and checks passwords against `shadow` itself. It can publish users' email addresses as `mail`, from a GECOS field (`mailGecosField = 5` reads `useradd -c "Full Name,,,,someone@example.com"`) or a template (`mailTemplate = "{uid}@example.com"`); see `docker-default.cfg`. Accounts below uid 1000, root among them, are hidden unless `minUIDNumber` or `exposeGroups` says otherwise. The `pam` backend needs cgo, so it's only built with `GO_BUILD_TAGS=pam`.
- It is built with [mage](https://magefile.org): `go run mage.go binary` builds `./gloauth`, and `go run mage.go -l` lists the other targets (`test`, `lint`, `style`, `releaseAll`, …). The container image is `ghcr.io/wrouesnel/gloauth`.
- Releases are tagged `v<semver>`, from `v3.0.0`. Before it was renamed, this fork's releases were `wrouesnel-v2.x`.
- It is also an OpenID Connect provider, so applications that don't speak LDAP can sign users in against the same accounts. See below.
- The `ldap` backend, which forwards binds and searches to another directory (as Active Directory), can add attributes of a site's own to the entries it forwards, through augmenters (`v3/pkg/augment`) a backend names in `augment = [...]`. The directory still decides who exists and who may bind. None are built in yet.
- TLS certificates and keys read from files (`[ldap]` StartTLS, `[ldaps]`, `[api]` and `[oidc]`) are reloaded when they change, within ten seconds, so renewing a certificate doesn't need a restart. If the new files don't make a valid pair yet, as halfway through a renewal, the previous certificate stays in use until they do. Certificates given inline in the config are only read at start.

### Upgrading from glauth

gloauth 3.0.0 is the release that renamed this fork from glauth. What changed:

- The binary is `gloauth`, the container image `ghcr.io/wrouesnel/gloauth` and its entrypoint `/bin/gloauth`. The Go module is `github.com/wrouesnel/gloauth/v3`.
- OIDC applications without a secret must use PKCE (S256). Give one that can't a secret on the admin page, or use `clientSecrets = "derived"`.
- The `unix` and `pam` backends hide accounts below uid 1000, root among them, unless `minUIDNumber` is set; `minUIDNumber = -1` serves every account, as before.

What still works as before, so a deployment only needs the new binary:

- Config files are unchanged, including the container's default `/config/glauth.crt` and `/config/glauth.key`, and the image still has `/bin/glauth`, as a link to `/bin/gloauth`.
- Browsers signed in to the OIDC provider stay signed in: the old `glauth_session` cookie is still read, and is replaced when the user next signs in.
- OIDC signing keys and `derived` client secrets stay the same.
- The `pam` backend uses the `gloauth` PAM service, or `glauth` when only that one is set up.
- Logs sent to syslog are still tagged `glauth`, so log filters and fail2ban rules keep matching.
- Prometheus metric names are unchanged.

### OpenID Connect

gloauth can sign users in to applications with OpenID Connect, checking passwords against its own LDAP server. It is meant for a domain you control, served at `https://auth.<domain>`.

Applications under the domain don't need registering. To connect one, give it:

- **Issuer:** `https://auth.example.com`. The application finds every endpoint from there.
- **Client ID:** the application's own host name, such as `grafana.example.com`. Tokens are only ever sent back to that host, over HTTPS, on any path or port.
- **Client secret:** anything, unless `clientSecrets = "derived"` (see below).
- **PKCE:** on, with S256. An application without a secret, configured or derived, must use it, so that a code that leaks can't be redeemed by whoever finds it. One that can't do PKCE needs a secret: set up on the admin page, or with `clientSecrets = "derived"`.
- **Scopes:** `openid profile email groups`. Add `offline_access` if the application wants refresh tokens (see [Long-lived sign-ins](#long-lived-sign-ins)).

Tokens and userinfo carry `sub` and `preferred_username` (the user name), `name`, `given_name`, `family_name`, `email` (marked verified) and `groups`, which lists the user's group names. Most applications can map an admin role from `groups`.

Signing in to one application signs the browser in to all of them for `sessionLifetime` (12 hours by default). `https://auth.<domain>/logout` signs it out.

```toml
[oidc]
  enabled = true
  domain = "example.com"           # issuer https://auth.example.com; apps on *.example.com are trusted
  listen = "0.0.0.0:8080"          # plain HTTP, for a reverse proxy that terminates TLS
  stateDir = "/var/lib/gloauth"     # keeps the signing keys across restarts
  # trustedDomains = ["lab.example.org"]
  # adminGroups = ["admins"]       # may manage the provider at https://auth.example.com/admin
  # clientSecrets = "derived"      # apps must use the secret from: gloauth -c <config> --oidc-secret <client-id>
  # lookupBindDN = "cn=oidc-lookup,ou=svcaccts,dc=example,dc=com"  # checks users on refresh
  # lookupPasswordFile = "/config/oidc-lookup-password"
  # offlineIdle = "720h"           # offline_access sign-ins end after 30 days unused
  # offlineLifetime = "0s"         # and at most this long after signing in (0: no limit)
  [oidc.branding]
    name = "Example"               # shown on the sign-in page
    # logo = "/config/logo.svg"
    # css = "/config/auth.css"     # loaded after the built-in stylesheet
    # templates = "/config/templates"  # replaces layout.html, login.html or message.html (see v3/pkg/idp/ui)

# Applications outside the trusted domains, or with rules of their own:
[[oidc.clients]]
  id = "grafana.example.com"
  groups = ["admins"]              # only these groups may sign in
  # secret = "..."                 # require this secret
  # redirectURIs = ["https://grafana.example.com/login/generic_oauth"]  # ** matches any path
```

The provider binds to LDAP as the user who is signing in and reads their own entry, so it needs no service account, except to check users when applications refresh their tokens (see below). By default it uses the same process's LDAP listener. To run it separately, for example without access to `/etc/shadow`, give a second gloauth a config with only an `[oidc]` section, `[ldaps] enabled = false`, and `ldap = "ldap://ldap-host:3893"` and `baseDN` set. See `v3/sample-oidc.cfg`.

Against Active Directory, or a gloauth whose `ldap` backend forwards to it, users bind by their UPN, and their entries are found by `sAMAccountName`: set `bindFormat = "{username}@example.com"` and `userFilter = "(&(objectClass=user)(sAMAccountName={username}))"` in `[oidc]`. AD refuses the bind of a disabled or locked-out account, so the provider signs them in no more than AD would.

#### Long-lived sign-ins

An application that asks for `offline_access` gets a refresh token, which it uses to get new tokens without the user. Each refresh token works once: the reply carries the next one. If an application never gets that reply, it can use the same token once more within 30 seconds. A used token turning up at any other time means someone else has it, so the sign-in ends and the user has to sign in again.

Give the provider a lookup account, an LDAP account that can search for users, to check the user again at each refresh:

```toml
[oidc]
  lookupBindDN = "cn=oidc-lookup,ou=svcaccts,dc=example,dc=com"
  lookupPasswordFile = "/config/oidc-lookup-password"   # or lookupPassword = "..."
```

On gloauth's own LDAP server, the account needs the `search` capability (`capabilities = [{action = "search", object = "*"}]`). With one:

- Refreshed tokens and userinfo carry the user's current name, email and groups.
- A user who has been deleted or disabled can't refresh: the application gets `invalid_grant`, and all of that user's sessions and sign-ins end. Disabled means `accountStatus: inactive`, as gloauth's backends publish it, or Active Directory's disabled flag in `userAccountControl`. A temporary lockout, as after too many wrong passwords, doesn't count.
- A user no longer in an application's `groups` can't refresh for that application.
- If the directory can't be reached, the refresh fails with `server_error`, and the refresh token keeps working, so an outage doesn't sign everyone out.
- `offline_access` sign-ins outlast the browser's session. They last until unused for `offlineIdle` (30 days by default), and at most `offlineLifetime` after signing in (no limit by default). Signing out of the browser, or an admin ending that browser's session, leaves them. An admin ending all of a user's sessions ends them too, and admins can end each one from the admin page.

Without a lookup account, refreshed tokens keep what was true at sign-in, and refresh tokens end with the browser's session.

#### Administration

With `adminGroups = ["admins"]` in `[oidc]`, members of those groups can manage the provider at `https://auth.<domain>/admin`. They can:

- see who is signed in, from where, and to which applications, and end a session, or all of a user's sessions. This also revokes the tokens issued through them.
- see applications' offline sign-ins, which outlast the browser's session when there is a lookup account, and end them.
- block an application for an hour, a day, a week or until unblocked, with a reason shown to users. Blocking also revokes its tokens.
- add applications: limit one to some groups, give it a secret (shown once, then stored hashed), or allow callback URLs outside its own host.
- change the name on the sign-in page, the session lifetime and the extra trusted domains.

Revoked tokens stop working for refreshing, userinfo and introspection at once. Access tokens are signed JWTs that last an hour, though, so an API that checks their signature itself, rather than asking the provider, keeps accepting one already handed out until it expires.

The admin pages ask for the password again if it was last given more than 15 minutes ago, so an unattended signed-in browser can't be used to change anything. Giving it renews the browser's session. Set `adminReauthAfter` in `[oidc]` to change the 15 minutes (for example `"1h"`), or to `"never"` to accept any signed-in session.

Sessions and tokens are kept in `<stateDir>/oidc-state.db`, so a restart doesn't sign anyone out. Session cookies and refresh tokens are only stored hashed. Without a `stateDir`, everything is kept in memory and lost on restart.

Changes are saved to `adminFile` (default `<stateDir>/oidc-admin.toml`), which is applied over the `[oidc]` section of the main config. The main config is never rewritten, so it can stay hand-written or managed by tools like Ansible. Hand edits to the admin file are picked up within a minute. Applications set up in the main config are shown, but can only be changed there.

Limitation for now:

- Five wrong passwords for a user name within five minutes block that name for the rest of the five minutes. gloauth's own `limitFailedBinds` counts failures by address, and every sign-in comes from the provider's address, so with OIDC in use, leave it off.

### Contributing
- Format your code with `go run mage.go fmt`, and check it with `go run mage.go style lint test`, before committing.

### Quickstart
This quickstart is a great way to try out gloauth in a non-production environment.  *Be warned that you should take the extra steps to setup SSL (TLS) for production use!*

1. Download a precompiled binary from the [releases](https://github.com/wrouesnel/gloauth/releases) page.
2. Download the [example config file](https://github.com/wrouesnel/gloauth/blob/master/v3/sample-simple.cfg).
3. Start the gloauth server, referencing the path to the desired config file with `-c`.
   - `./gloauth -c sample-simple.cfg`
4. Test with traditional LDAP tools
   - For example: `ldapsearch -LLL -H ldap://localhost:3893 -D cn=serviceuser,ou=svcaccts,dc=glauth,dc=com -w mysecret -x -bdc=glauth,dc=com cn=hackers`

### Documentation

GLAuth's documentation at https://glauth.github.io/ also covers gloauth's LDAP server and backends, apart from the differences above.

<hr>

### Quickstart

Get started in three short [steps](https://glauth.github.io/docs/quickstart.html)

### Usage:
```
gloauth: securely expose your LDAP for external auth, with a light OpenID Connect provider

Usage:
  gloauth [options] -c <file|s3url>
  gloauth -h --help
  gloauth --version

Options:
  -c, --config <file>       Config file.
  -K <aws_key_id>           AWS Key ID.
  -S <aws_secret_key>       AWS Secret Key.
  -r <aws_region>           AWS Region [default: us-east-1].
  --ldap <address>          Listen address for the LDAP server.
  --ldaps <address>         Listen address for the LDAPS server.
  --ldaps-cert <cert-file>  Path to cert file for the LDAPS server.
  --ldaps-key <key-file>    Path to key file for the LDAPS server.
  --check-config            Check configuration file and exit.
  --oidc-secret <client-id> Print the secret an OIDC application must use when
                            oidc.clientSecrets is "derived", and exit.
  -h, --help                Show this screen.
  --version                 Show version.
```

### Configuration:
gloauth can be deployed as a single server using only a local configuration file.  This is great for testing, or for production if you use a tool like Puppet/Chef/Ansible:
```unix
gloauth -c gloauth.cfg
```
Here's a sample config wth hardcoded users and groups:
```toml
[backend]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[users]]
  name = "hackers"
  uidnumber = 5001
  primarygroup = 5501
  passsha256 = "6478579e37aff45f013e14eeb30b3cc56c72ccdc310123bcdf53e0333e3f416a"   # dogood
  sshkeys = [ "ssh-dss AAAAB3..." ]
[[users]]
  name = "uberhackers"
  uidnumber = 5006
  primarygroup = 5501
  passbcrypt = "243261243130244B62463462656F7265504F762E794F324957746D656541326B4B46596275674A79336A476845764B616D65446169784E41384F4432"   # dogood
[[groups]]
  name = "superheros"
  gidnumber = 5501
```

More configuration options are documented [here](https://glauth.github.io/docs/file.html) and in this [sample file](v3/sample-simple.cfg)

### Backends:

For advanced users, gloauth supports pluggable backends.  Currently, it can use a local file, S3 or an existing LDAP infrastructure.  Through the use of optional plugins, you can connect SQL databases, PAM, and other datastores.

```toml
[backend]
  datastore = "ldap"
  servers = [ "ldaps://server1:636", "ldaps://server2:636" ]
```
