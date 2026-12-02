# Descope Third-Party Migration Tool
This repository includes a Python utility for migrating from a third-party service to Descope.

This currently tool supports the following third-party services:
- Auth0
- AWS Cognito
- Firebase
- Ping
- Frontegg
  

>Migrations can differ wildly depending on the specific identity implementation and provider. However, this tool serves as a template that you can edit if it doesn't fully meet your needs.

## Setup 💿

1. Clone the Repo:

```
git clone git@github.com:descope/descope-migration.git
```

2. Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and the dependencies:

```
uv sync
```

3. Follow the guide for your specific third-party 
    - [Auth0](https://docs.descope.com/migrate/auth0)
    - [AWS Cognito](https://docs.descope.com/migrate/cognito)
    - [Firebase](https://docs.descope.com/migrate/firebase)
    - [Ping](https://docs.descope.com/migrate/ping)
    - If you're using a Custom data store please follow this guide instead [Custom Data Store](https://docs.descope.com/migrate/custom)

## Running the Migration Script 🚀

The tool will handle migrations differently for each third-party service. However, there are some general commands that remain consistent across all third parties.

### Third-Party Providers

To pick the the Third-Party service to migrate from you must pass the `provider` flag

The following are supported:
- `auth0` for Auth0 by Okta
- `cognito` for AWS Cognito
- `firebase` for Firebase
- `ping` for Ping
- `frontegg` for Frontegg

Use:
```
uv run src/main.py auth0
```

#### Guides for each provider 

Pick the third-party you are migrating from and follow the corrosponding guide
- [Auth0](https://docs.descope.com/migrate/auth0)
- [AWS Cognito](https://docs.descope.com/migrate/cognito)
- [Firebase](https://docs.descope.com/migrate/firebase)
- [Ping](https://docs.descope.com/migrate/ping)
- Frontegg (see .env.example for required credentials). Set `FRONTEGG_REGION` to `eu` (default), `us`, `ca` or `au` to match your Frontegg API gateway, or `FRONTEGG_API_URL` to override it. Frontegg does not export password hashes, so users are migrated without passwords. Role keys (what Frontegg puts in tokens) become Descope role names.

### Dry Run vs Live Run

If you want to see what users and other information will be migrated before actually migrating you can dry run the migration for all thrid-parties. Live run will actually perform the migration

#### Dry Run 

The `--dry-run` flag can be used by all third-parties:

```
uv run src/main.py provider --dry-run
```

#### Live Run 

To live run exclude the `--dry-run` flag:

```
uv run src/main.py provider 
```
### SSO Migration

The `--with-sso-migration` flag migrates SAML and OIDC SSO settings for each tenant in addition to users, roles, and permissions.

Supported for: `auth0`, `frontegg`

#### Auth0

Before running, set the following variables in your `.env` file:

| Variable | Description |
|---|---|
| `AUTH0_SAML_SP_ACS_URL` | Your Descope SP ACS (Assertion Consumer Service) URL |
| `AUTH0_SAML_SP_ENTITY_ID` | Your Descope SP Entity ID |

For SSO-enabled organizations, users are automatically created with a `{nameid}-{tenantid}` login ID so Descope can match the SAML NameID to the correct user at login.

Use:
```
uv run src/main.py auth0 --with-sso-migration
```

Can be combined with `--dry-run`:
```
uv run src/main.py auth0 --dry-run --with-sso-migration
```

#### Frontegg

Before running, set the following variables in your `.env` file:

| Variable | Description |
|---|---|
| `FRONTEGG_SAML_SP_ACS_URL` | Your Descope SP ACS (Assertion Consumer Service) URL |
| `FRONTEGG_SAML_SP_ENTITY_ID` | Your Descope SP Entity ID |

Frontegg does not store the IdP entity ID, so the tool derives it from the SSO endpoint URL for known providers (Okta, Azure AD, JumpCloud). For other providers it is left empty and must be filled in on the tenant's SSO settings in the Descope console.

For OIDC, Frontegg stores only the authorization endpoint. The tool looks up the IdP's `/.well-known/openid-configuration` to fill in the issuer, token, userinfo and JWKS URLs. When no discovery document is found, it logs a warning and those fields must be completed in the console.

Use:
```
uv run src/main.py frontegg --with-sso-migration
```

Can be combined with `--dry-run`:
```
uv run src/main.py frontegg --dry-run --with-sso-migration
```

### Verbose

You can add the `-v` or `--verbose` flag to any dry run or live run by any provider to get more information on which users or objects are being migrated.
Exclude the flag to get a more compact printout.

Use:
```
Dry Run Verbose: uv run src/main.py provider --dry-run -v
Live Run Verbose: uv run src/main.py provider -v
```

## Development 🛠️

```
uv run ruff check
uv run ruff format
uv run python -m unittest discover -s tests
```

Releases are managed by [release-please](https://github.com/googleapis/release-please) from [Conventional Commits](https://www.conventionalcommits.org/).

## Issue Reporting ⚠️

For any issues or suggestions, feel free to open an issue in the GitHub repository.

## License 📜

This project is licensed under the MIT License - see the LICENSE file for details.


