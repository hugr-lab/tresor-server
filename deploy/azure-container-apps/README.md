# tresor-server on Azure Container Apps

`main.bicep` deploys tresor-server with several replicas, and no password or secret of the service's own.

What it creates in a resource group:

- **A user-assigned managed identity.** Everything the service reaches, it reaches as this identity.
- **A Key Vault** on the RBAC permission model, with purge protection. It holds:
  - the KEK, an RSA-3072 key `tresor-kek`. The identity has a custom role on that key only: get, wrap,
    unwrap and sign. Sign makes the root that authenticates data keys (spec 003); no built-in role gives
    exactly these four;
  - the secrets that references (`ref+azkv://`) may read. The identity is *Key Vault Secrets User* on the vault.
- **The database**, Entra authentication only, with the identity as its administrator:
  - `database=postgres`: Azure Database for PostgreSQL Flexible Server, Burstable B1ms;
  - `database=sqlserver`: Azure SQL, a Basic database (the smallest; pick a larger sku for production). Not
    serverless: the service's readiness checks and its purge of expired grants reach the database every
    minute, so a serverless one would never pause - and bill vCores all the time.
- **A Container Apps environment** with a Log Analytics workspace, and the app:
  - built-in ingress with TLS (`tls.offload`: TLS ends at the ingress). The container's port is reachable
    only through the ingress: `tls.offload` must never be set where the port is exposed directly;
  - two replicas or more;
  - liveness `/healthz` and readiness `/readyz` (probed every 10 s, unready after 3 failures; the service runs its
    checks every 30 s).

The configuration is all environment variables (`TRESOR_*`). Nothing is mounted.

Deploying it needs *Owner* or *User Access Administrator* on the resource group: it creates a custom role
(`roleDefinitions/write`) and assigns roles. The custom role outlives the resource group; delete it by hand
(`az role definition delete --name "tresor KEK user (…)"`) when you are done.

## Deploy

```bash
az group create -n tresor -l westeurope
az deployment group create -g tresor -f main.bicep \
  -p database=postgres \
  -p issuers="[{issuer: 'https://login.microsoftonline.com/<tenant>/v2.0', audience: '<api client id>', client_id: '<public client>', human_flows: [authorization_code, device_code], service_flows: [client_credentials], roles_claim: roles, service: {claim: idtyp, equals: app}}]" \
  -p admins="[role:secrets_admin]"
```

The outputs are the service's URL (`https://…azurecontainerapps.io`), the vault's name, the identity's client
id, and the database's DSN (`dsn`, no password in it). DuckDB then attaches it:

```sql
ATTACH 'tresor:<url without https://>' AS corp;
```

What the issuers take is tresor's [Entra ID](https://github.com/hugr-lab/tresor/blob/main/website/docs/entra.md)
guide: the app registration, its audience, the roles.

Parameters:

| Parameter | Default | |
| --- | --- | --- |
| `database` | `postgres` | `postgres` or `sqlserver` |
| `issuers` | - | `TRESOR_ISSUERS`: the identity providers (YAML) |
| `admins` | - | `TRESOR_POLICY__ADMINS`: who manages secrets (YAML list of principals) |
| `actors` | `[]` | `TRESOR_POLICY__ACTORS`: the servers that act for users (delegation grants) |
| `materialAllow` | this vault, names `duckdb-*` | `TRESOR_MATERIAL__AZKV__ALLOW`: where references may read |
| `image` | `ghcr.io/hugr-lab/tresor-server:v0.11.1` | a release tag; its digest pinned in production |
| `minReplicas`, `maxReplicas` | 2, 3 | |

## For production

The recipe is small on purpose. Tighten it:

- **Network.** The database and the vault take connections from Azure services (`AllowAzureServices`).
  Put the environment in a VNet, and reach the database and the vault through private endpoints.
- **The database's administrator.** The identity is the server's Entra administrator, so no database user needs
  making by hand. A tighter setup:
  1. an administrator of your own;
  2. a role for the identity that owns only the `tresor` database. On PostgreSQL:
     `SELECT * FROM pgaadauth_create_principal('<identity name>', false, false);` then
     `ALTER DATABASE tresor OWNER TO "<identity name>"` (the owner may create in `public`, which the migrations
     need). On Azure SQL:
     `CREATE USER [<identity name>] FROM EXTERNAL PROVIDER; ALTER ROLE db_owner ADD MEMBER [<identity name>];`
- **References to other vaults.** For each vault in `materialAllow`, give the identity *Key Vault Secrets
  User* on the vault, or on the secrets it may read.
- **The KEK.** Rotate it in the vault (a rotation policy), then run `tresor-server rewrap` (a Container Apps
  job with the same image and settings) so the old versions can be retired.
- **The image.** A release tag, never a `sha-*` test build.
- **Minted secrets** (`token_exchange`) need the service's own client at the IdP. Its secret goes in as a
  Container Apps secret, referenced by the environment variable the issuer's `exchange.client_secret_env` names.
