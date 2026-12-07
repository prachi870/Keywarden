# KeyWarden

KeyWarden is a .NET 8 privileged-access API for encrypted credential storage, time-limited access approvals, and tamper-evident audit logging.

## Architecture

```mermaid
flowchart LR
    Client --> API[ASP.NET Core API]
    API --> SQL[(SQL Server)]
    API --> AES[AES-256-GCM vault]
    API --> HMAC[HMAC audit chain]
    Worker[Expiry Worker] --> SQL
    Worker --> HMAC
```

The API authenticates users with short-lived JWTs. Admins manage the vault; Users request access; Admins or Approvers decide requests. The Worker expires approvals on a schedule.

## Run locally

Requirements: .NET 8 SDK, SQL Server, and `dotnet-ef` 8.x. The API project already has a user-secrets store configured. From the repository root, generate keys into that store without saving them in source:

```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$jwt = New-Object byte[] 32; $rng.GetBytes($jwt); dotnet user-secrets set "Jwt:Key" ([Convert]::ToBase64String($jwt)) --project .\src\KeyWarden.Api\KeyWarden.Api.csproj
$aes = New-Object byte[] 32; $rng.GetBytes($aes); dotnet user-secrets set "Vault:AesKey" ([Convert]::ToBase64String($aes)) --project .\src\KeyWarden.Api\KeyWarden.Api.csproj
$hmac = New-Object byte[] 32; $rng.GetBytes($hmac); dotnet user-secrets set "Audit:HmacKey" ([Convert]::ToBase64String($hmac)) --project .\src\KeyWarden.Api\KeyWarden.Api.csproj
dotnet ef database update --project .\src\KeyWarden.Api\KeyWarden.Api.csproj --startup-project .\src\KeyWarden.Api\KeyWarden.Api.csproj
dotnet run --project .\src\KeyWarden.Api\KeyWarden.Api.csproj
```

The API uses `ConnectionStrings:Default` from `appsettings.json` for local SQL Server. Open Swagger at `http://localhost:5173/swagger`. Run the expiry worker separately with `dotnet run --project .\src\KeyWarden.Worker\KeyWarden.Worker.csproj`.

## Run with Docker Compose

Set the SQL password and three independent base64 keys in the shell. For example, generate random key material with PowerShell (keep these environment variables private):

```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32; $rng.GetBytes($bytes); $env:JWT_KEY = [Convert]::ToBase64String($bytes)
$bytes = New-Object byte[] 32; $rng.GetBytes($bytes); $env:VAULT_AES_KEY = [Convert]::ToBase64String($bytes)
$bytes = New-Object byte[] 32; $rng.GetBytes($bytes); $env:AUDIT_HMAC_KEY = [Convert]::ToBase64String($bytes)
$bytes = New-Object byte[] 32; $rng.GetBytes($bytes); $env:MSSQL_SA_PASSWORD = "Kw!" + [Convert]::ToBase64String($bytes) + "9a"
$env:Jwt__Key = $env:JWT_KEY; $env:Jwt__Issuer = "KeyWarden"; $env:Jwt__Audience = "KeyWarden.Api"; $env:Vault__AesKey = $env:VAULT_AES_KEY; $env:Audit__HmacKey = $env:AUDIT_HMAC_KEY
docker compose up -d sqlserver
$env:ConnectionStrings__Default = "Server=localhost,1433;Database=KeyWarden;User Id=sa;Password=$env:MSSQL_SA_PASSWORD;TrustServerCertificate=True"
dotnet ef database update --project .\src\KeyWarden.Api\KeyWarden.Api.csproj --startup-project .\src\KeyWarden.Api\KeyWarden.Api.csproj
docker compose up --build -d
```

The API is available at `http://localhost:8080`. Compose passes secrets through environment variables; never commit them or a populated `.env` file. The API and Worker containers run as the non-root `app` user.

## Endpoints and roles

| Method | Endpoint | Required role |
|---|---|---|
| POST | `/api/auth/register` | Anonymous |
| POST | `/api/auth/login` | Anonymous |
| GET | `/api/auth/me` | Authenticated |
| GET | `/api/auth/admin-only` | Admin |
| POST | `/api/admin/users/{id}/role` | Admin |
| POST | `/api/vault` | Admin |
| GET | `/api/vault` | Admin |
| PUT | `/api/vault/{id}` | Admin |
| DELETE | `/api/vault/{id}` | Admin |
| POST | `/api/requests` | User |
| GET | `/api/requests/mine` | User |
| GET | `/api/requests/pending` | Approver or Admin |
| POST | `/api/requests/{id}/approve` | Approver or Admin; cannot approve own request |
| POST | `/api/requests/{id}/deny` | Approver or Admin; cannot deny own request |
| GET | `/api/vault/{id}/reveal` | User with an approved, unexpired request |
| GET | `/api/audit` | Admin |
| GET | `/api/audit/verify` | Admin |

**Endpoint count: 17.** Public registration always assigns the `User` role. Secret values are only returned through an approved reveal.

## Threat model

| Threat | Attacker | Defense in this project |
|---|---|---|
| Stolen database | Database thief | AES-GCM encrypts vault values; BCrypt stores password hashes |
| Brute-force login | Remote attacker | Five-failure account lockout and fixed-window login rate limit |
| Token theft | Malware or an insider | JWTs expire after 30 minutes; role changes invalidate stale role claims |
| Insider audit tampering | Privileged database user | HMAC-linked audit rows and an Admin-only chain verification endpoint |
| Privilege escalation | Malicious user | Registration ignores client roles; approval requires separation of duties |
| Replay or over-long access | Formerly approved user | Time-boxed approvals, expiry checks on reveal, and the expiry Worker |

## Limitations and future work

- Production key storage should move to a managed key vault such as Azure Key Vault; key rotation is not implemented.
- Refresh tokens, MFA, and richer operational alerting are not implemented.
- The audit chain detects modification but does not prevent a database administrator from deleting the entire chain or restoring an older database backup.
- Deployment migrations are applied explicitly; coordinate migrations before starting production traffic.
- Docker Compose is a single-host demonstration setup, not a high-availability deployment.

## Tests

The xUnit suite targets authorization metadata, registration password hashing, access-request decisions and reveal windows, AES-GCM behavior, audit-chain verification, and the five-failure lockout threshold.

**Test count: 20.** Run it from the repository root with `dotnet test KeyWarden.sln`.
