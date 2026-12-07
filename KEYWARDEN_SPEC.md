# KeyWarden – Privileged Access Manager (Build Spec for Cursor)

You are building **KeyWarden**, a mini Privileged Access Management (PAM) system in **ASP.NET Core Web API (.NET 8)**. Admins store sensitive credentials in an encrypted vault. Users request time-limited access; an Approver grants or denies. Every action is logged in a tamper-evident audit log.

The developer is a fresher who must **explain every part in an interview**. So:
- Keep code simple and readable. No unnecessary abstractions.
- Add a short comment above every non-trivial block explaining **why**, not what.
- Work **phase by phase**. After each phase: build, run, and tell me exactly how to test it. Do not jump ahead.

---

## Stack

- C#, ASP.NET Core Web API (controllers, not minimal APIs), .NET 8
- Entity Framework Core + SQL Server (LocalDB: `Server=(localdb)\MSSQLLocalDB;Database=KeyWarden;Trusted_Connection=True;TrustServerCertificate=True`)
- JWT Bearer auth, BCrypt password hashing (`BCrypt.Net-Next`)
- AES-256-GCM for secret encryption (`System.Security.Cryptography.AesGcm`)
- Swagger (Swashbuckle) with a Bearer "Authorize" button
- xUnit for tests, Docker for deployment
- A .NET Worker Service for auto-revoking expired access (Phase 5)

## Solution layout

```
KeyWarden/
  KeyWarden.sln
  src/KeyWarden.Api/          (Controllers, Models, Data, Services, DTOs)
  src/KeyWarden.Worker/       (Phase 5)
  tests/KeyWarden.Tests/      (xUnit)
  Dockerfile
  README.md
```

(If a `KeyWarden.Api` project already exists with Auth done, keep it and only add what is missing.)

## Global security rules (apply to every phase)

1. **No secrets in code or git.** JWT key, AES key, HMAC key come from `dotnet user-secrets` (dev) or environment variables (prod). Add `.gitignore` for `bin/`, `obj/`, `appsettings.*.local.json`.
2. Public registration **always** creates role `User`. Admin is seeded in dev only. Never accept a role from the register request body.
3. Login failure returns the **same message** for unknown user and wrong password (no user enumeration).
4. JWT: HS256, 30 min expiry, `ValidateIssuer/Audience/Lifetime/IssuerSigningKey = true`, `ClockSkew = 0`.
5. Secrets are **never returned in plain text** from list endpoints. Plain text is returned only through the approved-access endpoint, and that view is audit-logged.
6. Never log passwords, tokens, or decrypted secrets.
7. Use DTOs for requests/responses. Never expose EF entities directly.
8. Validate all inputs. Return proper status codes (400, 401, 403, 404, 409).

---

## Phase 1 – Auth + RBAC (must work first)

Entities: `User { Id, Username (unique), PasswordHash, Role, FailedLoginCount, LockoutUntil }`.

Endpoints:
- `POST /api/auth/register` → creates `User` role, BCrypt hash, min password length 8
- `POST /api/auth/login` → returns JWT with claims `sub`, `name`, `role`
- `GET /api/auth/me` → `[Authorize]`
- `GET /api/auth/admin-only` → `[Authorize(Roles="Admin")]`
- `POST /api/admin/users/{id}/role` → Admin only, changes role to `Admin | Approver | User`

Seed one dev Admin: `admin` / `Admin@12345` (dev only, print a warning to change it).

**Acceptance test:** normal user calling `/admin-only` gets **403**; admin gets **200**; no token gets **401**.

## Phase 2 – Encrypted Vault CRUD

Entity: `Secret { Id, Name, Description, EncryptedValue (byte[]), Nonce (byte[]), Tag (byte[]), CreatedByUserId, CreatedAt }`.

Encryption service `IEncryptionService`:
- AES-256-GCM, key (32 bytes, base64) loaded from config `Vault:AesKey`
- Fresh random 12-byte nonce **per encryption**, store nonce + tag with ciphertext
- `Encrypt(string plain)` and `Decrypt(...)`
- Comment clearly: *passwords are hashed (one-way, to verify), secrets are encrypted (two-way, because we must read them back)*

Endpoints (**Admin only**):
- `POST /api/vault` → create secret (encrypts before saving)
- `GET /api/vault` → list **metadata only** (Id, Name, Description, CreatedAt), no value
- `PUT /api/vault/{id}` → update
- `DELETE /api/vault/{id}`

**Acceptance test:** open the DB table directly; `EncryptedValue` must be unreadable binary. Creating twice with the same value must give different ciphertext (random nonce).

## Phase 3 – Access Requests + Approval

Entity: `AccessRequest { Id, SecretId, RequestedByUserId, Reason, DurationMinutes, Status (Pending|Approved|Denied|Expired|Revoked), ApprovedByUserId, ApprovedAt, ExpiresAt, DecisionNote }`.

Endpoints:
- `POST /api/requests` → `User` requests access to a secret (reason required, duration max 60 min)
- `GET /api/requests/mine` → user's own requests
- `GET /api/requests/pending` → `Approver`/`Admin`
- `POST /api/requests/{id}/approve` → `Approver`/`Admin`; sets `ExpiresAt = now + duration`
- `POST /api/requests/{id}/deny` → `Approver`/`Admin`
- `GET /api/vault/{id}/reveal` → `User` only if they have an **Approved, non-expired** request for that secret; returns decrypted value; writes an audit entry

Rules:
- **A user cannot approve their own request** (separation of duties).
- Cannot approve a request that is not `Pending`.
- Reveal after `ExpiresAt` → 403.

## Phase 4 – HMAC-chained Audit Log (key differentiator)

Entity: `AuditLog { Id, Timestamp, UserId, Action, Details, PreviousHash, Hash }`.

- Hash = `HMACSHA256(key = Audit:HmacKey, data = Id|Timestamp|UserId|Action|Details|PreviousHash)`, hex encoded.
- Each entry stores the previous entry's hash (hash chain). The first entry uses a fixed genesis value.
- Service `IAuditService.LogAsync(userId, action, details)` is called for: register, login success, login failure, lockout, secret create/update/delete, request created, approved, denied, reveal, revoke.
- Appending must be safe under concurrency (use a lock or serializable transaction so the chain does not fork).
- Endpoint `GET /api/audit` → Admin only, paged.
- Endpoint `GET /api/audit/verify` → Admin only; recomputes the entire chain and returns `{ valid: true }` or `{ valid: false, brokenAtId: N }`.
- The app must have **no update/delete code path** for audit rows.

**Acceptance test:** manually edit one row in SQL Server, call `/audit/verify`, it must report the broken ID.

## Phase 5 – Worker Service + Hardening

- `KeyWarden.Worker` (.NET Worker Service) runs every minute, marks `Approved` requests with `ExpiresAt < now` as `Expired`, and writes an audit entry (`ACCESS_EXPIRED`). Share the DbContext/models via a shared class library or project reference.
- **Account lockout:** 5 failed logins → `LockoutUntil = now + 15 min`; locked users get a clear 423/401 response; log the event.
- **Rate limiting:** built-in `AddRateLimiter` fixed-window policy on `/api/auth/login` (e.g. 10 requests/min per IP).
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`), HTTPS redirection.
- **Optional twist (only if time):** "break-glass" emergency access, 15-minute access without approver, but mandatory reason, high-severity audit entry.

## Phase 6 – Tests, Docker, README

**xUnit tests (aim for 12+), focus on authorization rules and crypto:**
- Password is hashed, not stored plain
- Encrypt → Decrypt returns the original; same plaintext gives different ciphertext
- Tampered ciphertext fails to decrypt
- User cannot approve own request
- Cannot reveal without approval; cannot reveal after expiry
- Only Admin can create secrets (controller attribute / policy test)
- Audit chain verifies when intact and fails when a row is modified
- Lockout triggers after 5 failures

Use EF Core InMemory or SQLite in-memory for tests.

**Dockerfile:** multi-stage build (sdk → aspnet runtime), non-root user, config via environment variables. Provide a `docker-compose.yml` with SQL Server container if simple.

**README.md must contain:**
1. What it is + architecture diagram (simple ASCII/Mermaid)
2. How to run (user-secrets setup, `dotnet ef database update`, `dotnet run`)
3. Endpoint table with roles
4. **Threat model** table: Threat | Attacker | Defense in this project  
   (stolen DB → AES-GCM encrypted secrets and BCrypt hashes; brute force → lockout + rate limit; token theft → short expiry; insider tampering with logs → HMAC chain + verify endpoint; privilege escalation → role never taken from client, separation of duties; replay/over-long access → time-boxed approvals + worker)
5. Limitations / future work (key in Azure Key Vault, refresh tokens, MFA)
6. Number of endpoints and tests

---

## How to work

1. Start at **Phase 1**. Check what already exists in the repo and do not rewrite working code.
2. After each phase, output: files created/changed, the single-line command to run (and which directory), and a short test checklist using Swagger.
3. Commit after each phase with a clear message (`feat: phase 2 encrypted vault`).
4. If something is ambiguous, pick the simplest secure option and note it in a comment.
5. At the end, list **10 interview questions** the developer should be able to answer about this codebase.
