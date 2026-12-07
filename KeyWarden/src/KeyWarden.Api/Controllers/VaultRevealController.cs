using System.Security.Claims;
using KeyWarden.Api.Data;
using KeyWarden.Api.Dtos;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Api.Controllers;

[ApiController]
[Route("api/vault")]
[Authorize(Roles = "User")]
public sealed class VaultRevealController(
    KeyWardenDbContext database,
    IEncryptionService encryptionService,
    IAuditService auditService) : ControllerBase
{
    [HttpGet("{id:int}/reveal")]
    [ProducesResponseType<RevealSecretResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<RevealSecretResponse>> Reveal(int id)
    {
        var secret = await database.Secrets.SingleOrDefaultAsync(candidate => candidate.Id == id);
        if (secret is null)
        {
            return NotFound(new { message = "Secret was not found." });
        }

        if (!int.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return Unauthorized();
        }

        var now = DateTime.UtcNow;
        var hasActiveApproval = await database.AccessRequests.AnyAsync(accessRequest =>
            accessRequest.SecretId == id &&
            accessRequest.RequestedByUserId == userId &&
            accessRequest.Status == Models.AccessRequestStatus.Approved &&
            accessRequest.ExpiresAt > now);
        if (!hasActiveApproval)
        {
            return Forbid();
        }

        // Plaintext is returned only after confirming the user's current approval window.
        var value = encryptionService.Decrypt(secret.EncryptedValue, secret.Nonce, secret.Tag);
        await auditService.LogAsync(
            userId,
            "SECRET_REVEALED",
            $"secretId={secret.Id}",
            HttpContext.RequestAborted);
        return Ok(new RevealSecretResponse(secret.Id, secret.Name, value));
    }
}
