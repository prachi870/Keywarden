using System.Security.Claims;
using KeyWarden.Api.Data;
using KeyWarden.Api.Dtos;
using KeyWarden.Api.Models;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Api.Controllers;

[ApiController]
[Route("api/vault")]
[Authorize(Roles = "Admin")]
public sealed class VaultController(
    KeyWardenDbContext database,
    IEncryptionService encryptionService,
    IAuditService auditService) : ControllerBase
{
    [HttpPost]
    [ProducesResponseType<SecretMetadataResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<SecretMetadataResponse>> Create(SaveSecretRequest request)
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return Unauthorized();
        }

        var encrypted = encryptionService.Encrypt(request.Value);
        var secret = new Secret
        {
            Name = request.Name.Trim(),
            Description = request.Description,
            EncryptedValue = encrypted.Ciphertext,
            Nonce = encrypted.Nonce,
            Tag = encrypted.Tag,
            CreatedByUserId = userId,
            CreatedAt = DateTime.UtcNow
        };
        database.Secrets.Add(secret);
        await database.SaveChangesAsync();
        await auditService.LogAsync(userId, "SECRET_CREATED", $"secretId={secret.Id}", HttpContext.RequestAborted);

        return StatusCode(StatusCodes.Status201Created, ToMetadata(secret));
    }

    [HttpGet]
    [ProducesResponseType<IEnumerable<SecretMetadataResponse>>(StatusCodes.Status200OK)]
    public async Task<ActionResult<IEnumerable<SecretMetadataResponse>>> List()
    {
        var secrets = await database.Secrets
            .OrderBy(secret => secret.Id)
            .Select(secret => new SecretMetadataResponse(
                secret.Id,
                secret.Name,
                secret.Description,
                secret.CreatedAt))
            .ToListAsync();

        return Ok(secrets);
    }

    [HttpPut("{id:int}")]
    [ProducesResponseType<SecretMetadataResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<SecretMetadataResponse>> Update(int id, SaveSecretRequest request)
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return Unauthorized();
        }

        var secret = await database.Secrets.SingleOrDefaultAsync(candidate => candidate.Id == id);
        if (secret is null)
        {
            return NotFound(new { message = "Secret was not found." });
        }

        var encrypted = encryptionService.Encrypt(request.Value);
        secret.Name = request.Name.Trim();
        secret.Description = request.Description;
        secret.EncryptedValue = encrypted.Ciphertext;
        secret.Nonce = encrypted.Nonce;
        secret.Tag = encrypted.Tag;
        await database.SaveChangesAsync();
        await auditService.LogAsync(userId, "SECRET_UPDATED", $"secretId={secret.Id}", HttpContext.RequestAborted);

        return Ok(ToMetadata(secret));
    }

    [HttpDelete("{id:int}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Delete(int id)
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return Unauthorized();
        }

        var secret = await database.Secrets.SingleOrDefaultAsync(candidate => candidate.Id == id);
        if (secret is null)
        {
            return NotFound(new { message = "Secret was not found." });
        }

        database.Secrets.Remove(secret);
        await database.SaveChangesAsync();
        await auditService.LogAsync(userId, "SECRET_DELETED", $"secretId={secret.Id}", HttpContext.RequestAborted);
        return NoContent();
    }

    private static SecretMetadataResponse ToMetadata(Secret secret) =>
        new(secret.Id, secret.Name, secret.Description, secret.CreatedAt);
}
