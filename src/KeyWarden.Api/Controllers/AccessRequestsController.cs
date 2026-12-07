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
[Route("api/requests")]
public sealed class AccessRequestsController(
    KeyWardenDbContext database,
    IAuditService auditService) : ControllerBase
{
    [HttpPost]
    [Authorize(Roles = "User")]
    [ProducesResponseType<AccessRequestResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<AccessRequestResponse>> Create(CreateAccessRequest request)
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return Unauthorized();
        }

        var secretExists = await database.Secrets.AnyAsync(secret => secret.Id == request.SecretId);
        if (!secretExists)
        {
            return NotFound(new { message = "Secret was not found." });
        }

        var accessRequest = new AccessRequest
        {
            SecretId = request.SecretId,
            RequestedByUserId = userId,
            Reason = request.Reason.Trim(),
            DurationMinutes = request.DurationMinutes,
            Status = AccessRequestStatus.Pending
        };
        database.AccessRequests.Add(accessRequest);
        await database.SaveChangesAsync();
        await auditService.LogAsync(
            userId,
            "ACCESS_REQUEST_CREATED",
            $"requestId={accessRequest.Id};secretId={accessRequest.SecretId};durationMinutes={accessRequest.DurationMinutes}",
            HttpContext.RequestAborted);

        return StatusCode(StatusCodes.Status201Created, ToResponse(accessRequest));
    }

    [HttpGet("mine")]
    [Authorize(Roles = "User")]
    [ProducesResponseType<IEnumerable<AccessRequestResponse>>(StatusCodes.Status200OK)]
    public async Task<ActionResult<IEnumerable<AccessRequestResponse>>> Mine()
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return Unauthorized();
        }

        var requests = await database.AccessRequests
            .Where(accessRequest => accessRequest.RequestedByUserId == userId)
            .OrderByDescending(accessRequest => accessRequest.Id)
            .ToListAsync();

        return Ok(requests.Select(ToResponse));
    }

    [HttpGet("pending")]
    [Authorize(Roles = "Approver,Admin")]
    [ProducesResponseType<IEnumerable<AccessRequestResponse>>(StatusCodes.Status200OK)]
    public async Task<ActionResult<IEnumerable<AccessRequestResponse>>> Pending()
    {
        var requests = await database.AccessRequests
            .Where(accessRequest => accessRequest.Status == AccessRequestStatus.Pending)
            .OrderBy(accessRequest => accessRequest.Id)
            .ToListAsync();

        return Ok(requests.Select(ToResponse));
    }

    [HttpPost("{id:int}/approve")]
    [Authorize(Roles = "Approver,Admin")]
    [ProducesResponseType<AccessRequestResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<ActionResult<AccessRequestResponse>> Approve(
        int id,
        [FromBody] DecisionRequest? decision = null)
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var approverId))
        {
            return Unauthorized();
        }

        var accessRequest = await database.AccessRequests.SingleOrDefaultAsync(candidate => candidate.Id == id);
        if (accessRequest is null)
        {
            return NotFound(new { message = "Access request was not found." });
        }

        if (accessRequest.RequestedByUserId == approverId)
        {
            return Forbid();
        }

        if (accessRequest.Status != AccessRequestStatus.Pending)
        {
            return Conflict(new { message = "Only pending requests can be approved." });
        }

        var now = DateTime.UtcNow;
        accessRequest.Status = AccessRequestStatus.Approved;
        accessRequest.ApprovedByUserId = approverId;
        accessRequest.ApprovedAt = now;
        accessRequest.ExpiresAt = now.AddMinutes(accessRequest.DurationMinutes);
        accessRequest.DecisionNote = NormalizeNote(decision?.Note);
        await database.SaveChangesAsync();
        await auditService.LogAsync(
            approverId,
            "ACCESS_REQUEST_APPROVED",
            $"requestId={accessRequest.Id};secretId={accessRequest.SecretId}",
            HttpContext.RequestAborted);

        return Ok(ToResponse(accessRequest));
    }

    [HttpPost("{id:int}/deny")]
    [Authorize(Roles = "Approver,Admin")]
    [ProducesResponseType<AccessRequestResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<ActionResult<AccessRequestResponse>> Deny(
        int id,
        [FromBody] DecisionRequest? decision = null)
    {
        if (!int.TryParse(User.FindFirstValue("sub"), out var approverId))
        {
            return Unauthorized();
        }

        var accessRequest = await database.AccessRequests.SingleOrDefaultAsync(candidate => candidate.Id == id);
        if (accessRequest is null)
        {
            return NotFound(new { message = "Access request was not found." });
        }

        if (accessRequest.RequestedByUserId == approverId)
        {
            return Forbid();
        }

        if (accessRequest.Status != AccessRequestStatus.Pending)
        {
            return Conflict(new { message = "Only pending requests can be denied." });
        }

        accessRequest.Status = AccessRequestStatus.Denied;
        accessRequest.DecisionNote = NormalizeNote(decision?.Note);
        await database.SaveChangesAsync();
        await auditService.LogAsync(
            approverId,
            "ACCESS_REQUEST_DENIED",
            $"requestId={accessRequest.Id};secretId={accessRequest.SecretId}",
            HttpContext.RequestAborted);

        return Ok(ToResponse(accessRequest));
    }

    private static AccessRequestResponse ToResponse(AccessRequest accessRequest) =>
        new(
            accessRequest.Id,
            accessRequest.SecretId,
            accessRequest.RequestedByUserId,
            accessRequest.Reason,
            accessRequest.DurationMinutes,
            accessRequest.Status.ToString(),
            accessRequest.ApprovedByUserId,
            accessRequest.ApprovedAt,
            accessRequest.ExpiresAt,
            accessRequest.DecisionNote);

    private static string? NormalizeNote(string? note) =>
        string.IsNullOrWhiteSpace(note) ? null : note.Trim();
}
