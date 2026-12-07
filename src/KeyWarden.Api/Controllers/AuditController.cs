using System.ComponentModel.DataAnnotations;
using KeyWarden.Api.Data;
using KeyWarden.Api.Dtos;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Api.Controllers;

[ApiController]
[Route("api/audit")]
[Authorize(Roles = "Admin")]
public sealed class AuditController(
    KeyWardenDbContext database,
    IAuditService auditService) : ControllerBase
{
    [HttpGet]
    [ProducesResponseType<AuditPageResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<AuditPageResponse>> List(
        [FromQuery, Range(1, int.MaxValue)] int page = 1,
        [FromQuery, Range(1, 100)] int pageSize = 50)
    {
        var skip = (long)(page - 1) * pageSize;
        if (skip > int.MaxValue)
        {
            return BadRequest(new { message = "The requested page is too large." });
        }

        var query = database.AuditLogs.AsNoTracking().OrderByDescending(entry => entry.Id);
        var totalCount = await query.CountAsync();
        var entries = await query
            .Skip((int)skip)
            .Take(pageSize)
            .Select(entry => new AuditEntryResponse(
                entry.Id,
                DateTime.SpecifyKind(entry.Timestamp, DateTimeKind.Utc),
                entry.UserId,
                entry.Action,
                entry.Details,
                entry.PreviousHash,
                entry.Hash))
            .ToListAsync();

        return Ok(new AuditPageResponse(page, pageSize, totalCount, entries));
    }

    [HttpGet("verify")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<IActionResult> Verify(CancellationToken cancellationToken)
    {
        var brokenAtId = await auditService.FindFirstBrokenEntryAsync(cancellationToken);
        return brokenAtId is null
            ? Ok(new { valid = true })
            : Ok(new { valid = false, brokenAtId });
    }
}
