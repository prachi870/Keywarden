using System.Security.Claims;
using KeyWarden.Api.Data;
using KeyWarden.Api.Models;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Tests;

internal static class TestSupport
{
    internal static KeyWardenDbContext CreateDatabase() =>
        new(new DbContextOptionsBuilder<KeyWardenDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options);

    internal static void SetSubject(ControllerBase controller, int userId)
    {
        var identity = new ClaimsIdentity(
            new[] { new Claim("sub", userId.ToString()) },
            authenticationType: "test");
        controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(identity)
            }
        };
    }

    internal static Secret NewSecret() =>
        new()
        {
            Name = "test secret",
            Description = "test",
            EncryptedValue = new byte[] { 1, 2, 3 },
            Nonce = new byte[12],
            Tag = new byte[16],
            CreatedByUserId = 1,
            CreatedAt = DateTime.UtcNow
        };
}

internal sealed class NoOpAuditService : IAuditService
{
    public Task LogAsync(int? userId, string action, string details, CancellationToken cancellationToken = default) =>
        Task.CompletedTask;

    public Task<int?> FindFirstBrokenEntryAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<int?>(null);
}
