using System.Reflection;
using KeyWarden.Api.Controllers;
using KeyWarden.Api.Data;
using KeyWarden.Api.Dtos;
using KeyWarden.Api.Models;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Tests;

public sealed class AuthenticationAndAuthorizationTests
{
    [Fact]
    public async Task Register_StoresPasswordAsBcryptHash()
    {
        await using var database = TestSupport.CreateDatabase();
        var controller = new AuthController(
            database,
            new JwtTokenOptions("issuer", "audience", new byte[32]),
            new NoOpAuditService());
        TestSupport.SetSubject(controller, 1);

        var result = await controller.Register(new RegisterRequest
        {
            Username = "alice",
            Password = "Correct-Horse-123"
        });

        Assert.Equal(StatusCodes.Status201Created, Assert.IsType<ObjectResult>(result.Result).StatusCode);
        var savedUser = await database.Users.SingleAsync();
        Assert.NotEqual("Correct-Horse-123", savedUser.PasswordHash);
        Assert.True(BCrypt.Net.BCrypt.Verify("Correct-Horse-123", savedUser.PasswordHash));
    }

    [Fact]
    public void VaultController_RequiresAdmin()
    {
        Assert.Equal("Admin", typeof(VaultController).GetCustomAttribute<AuthorizeAttribute>()?.Roles);
    }

    [Fact]
    public void AdminUsersController_RequiresAdmin()
    {
        Assert.Equal("Admin", typeof(AdminUsersController).GetCustomAttribute<AuthorizeAttribute>()?.Roles);
    }

    [Fact]
    public void AuthAdminEndpoint_RequiresAdmin()
    {
        Assert.Equal("Admin", MethodRoles<AuthController>(nameof(AuthController.AdminOnly)));
    }

    [Fact]
    public void AccessRequestCreateAndMine_RequireUser()
    {
        Assert.Equal("User", MethodRoles<AccessRequestsController>(nameof(AccessRequestsController.Create)));
        Assert.Equal("User", MethodRoles<AccessRequestsController>(nameof(AccessRequestsController.Mine)));
    }

    [Fact]
    public void AccessRequestDecisionEndpoints_RequireApproverOrAdmin()
    {
        Assert.Equal("Approver,Admin", MethodRoles<AccessRequestsController>(nameof(AccessRequestsController.Pending)));
        Assert.Equal("Approver,Admin", MethodRoles<AccessRequestsController>(nameof(AccessRequestsController.Approve)));
        Assert.Equal("Approver,Admin", MethodRoles<AccessRequestsController>(nameof(AccessRequestsController.Deny)));
    }

    [Fact]
    public void VaultReveal_RequiresUser()
    {
        Assert.Equal("User", typeof(VaultRevealController).GetCustomAttribute<AuthorizeAttribute>()?.Roles);
    }

    [Fact]
    public void AuditController_RequiresAdmin()
    {
        Assert.Equal("Admin", typeof(AuditController).GetCustomAttribute<AuthorizeAttribute>()?.Roles);
    }

    [Fact]
    public async Task Approver_CannotApproveOwnRequest()
    {
        await using var database = TestSupport.CreateDatabase();
        database.AccessRequests.Add(new AccessRequest
        {
            SecretId = 1,
            RequestedByUserId = 7,
            Reason = "maintenance",
            DurationMinutes = 15,
            Status = AccessRequestStatus.Pending
        });
        await database.SaveChangesAsync();

        var controller = new AccessRequestsController(database, new NoOpAuditService());
        TestSupport.SetSubject(controller, 7);
        var result = await controller.Approve(1);

        Assert.IsType<ForbidResult>(result.Result);
        Assert.Equal(AccessRequestStatus.Pending, (await database.AccessRequests.SingleAsync()).Status);
    }

    [Fact]
    public async Task Approve_RejectsRequestThatIsNotPending()
    {
        await using var database = TestSupport.CreateDatabase();
        database.AccessRequests.Add(new AccessRequest
        {
            SecretId = 1,
            RequestedByUserId = 7,
            Reason = "maintenance",
            DurationMinutes = 15,
            Status = AccessRequestStatus.Denied
        });
        await database.SaveChangesAsync();

        var controller = new AccessRequestsController(database, new NoOpAuditService());
        TestSupport.SetSubject(controller, 9);
        var result = await controller.Approve(1);

        Assert.Equal(
            StatusCodes.Status409Conflict,
            Assert.IsAssignableFrom<ConflictObjectResult>(result.Result).StatusCode);
    }

    [Fact]
    public async Task Reveal_RequiresAnApprovedRequest()
    {
        await using var database = TestSupport.CreateDatabase();
        database.Secrets.Add(TestSupport.NewSecret());
        await database.SaveChangesAsync();

        var controller = new VaultRevealController(
            database,
            new AesGcmEncryptionService(new byte[32]),
            new NoOpAuditService());
        TestSupport.SetSubject(controller, 7);
        var result = await controller.Reveal(1);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Reveal_RejectsExpiredApproval()
    {
        await using var database = TestSupport.CreateDatabase();
        database.Secrets.Add(TestSupport.NewSecret());
        database.AccessRequests.Add(new AccessRequest
        {
            SecretId = 1,
            RequestedByUserId = 7,
            Reason = "maintenance",
            DurationMinutes = 15,
            Status = AccessRequestStatus.Approved,
            ExpiresAt = DateTime.UtcNow.AddMinutes(-1)
        });
        await database.SaveChangesAsync();

        var controller = new VaultRevealController(
            database,
            new AesGcmEncryptionService(new byte[32]),
            new NoOpAuditService());
        TestSupport.SetSubject(controller, 7);
        var result = await controller.Reveal(1);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public void FiveFailedLogins_SetFifteenMinuteLockout()
    {
        var user = new User
        {
            Username = "alice",
            PasswordHash = "hash",
            Role = "User"
        };
        var now = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);

        for (var attempt = 1; attempt < 5; attempt++)
        {
            Assert.False(LoginLockoutPolicy.RecordFailure(user, now));
            Assert.Null(user.LockoutUntil);
        }

        Assert.True(LoginLockoutPolicy.RecordFailure(user, now));
        Assert.Equal(5, user.FailedLoginCount);
        Assert.Equal(now.AddMinutes(15), user.LockoutUntil);
    }

    private static string? MethodRoles<TController>(string name) =>
        typeof(TController)
            .GetMethod(name, BindingFlags.Instance | BindingFlags.Public)!
            .GetCustomAttribute<AuthorizeAttribute>()?
            .Roles;
}
