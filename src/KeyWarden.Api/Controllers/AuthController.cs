using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Data;
using KeyWarden.Api.Data;
using KeyWarden.Api.Dtos;
using KeyWarden.Api.Models;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace KeyWarden.Api.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(
    KeyWardenDbContext database,
    JwtTokenOptions jwtOptions,
    IAuditService auditService) : ControllerBase
{
    private static readonly string DummyPasswordHash =
        BCrypt.Net.BCrypt.HashPassword("not-a-real-password", workFactor: 12);

    [HttpPost("register")]
    [ProducesResponseType<UserResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<ActionResult<UserResponse>> Register(RegisterRequest request)
    {
        // Canonical casing lets the unique index enforce case-insensitive usernames.
        var username = request.Username.Trim().ToLowerInvariant();
        if (username.Length < 3 || Encoding.UTF8.GetByteCount(request.Password) > 72)
        {
            return BadRequest(new { message = "Username or password is invalid." });
        }

        var user = new User
        {
            Username = username,
            // Passwords are one-way hashes because authentication only needs to verify them.
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.Password, workFactor: 12),
            Role = "User"
        };
        database.Users.Add(user);

        try
        {
            await database.SaveChangesAsync();
        }
        catch (DbUpdateException exception) when (IsUsernameUniqueViolation(exception))
        {
            return Conflict(new { message = "That username is already registered." });
        }

        await auditService.LogAsync(user.Id, "REGISTER", "Account registered.", HttpContext.RequestAborted);
        var response = ToUserResponse(user);
        return StatusCode(StatusCodes.Status201Created, response);
    }

    [HttpPost("login")]
    [EnableRateLimiting("AuthLogin")]
    [ProducesResponseType<LoginResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<LoginResponse>> Login(LoginRequest request)
    {
        var username = request.Username.Trim().ToLowerInvariant();
        var passwordFitsHashLimit = Encoding.UTF8.GetByteCount(request.Password) <= 72;
        var now = DateTime.UtcNow;
        await using var transaction = await database.Database.BeginTransactionAsync(
            IsolationLevel.Serializable,
            HttpContext.RequestAborted);
        var user = await database.Users
            .FromSqlInterpolated($"SELECT * FROM [Users] WITH (UPDLOCK, ROWLOCK) WHERE [Username] = {username}")
            .SingleOrDefaultAsync(HttpContext.RequestAborted);

        if (user?.LockoutUntil is DateTime lockoutUntil && lockoutUntil > now)
        {
            await transaction.CommitAsync(HttpContext.RequestAborted);
            await auditService.LogAsync(
                user.Id,
                "LOGIN_LOCKED",
                "Login attempted while the account was locked.",
                HttpContext.RequestAborted);
            return StatusCode(StatusCodes.Status423Locked, new { message = "Account is temporarily locked. Try again later." });
        }

        if (user is not null && user.LockoutUntil is not null)
        {
            user.FailedLoginCount = 0;
            user.LockoutUntil = null;
        }

        var passwordMatches = user is not null &&
            passwordFitsHashLimit &&
            BCrypt.Net.BCrypt.Verify(request.Password, user.PasswordHash);
        if (!passwordMatches)
        {
            if (user is null || !passwordFitsHashLimit)
            {
                BCrypt.Net.BCrypt.Verify(passwordFitsHashLimit ? request.Password : "invalid", DummyPasswordHash);
            }

            var newlyLocked = false;
            if (user is not null)
            {
                user.FailedLoginCount++;
                if (user.FailedLoginCount >= 5)
                {
                    user.LockoutUntil = now.AddMinutes(15);
                    newlyLocked = true;
                }

                await database.SaveChangesAsync(HttpContext.RequestAborted);
            }

            await transaction.CommitAsync(HttpContext.RequestAborted);
            await auditService.LogAsync(user?.Id, "LOGIN_FAILURE", "Credentials were rejected.", HttpContext.RequestAborted);
            if (newlyLocked)
            {
                await auditService.LogAsync(
                    user!.Id,
                    "ACCOUNT_LOCKED",
                    "Account locked for 15 minutes after failed logins.",
                    HttpContext.RequestAborted);
            }

            return Unauthorized(new { message = "Invalid username or password." });
        }

        if (user!.FailedLoginCount != 0 || user.LockoutUntil is not null)
        {
            user.FailedLoginCount = 0;
            user.LockoutUntil = null;
            await database.SaveChangesAsync(HttpContext.RequestAborted);
        }

        await transaction.CommitAsync(HttpContext.RequestAborted);
        var expiresAt = now.AddMinutes(30);
        // A short-lived token carries only identity and authorization claims needed by Phase 1.
        var claims = new[]
        {
            new Claim("sub", user.Id.ToString()),
            new Claim("name", user.Username),
            new Claim("role", user.Role)
        };
        var token = new JwtSecurityToken(
            issuer: jwtOptions.Issuer,
            audience: jwtOptions.Audience,
            claims: claims,
            notBefore: now,
            expires: expiresAt,
            signingCredentials: new SigningCredentials(
                new SymmetricSecurityKey(jwtOptions.SigningKey),
                SecurityAlgorithms.HmacSha256));

        var tokenValue = new JwtSecurityTokenHandler().WriteToken(token);
        await auditService.LogAsync(user.Id, "LOGIN_SUCCESS", "Authentication succeeded.", HttpContext.RequestAborted);
        return Ok(new LoginResponse(tokenValue, expiresAt, user.Role));
    }

    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType<UserResponse>(StatusCodes.Status200OK)]
    public async Task<ActionResult<UserResponse>> Me()
    {
        var subject = User.FindFirstValue("sub");
        if (!int.TryParse(subject, out var userId))
        {
            return Unauthorized();
        }

        var user = await database.Users.SingleOrDefaultAsync(candidate => candidate.Id == userId);
        return user is null ? Unauthorized() : Ok(ToUserResponse(user));
    }

    [HttpGet("admin-only")]
    [Authorize(Roles = "Admin")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public IActionResult AdminOnly()
    {
        return Ok(new { message = "Admin access granted." });
    }

    private static UserResponse ToUserResponse(User user) =>
        new(user.Id, user.Username, user.Role);

    private static bool IsUsernameUniqueViolation(DbUpdateException exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is SqlException { Number: 2601 or 2627 })
            {
                return true;
            }
        }

        return false;
    }
}
