using System.Text;
using KeyWarden.Api.Data;
using KeyWarden.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Api.Services;

public static class DevelopmentAdminSeeder
{
    public static async Task SeedAsync(
        KeyWardenDbContext database,
        IConfiguration configuration,
        ILogger logger)
    {
        var adminPassword = configuration["SeedAdmin:Password"]
            ?? throw new InvalidOperationException("Set SeedAdmin:Password using user-secrets for development.");
        if (adminPassword.Length < 8 || Encoding.UTF8.GetByteCount(adminPassword) > 72)
        {
            throw new InvalidOperationException("SeedAdmin:Password must be at least 8 characters and at most 72 UTF-8 bytes.");
        }

        var adminExists = await database.Users.AnyAsync(user => user.Username == "admin");
        if (adminExists)
        {
            return;
        }

        database.Users.Add(new User
        {
            Username = "admin",
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(adminPassword, workFactor: 12),
            Role = "Admin"
        });
        await database.SaveChangesAsync();

        // The development seed account must never be treated as a production credential.
        logger.LogWarning("A development admin account was seeded. Change its password before any non-local use.");
    }
}
