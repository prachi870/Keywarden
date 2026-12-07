using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using KeyWarden.Api.Data;
using KeyWarden.Api.Models;
using KeyWarden.Api.Services;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Tests;

public sealed class AuditVerificationTests
{
    private static readonly byte[] HmacKey = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();

    [Fact]
    public async Task Verify_ReturnsNoBrokenIdForIntactChain()
    {
        await using var connection = await OpenDatabaseConnection();
        await using var database = CreateSqliteDatabase(connection);
        await database.Database.EnsureCreatedAsync();
        await SeedTwoEntryChain(database);

        var audit = new HmacAuditService(database, new AuditKeyOptions(HmacKey));

        Assert.Null(await audit.FindFirstBrokenEntryAsync());
    }

    [Fact]
    public async Task VerifyReturnsFirstIdWhenAnAuditRowIsModified()
    {
        await using var connection = await OpenDatabaseConnection();
        await using var database = CreateSqliteDatabase(connection);
        await database.Database.EnsureCreatedAsync();
        await SeedTwoEntryChain(database);
        var firstEntry = await database.AuditLogs.SingleAsync(entry => entry.Id == 1);
        firstEntry.Details = "modified after insertion";
        await database.SaveChangesAsync();

        var audit = new HmacAuditService(database, new AuditKeyOptions(HmacKey));

        Assert.Equal(1, await audit.FindFirstBrokenEntryAsync());
    }

    private static async Task<SqliteConnection> OpenDatabaseConnection()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        return connection;
    }

    private static KeyWardenDbContext CreateSqliteDatabase(SqliteConnection connection) =>
        new(new DbContextOptionsBuilder<KeyWardenDbContext>().UseSqlite(connection).Options);

    private static async Task SeedTwoEntryChain(KeyWardenDbContext database)
    {
        var first = CreateEntry(1, "REGISTER", "Account registered.", HmacAuditService.GenesisHash);
        var second = CreateEntry(2, "LOGIN_SUCCESS", "Authentication succeeded.", first.Hash);
        database.AuditLogs.AddRange(first, second);
        await database.SaveChangesAsync();
    }

    private static AuditLog CreateEntry(int id, string action, string details, string previousHash)
    {
        var timestamp = new DateTime(2026, 12, 7, 12, id, 0, DateTimeKind.Utc);
        return new AuditLog
        {
            Id = id,
            Timestamp = timestamp,
            UserId = null,
            Action = action,
            Details = details,
            PreviousHash = previousHash,
            Hash = ComputeHash(id, timestamp, null, action, details, previousHash)
        };
    }

    private static string ComputeHash(
        int id,
        DateTime timestamp,
        int? userId,
        string action,
        string details,
        string previousHash)
    {
        var timestampUtc = DateTime.SpecifyKind(timestamp, DateTimeKind.Utc)
            .ToString("O", CultureInfo.InvariantCulture);
        var userIdText = userId?.ToString(CultureInfo.InvariantCulture) ?? "null";
        var data = $"{id}|{timestampUtc}|{userIdText}|{action}|{details}|{previousHash}";
        using var hmac = new HMACSHA256(HmacKey);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(data)));
    }
}
