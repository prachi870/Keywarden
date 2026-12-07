using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using KeyWarden.Api.Data;
using KeyWarden.Api.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace KeyWarden.Api.Services;

public sealed class HmacAuditService(KeyWardenDbContext database, AuditKeyOptions keyOptions) : IAuditService
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    public async Task LogAsync(
        int? userId,
        string action,
        string details,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(action);
        ArgumentNullException.ThrowIfNull(details);

        // A transaction-owned SQL lock serializes writers across requests and app instances.
        await using var transaction = await database.Database.BeginTransactionAsync(
            IsolationLevel.Serializable,
            cancellationToken);
        await AcquireAppendLockAsync(transaction, cancellationToken);

        var previousLogId = await database.AuditLogs
            .MaxAsync(log => (int?)log.Id, cancellationToken) ?? 0;
        var id = checked(previousLogId + 1);
        var timestamp = DateTime.UtcNow;
        var previousHash = await database.AuditLogs
            .Where(log => log.Id == previousLogId)
            .Select(log => log.Hash)
            .SingleOrDefaultAsync(cancellationToken) ?? GenesisHash;

        var entry = new AuditLog
        {
            Id = id,
            Timestamp = timestamp,
            UserId = userId,
            Action = action,
            Details = details,
            PreviousHash = previousHash,
            Hash = ComputeHash(id, timestamp, userId, action, details, previousHash)
        };
        database.AuditLogs.Add(entry);
        await database.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<int?> FindFirstBrokenEntryAsync(CancellationToken cancellationToken = default)
    {
        await using var transaction = await database.Database.BeginTransactionAsync(
            IsolationLevel.Serializable,
            cancellationToken);
        var entries = await database.AuditLogs
            .AsNoTracking()
            .OrderBy(log => log.Id)
            .ToListAsync(cancellationToken);

        var expectedPreviousHash = GenesisHash;
        foreach (var entry in entries)
        {
            if (!string.Equals(entry.PreviousHash, expectedPreviousHash, StringComparison.Ordinal) ||
                !HashMatches(entry))
            {
                await transaction.CommitAsync(cancellationToken);
                return entry.Id;
            }

            expectedPreviousHash = entry.Hash;
        }

        await transaction.CommitAsync(cancellationToken);
        return null;
    }

    private async Task AcquireAppendLockAsync(
        IDbContextTransaction transaction,
        CancellationToken cancellationToken)
    {
        var connection = database.Database.GetDbConnection();
        await using var command = connection.CreateCommand();
        command.Transaction = transaction.GetDbTransaction();
        command.CommandText = """
            DECLARE @result int;
            EXEC @result = sp_getapplock
                @Resource = @resource,
                @LockMode = N'Exclusive',
                @LockOwner = N'Transaction',
                @LockTimeout = 10000;
            SELECT @result;
            """;
        var resource = command.CreateParameter();
        resource.ParameterName = "@resource";
        resource.Value = "KeyWarden.AuditChain";
        command.Parameters.Add(resource);

        var result = await command.ExecuteScalarAsync(cancellationToken);
        if (result is null || Convert.ToInt32(result, CultureInfo.InvariantCulture) < 0)
        {
            throw new InvalidOperationException("Could not acquire the audit chain append lock.");
        }
    }

    private bool HashMatches(AuditLog entry)
    {
        try
        {
            var actualHash = Convert.FromHexString(entry.Hash);
            var expectedHash = Convert.FromHexString(ComputeHash(
                entry.Id,
                entry.Timestamp,
                entry.UserId,
                entry.Action,
                entry.Details,
                entry.PreviousHash));
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private string ComputeHash(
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
        using var hmac = new HMACSHA256(keyOptions.HmacKey);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(data)));
    }
}
