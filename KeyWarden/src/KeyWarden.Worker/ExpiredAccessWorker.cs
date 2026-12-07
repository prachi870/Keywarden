using KeyWarden.Api.Data;
using KeyWarden.Api.Models;
using KeyWarden.Api.Services;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Worker;

public sealed class ExpiredAccessWorker(
    IServiceScopeFactory scopeFactory,
    ILogger<ExpiredAccessWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await ExpireApprovedRequestsAsync(stoppingToken);
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
        }
    }

    private async Task ExpireApprovedRequestsAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var database = scope.ServiceProvider.GetRequiredService<KeyWardenDbContext>();
        var auditService = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var now = DateTime.UtcNow;
        var expiredRequests = await database.AccessRequests
            .AsNoTracking()
            .Where(request =>
                request.Status == AccessRequestStatus.Approved &&
                request.ExpiresAt < now)
            .Select(request => new { request.Id, request.SecretId })
            .ToListAsync(cancellationToken);

        foreach (var request in expiredRequests)
        {
            var updated = await database.AccessRequests
                .Where(candidate =>
                    candidate.Id == request.Id &&
                    candidate.Status == AccessRequestStatus.Approved &&
                    candidate.ExpiresAt < now)
                .ExecuteUpdateAsync(
                    setters => setters.SetProperty(
                        candidate => candidate.Status,
                        AccessRequestStatus.Expired),
                    cancellationToken);

            if (updated == 0)
            {
                continue;
            }

            await auditService.LogAsync(
                null,
                "ACCESS_EXPIRED",
                $"requestId={request.Id};secretId={request.SecretId}",
                cancellationToken);
            logger.LogInformation("Expired access request {RequestId}.", request.Id);
        }
    }
}
