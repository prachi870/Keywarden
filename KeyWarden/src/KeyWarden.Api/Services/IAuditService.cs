namespace KeyWarden.Api.Services;

public interface IAuditService
{
    Task LogAsync(int? userId, string action, string details, CancellationToken cancellationToken = default);
    Task<int?> FindFirstBrokenEntryAsync(CancellationToken cancellationToken = default);
}
