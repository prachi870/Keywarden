namespace KeyWarden.Api.Dtos;

public sealed record AuditEntryResponse(
    int Id,
    DateTime TimestampUtc,
    int? UserId,
    string Action,
    string Details,
    string PreviousHash,
    string Hash);

public sealed record AuditPageResponse(
    int Page,
    int PageSize,
    int TotalCount,
    IReadOnlyList<AuditEntryResponse> Items);
