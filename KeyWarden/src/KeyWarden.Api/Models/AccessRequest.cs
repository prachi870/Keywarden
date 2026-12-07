namespace KeyWarden.Api.Models;

public enum AccessRequestStatus
{
    Pending,
    Approved,
    Denied,
    Expired,
    Revoked
}

public sealed class AccessRequest
{
    public int Id { get; set; }
    public int SecretId { get; set; }
    public int RequestedByUserId { get; set; }
    public required string Reason { get; set; }
    public int DurationMinutes { get; set; }
    public AccessRequestStatus Status { get; set; }
    public int? ApprovedByUserId { get; set; }
    public DateTime? ApprovedAt { get; set; }
    public DateTime? ExpiresAt { get; set; }
    public string? DecisionNote { get; set; }
}
