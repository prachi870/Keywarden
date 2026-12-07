using System.ComponentModel.DataAnnotations;

namespace KeyWarden.Api.Dtos;

public sealed class CreateAccessRequest
{
    [Range(1, int.MaxValue)]
    public int SecretId { get; init; }

    [Required]
    [StringLength(1000, MinimumLength = 1)]
    public string Reason { get; init; } = string.Empty;

    [Range(1, 60)]
    public int DurationMinutes { get; init; }
}

public sealed class DecisionRequest
{
    [StringLength(500)]
    public string? Note { get; init; }
}

public sealed record AccessRequestResponse(
    int Id,
    int SecretId,
    int RequestedByUserId,
    string Reason,
    int DurationMinutes,
    string Status,
    int? ApprovedByUserId,
    DateTime? ApprovedAt,
    DateTime? ExpiresAt,
    string? DecisionNote);

public sealed record RevealSecretResponse(int Id, string Name, string Value);
