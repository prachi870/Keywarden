using System.ComponentModel.DataAnnotations;

namespace KeyWarden.Api.Dtos;

public sealed class SaveSecretRequest
{
    [Required]
    [StringLength(100, MinimumLength = 1)]
    public string Name { get; init; } = string.Empty;

    [StringLength(1000)]
    public string? Description { get; init; }

    [Required(AllowEmptyStrings = true)]
    [StringLength(10000, MinimumLength = 1)]
    public string Value { get; init; } = string.Empty;
}

public sealed record SecretMetadataResponse(
    int Id,
    string Name,
    string? Description,
    DateTime CreatedAt);
