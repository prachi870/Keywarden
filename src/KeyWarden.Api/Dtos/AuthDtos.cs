using System.ComponentModel.DataAnnotations;

namespace KeyWarden.Api.Dtos;

public sealed class RegisterRequest
{
    [Required]
    [StringLength(50, MinimumLength = 3)]
    [RegularExpression("^[a-zA-Z0-9._-]+$")]
    public string Username { get; init; } = string.Empty;

    [Required]
    [StringLength(72, MinimumLength = 8)]
    public string Password { get; init; } = string.Empty;
}

public sealed class LoginRequest
{
    [Required]
    [StringLength(50, MinimumLength = 3)]
    [RegularExpression("^[a-zA-Z0-9._-]+$")]
    public string Username { get; init; } = string.Empty;

    [Required]
    [StringLength(1024)]
    public string Password { get; init; } = string.Empty;
}

public sealed record UserResponse(int Id, string Username, string Role);

public sealed record LoginResponse(string Token, DateTime ExpiresAtUtc, string Role);

public sealed class ChangeRoleRequest
{
    [Required]
    [RegularExpression("^(Admin|Approver|User)$")]
    public string Role { get; init; } = string.Empty;
}
