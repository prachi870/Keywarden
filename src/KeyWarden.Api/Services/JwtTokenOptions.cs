namespace KeyWarden.Api.Services;

public sealed record JwtTokenOptions(string Issuer, string Audience, byte[] SigningKey);
