namespace KeyWarden.Api.Models;

public sealed class Secret
{
    public int Id { get; set; }
    public required string Name { get; set; }
    public string? Description { get; set; }
    public required byte[] EncryptedValue { get; set; }
    public required byte[] Nonce { get; set; }
    public required byte[] Tag { get; set; }
    public int CreatedByUserId { get; set; }
    public DateTime CreatedAt { get; set; }
}
