using System.Security.Cryptography;
using System.Text;

namespace KeyWarden.Api.Services;

public sealed class AesGcmEncryptionService : IEncryptionService
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly byte[] key;

    public AesGcmEncryptionService(byte[] key)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("AES-256 requires a 32-byte key.", nameof(key));
        }

        this.key = key.ToArray();
    }

    public EncryptedSecret Encrypt(string plain)
    {
        ArgumentNullException.ThrowIfNull(plain);

        // Passwords are hashed (one-way, to verify); secrets are encrypted (two-way, because we must read them back).
        var plainBytes = Encoding.UTF8.GetBytes(plain);
        var ciphertext = new byte[plainBytes.Length];
        var nonce = new byte[NonceSize];
        var tag = new byte[TagSize];
        RandomNumberGenerator.Fill(nonce);

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plainBytes, ciphertext, tag);
        return new EncryptedSecret(ciphertext, nonce, tag);
    }

    public string Decrypt(byte[] encryptedValue, byte[] nonce, byte[] tag)
    {
        ArgumentNullException.ThrowIfNull(encryptedValue);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(tag);
        if (nonce.Length != NonceSize || tag.Length != TagSize)
        {
            throw new CryptographicException("The encrypted secret has an invalid nonce or tag.");
        }

        var plainBytes = new byte[encryptedValue.Length];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, encryptedValue, tag, plainBytes);
        return Encoding.UTF8.GetString(plainBytes);
    }
}
