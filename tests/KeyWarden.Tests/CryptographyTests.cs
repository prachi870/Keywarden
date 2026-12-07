using System.Security.Cryptography;
using KeyWarden.Api.Services;

namespace KeyWarden.Tests;

public sealed class CryptographyTests
{
    private readonly AesGcmEncryptionService encryption = new(Enumerable.Range(0, 32).Select(value => (byte)value).ToArray());

    [Fact]
    public void EncryptThenDecrypt_ReturnsOriginalPlaintext()
    {
        const string plaintext = "credential value";
        var encrypted = encryption.Encrypt(plaintext);

        Assert.Equal(plaintext, encryption.Decrypt(encrypted.Ciphertext, encrypted.Nonce, encrypted.Tag));
    }

    [Fact]
    public void EncryptingSamePlaintext_UsesFreshNonceAndCiphertext()
    {
        var first = encryption.Encrypt("same value");
        var second = encryption.Encrypt("same value");

        Assert.NotEqual(Convert.ToHexString(first.Nonce), Convert.ToHexString(second.Nonce));
        Assert.NotEqual(Convert.ToHexString(first.Ciphertext), Convert.ToHexString(second.Ciphertext));
    }

    [Fact]
    public void Decrypt_TamperedCiphertextFailsAuthentication()
    {
        var encrypted = encryption.Encrypt("credential value");
        encrypted.Ciphertext[0] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() =>
            encryption.Decrypt(encrypted.Ciphertext, encrypted.Nonce, encrypted.Tag));
    }

    [Fact]
    public void Decrypt_TamperedTagFailsAuthentication()
    {
        var encrypted = encryption.Encrypt("credential value");
        encrypted.Tag[0] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() =>
            encryption.Decrypt(encrypted.Ciphertext, encrypted.Nonce, encrypted.Tag));
    }

    [Fact]
    public void Constructor_RejectsKeyThatIsNot32Bytes()
    {
        Assert.Throws<ArgumentException>(() => new AesGcmEncryptionService(new byte[31]));
    }
}
