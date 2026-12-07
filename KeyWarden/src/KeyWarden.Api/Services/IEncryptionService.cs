namespace KeyWarden.Api.Services;

public interface IEncryptionService
{
    EncryptedSecret Encrypt(string plain);
    string Decrypt(byte[] encryptedValue, byte[] nonce, byte[] tag);
}

public sealed record EncryptedSecret(byte[] Ciphertext, byte[] Nonce, byte[] Tag);
