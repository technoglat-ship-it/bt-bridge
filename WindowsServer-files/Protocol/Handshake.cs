using System.Security.Cryptography;
using System.Text;

namespace BluetoothInternetBridge.Server.Protocol;

/// <summary>
/// Mutual authentication with a pre-shared pairing code (shown on the PC, typed once on the phone).
///   phone -> PC : HELLO(clientNonce[16] || deviceName)
///   PC -> phone : CHALLENGE(serverNonce[16] || HMAC(psk, "S"||cn||sn))     (proves the PC knows the code)
///   phone -> PC : AUTH(HMAC(psk, "C"||cn||sn))                            (proves the phone knows the code)
///   PC -> phone : AUTH_OK | AUTH_FAIL
/// Session keys: HKDF-SHA256(ikm = psk, salt = cn||sn, info = "BIB-v1", 64 bytes) -> c2s key | s2c key (AES-256-GCM).
/// The code never travels over the air; it has about 100 bits of entropy so offline guessing is infeasible.
/// </summary>
public static class Handshake
{
    public const string Alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    public static string NormalizeSecret(string s) =>
        new string(s.ToUpperInvariant().Where(char.IsLetterOrDigit).ToArray());

    public static string GenerateSecret()
    {
        var chars = new char[20];
        for (int i = 0; i < chars.Length; i++) chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        return new string(chars);
    }

    public static string FormatSecret(string normalized) =>
        string.Join("-", Enumerable.Range(0, normalized.Length / 5).Select(i => normalized.Substring(i * 5, 5)));

    private static byte[] Hmac(byte[] key, string tag, byte[] cn, byte[] sn)
    {
        var data = Encoding.ASCII.GetBytes(tag).Concat(cn).Concat(sn).ToArray();
        return HMACSHA256.HashData(key, data);
    }

    /// <summary>Returns the phone's device name, or null if authentication failed.</summary>
    public static async Task<string?> ServerAsync(SecureChannel ch, string normalizedSecret, CancellationToken ct)
    {
        var psk = Encoding.UTF8.GetBytes(normalizedSecret);

        var hello = await ch.ReadAsync(ct);
        if (hello == null || hello.Type != MsgType.Hello || hello.Payload.Length < 16) return null;
        var cn = hello.Payload[..16];
        var name = Encoding.UTF8.GetString(hello.Payload, 16, hello.Payload.Length - 16);
        if (name.Length > 64) name = name[..64];

        var sn = RandomNumberGenerator.GetBytes(16);
        var challenge = sn.Concat(Hmac(psk, "S", cn, sn)).ToArray();
        await ch.WriteAsync(MsgType.Challenge, 0, challenge, ct);

        var auth = await ch.ReadAsync(ct);
        if (auth == null || auth.Type != MsgType.Auth) return null;
        var expected = Hmac(psk, "C", cn, sn);
        if (!CryptographicOperations.FixedTimeEquals(expected, auth.Payload))
        {
            await ch.WriteAsync(MsgType.AuthFail, 0, Array.Empty<byte>(), ct);
            return null;
        }

        var keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, psk, 64, cn.Concat(sn).ToArray(), Encoding.ASCII.GetBytes("BIB-v1"));
        await ch.WriteAsync(MsgType.AuthOk, 0, Array.Empty<byte>(), ct);
        ch.EnableEncryption(keys[..32], keys[32..]);
        return name;
    }
}
