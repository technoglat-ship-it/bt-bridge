using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BluetoothInternetBridge.Server.Protocol;

/// <summary>Message type codes. Must match Protocol.kt on the Android side.</summary>
public static class MsgType
{
    public const byte Hello = 1, Challenge = 2, Auth = 3, AuthOk = 4, AuthFail = 5, Ping = 6, Pong = 7;
    public const byte TcpOpen = 10, TcpOpenOk = 11, TcpOpenFail = 12, TcpData = 13, TcpClose = 14, TcpCredit = 15;
    public const byte UdpData = 20, DnsQuery = 21, DnsReply = 22;
}

public sealed record Frame(byte Type, uint StreamId, byte[] Payload);

public static class Crc32
{
    private static readonly uint[] Table = Make();

    private static uint[] Make()
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }

    public static uint Compute(ReadOnlySpan<byte> data)
    {
        uint c = 0xFFFFFFFF;
        foreach (var b in data) c = Table[(c ^ b) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFF;
    }
}

/// <summary>
/// Wire format (big endian):
///   magic u16 (0xB17E) | type u8 | flags u8 (bit0 = encrypted) | streamId u32 | seq u32 | len u16 | body[len] | crc32 u32
/// The CRC covers header+body. When encrypted, body = AES-256-GCM ciphertext||tag(16) and the 14-byte header is the AAD.
/// GCM nonce = [direction(1)] [7 zero bytes] [seq u32]; direction 0 = phone->PC, 1 = PC->phone.
/// seq is a per-direction counter that must increase by exactly 1 (replay / reorder protection).
/// </summary>
public sealed class SecureChannel : IDisposable
{
    public const ushort Magic = 0xB17E;
    public const int HeaderLen = 14;
    public const int MaxPayload = 60000;

    private readonly Stream _in;
    private readonly Stream _out;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private AesGcm? _tx, _rx;
    private uint _txSeq, _rxSeq;

    // Server: tx direction = 1, rx direction = 0.
    private const byte TxDir = 1, RxDir = 0;

    public SecureChannel(Stream input, Stream output)
    {
        _in = input;
        _out = output;
    }

    public void EnableEncryption(byte[] c2sKey, byte[] s2cKey)
    {
        _rx = new AesGcm(c2sKey, 16);
        _tx = new AesGcm(s2cKey, 16);
    }

    private static void Nonce(Span<byte> n, byte dir, uint seq)
    {
        n.Clear();
        n[0] = dir;
        BinaryPrimitives.WriteUInt32BigEndian(n.Slice(8), seq);
    }

    public async Task WriteAsync(byte type, uint streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        if (payload.Length > MaxPayload) throw new ArgumentException("payload too large");
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            bool enc = _tx != null;
            int bodyLen = payload.Length + (enc ? 16 : 0);
            var buf = new byte[HeaderLen + bodyLen + 4];
            BinaryPrimitives.WriteUInt16BigEndian(buf, Magic);
            buf[2] = type;
            buf[3] = (byte)(enc ? 1 : 0);
            BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(4), streamId);
            BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(8), _txSeq);
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(12), (ushort)bodyLen);
            if (enc)
            {
                var nonce = new byte[12];
                Nonce(nonce, TxDir, _txSeq);
                _tx!.Encrypt(nonce, payload.Span,
                    buf.AsSpan(HeaderLen, payload.Length),
                    buf.AsSpan(HeaderLen + payload.Length, 16),
                    buf.AsSpan(0, HeaderLen));
            }
            else
            {
                payload.CopyTo(buf.AsMemory(HeaderLen));
            }
            uint crc = Crc32.Compute(buf.AsSpan(0, HeaderLen + bodyLen));
            BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(HeaderLen + bodyLen), crc);
            _txSeq++;
            await _out.WriteAsync(buf, ct).ConfigureAwait(false);
            await _out.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task<bool> ReadExactAsync(byte[] buf, int count, CancellationToken ct)
    {
        int got = 0;
        while (got < count)
        {
            int n = await _in.ReadAsync(buf.AsMemory(got, count - got), ct).ConfigureAwait(false);
            if (n <= 0) return false;
            got += n;
        }
        return true;
    }

    /// <summary>Returns null on clean end of stream. Throws on protocol/crypto violations.</summary>
    public async Task<Frame?> ReadAsync(CancellationToken ct)
    {
        var hdr = new byte[HeaderLen];
        if (!await ReadExactAsync(hdr, HeaderLen, ct).ConfigureAwait(false)) return null;
        if (BinaryPrimitives.ReadUInt16BigEndian(hdr) != Magic) throw new InvalidDataException("bad magic");
        byte type = hdr[2];
        byte flags = hdr[3];
        uint streamId = BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(4));
        uint seq = BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(8));
        int len = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(12));

        var tail = new byte[len + 4];
        if (!await ReadExactAsync(tail, len + 4, ct).ConfigureAwait(false)) return null;

        var crcSrc = new byte[HeaderLen + len];
        Buffer.BlockCopy(hdr, 0, crcSrc, 0, HeaderLen);
        Buffer.BlockCopy(tail, 0, crcSrc, HeaderLen, len);
        uint expected = Crc32.Compute(crcSrc);
        uint actual = BinaryPrimitives.ReadUInt32BigEndian(tail.AsSpan(len));
        if (expected != actual) throw new InvalidDataException("crc mismatch");

        if (seq != _rxSeq) throw new InvalidDataException("sequence error");
        _rxSeq++;

        bool enc = _rx != null;
        if (enc != ((flags & 1) == 1)) throw new InvalidDataException("encryption flag mismatch");

        if (!enc) return new Frame(type, streamId, tail.AsSpan(0, len).ToArray());

        if (len < 16) throw new InvalidDataException("short ciphertext");
        var plain = new byte[len - 16];
        var nonce = new byte[12];
        Nonce(nonce, RxDir, seq);
        try
        {
            _rx!.Decrypt(nonce, tail.AsSpan(0, len - 16), tail.AsSpan(len - 16, 16), plain, hdr);
        }
        catch (CryptographicException)
        {
            throw new InvalidDataException("authentication tag mismatch");
        }
        return new Frame(type, streamId, plain);
    }

    public void Dispose()
    {
        _tx?.Dispose();
        _rx?.Dispose();
    }
}
