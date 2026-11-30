using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Channels;
using BluetoothInternetBridge.Server.Protocol;

namespace BluetoothInternetBridge.Server.Bridge;

/// <summary>Simple async credit counter used for per-stream flow control (phone grants credit as it consumes data).</summary>
internal sealed class AsyncCredit
{
    private readonly object _l = new();
    private long _avail;
    private TaskCompletionSource? _tcs;

    public AsyncCredit(long initial) => _avail = initial;

    public async Task TakeAsync(int n, CancellationToken ct)
    {
        while (true)
        {
            Task wait;
            lock (_l)
            {
                if (_avail >= n) { _avail -= n; return; }
                _tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _tcs.Task;
            }
            await wait.WaitAsync(ct).ConfigureAwait(false);
        }
    }

    public void Give(long n)
    {
        lock (_l)
        {
            _avail += n;
            _tcs?.TrySetResult();
        }
    }
}

/// <summary>
/// One authenticated phone. Multiplexes every TCP connection and UDP/DNS flow of the phone over a single
/// encrypted Bluetooth RFCOMM stream and relays them to the real Internet using normal sockets.
/// </summary>
public sealed class Session : IDisposable
{
    private const int InitialCredit = 262144;
    private const int ReadChunk = 16384;

    private sealed class TcpStream
    {
        public required uint Id;
        public required TcpClient Client;
        public required NetworkStream Net;
        public readonly Channel<byte[]?> Up = Channel.CreateUnbounded<byte[]?>();
        public readonly AsyncCredit Credit = new(InitialCredit);
        public readonly CancellationTokenSource Cts = new();
        public int UpDone, DownDone, Removed;
    }

    private sealed class UdpFlow
    {
        public required UdpClient Client;
        public required byte[] Header;
        public required bool Dns;
        public long LastUseTicks = Environment.TickCount64;
    }

    private readonly SecureChannel _ch;
    private readonly TrafficStats _stats;
    private readonly Action<string> _log;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<uint, TcpStream> _tcp = new();
    private readonly ConcurrentDictionary<string, UdpFlow> _udp = new();
    private long _lastRx = Environment.TickCount64;
    private int _disposed;

    public string DeviceName { get; }
    public DateTime ConnectedAt { get; } = DateTime.Now;

    public Session(SecureChannel ch, string deviceName, TrafficStats stats, Action<string> log)
    {
        _ch = ch;
        DeviceName = deviceName;
        _stats = stats;
        _log = log;
    }

    private async Task SendAsync(byte type, uint id, byte[] payload)
    {
        try
        {
            await _ch.WriteAsync(type, id, payload, _cts.Token).ConfigureAwait(false);
        }
        catch
        {
            _cts.Cancel();
        }
    }

    public async Task RunAsync()
    {
        var ct = _cts.Token;
        var keepAlive = KeepAliveLoopAsync(ct);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var f = await _ch.ReadAsync(ct).ConfigureAwait(false);
                if (f == null) break;
                _lastRx = Environment.TickCount64;
                Dispatch(f);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log($"{DeviceName}: שגיאת חיבור ({ex.GetType().Name})");
        }
        finally
        {
            _cts.Cancel();
            Dispose();
            try { await keepAlive.ConfigureAwait(false); } catch { }
        }
    }

    private void Dispatch(Frame f)
    {
        switch (f.Type)
        {
            case MsgType.Ping:
                _ = SendAsync(MsgType.Pong, 0, Array.Empty<byte>());
                break;
            case MsgType.Pong:
                break;
            case MsgType.TcpOpen:
                if (f.Payload.Length >= 6)
                {
                    var ip = new IPAddress(f.Payload.AsSpan(0, 4));
                    int port = BinaryPrimitives.ReadUInt16BigEndian(f.Payload.AsSpan(4));
                    _ = OpenTcpAsync(f.StreamId, ip, port);
                }
                break;
            case MsgType.TcpData:
                if (_tcp.TryGetValue(f.StreamId, out var st))
                {
                    _stats.AddUp(f.Payload.Length);
                    st.Up.Writer.TryWrite(f.Payload);
                }
                break;
            case MsgType.TcpClose:
                if (_tcp.TryGetValue(f.StreamId, out var cs))
                {
                    if (f.Payload.Length > 0 && f.Payload[0] == 1) RemoveTcp(cs);
                    else cs.Up.Writer.TryWrite(null); // half-close after queued data is flushed
                }
                break;
            case MsgType.TcpCredit:
                if (f.Payload.Length >= 4 && _tcp.TryGetValue(f.StreamId, out var cr))
                    cr.Credit.Give(BinaryPrimitives.ReadUInt32BigEndian(f.Payload));
                break;
            case MsgType.UdpData:
                _ = HandleUdpAsync(f, dns: false);
                break;
            case MsgType.DnsQuery:
                _ = HandleUdpAsync(f, dns: true);
                break;
        }
    }

    // ---------------------------------------------------------------- TCP

    private static bool IsAllowed(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast)) return false;
        var b = ip.GetAddressBytes();
        if (b[0] >= 224) return false;                    // multicast / reserved
        if (b[0] == 169 && b[1] == 254) return false;     // link local
        return true;
    }

    private async Task OpenTcpAsync(uint id, IPAddress ip, int port)
    {
        if (!IsAllowed(ip))
        {
            await SendAsync(MsgType.TcpOpenFail, id, new byte[] { 2 });
            return;
        }
        var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        try
        {
            using var to = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            to.CancelAfter(TimeSpan.FromSeconds(10));
            await client.ConnectAsync(ip, port, to.Token).ConfigureAwait(false);
        }
        catch
        {
            client.Dispose();
            await SendAsync(MsgType.TcpOpenFail, id, new byte[] { 1 });
            return;
        }

        var st = new TcpStream { Id = id, Client = client, Net = client.GetStream() };
        if (!_tcp.TryAdd(id, st))
        {
            client.Dispose();
            return;
        }
        _stats.TcpDelta(1);
        await SendAsync(MsgType.TcpOpenOk, id, Array.Empty<byte>());
        _ = UpLoopAsync(st);
        _ = DownLoopAsync(st);
    }

    private async Task UpLoopAsync(TcpStream st)
    {
        try
        {
            await foreach (var chunk in st.Up.Reader.ReadAllAsync(st.Cts.Token).ConfigureAwait(false))
            {
                if (chunk == null)
                {
                    try { st.Client.Client.Shutdown(SocketShutdown.Send); } catch { }
                    break;
                }
                await st.Net.WriteAsync(chunk, st.Cts.Token).ConfigureAwait(false);
            }
            Interlocked.Exchange(ref st.UpDone, 1);
            TryFinish(st);
        }
        catch (OperationCanceledException) { }
        catch
        {
            await AbortTcpAsync(st);
        }
    }

    private async Task DownLoopAsync(TcpStream st)
    {
        var buf = new byte[ReadChunk];
        try
        {
            while (true)
            {
                await st.Credit.TakeAsync(ReadChunk, st.Cts.Token).ConfigureAwait(false);
                int n = await st.Net.ReadAsync(buf, st.Cts.Token).ConfigureAwait(false);
                st.Credit.Give(ReadChunk - n);
                if (n == 0)
                {
                    await SendAsync(MsgType.TcpClose, st.Id, new byte[] { 0 });
                    Interlocked.Exchange(ref st.DownDone, 1);
                    TryFinish(st);
                    return;
                }
                _stats.AddDown(n);
                await SendAsync(MsgType.TcpData, st.Id, buf.AsSpan(0, n).ToArray());
            }
        }
        catch (OperationCanceledException) { }
        catch
        {
            await AbortTcpAsync(st);
        }
    }

    private async Task AbortTcpAsync(TcpStream st)
    {
        if (Volatile.Read(ref st.Removed) == 0)
            await SendAsync(MsgType.TcpClose, st.Id, new byte[] { 1 });
        RemoveTcp(st);
    }

    private void TryFinish(TcpStream st)
    {
        if (Volatile.Read(ref st.UpDone) == 1 && Volatile.Read(ref st.DownDone) == 1) RemoveTcp(st);
    }

    private void RemoveTcp(TcpStream st)
    {
        if (Interlocked.Exchange(ref st.Removed, 1) == 1) return;
        _tcp.TryRemove(st.Id, out _);
        _stats.TcpDelta(-1);
        st.Cts.Cancel();
        st.Up.Writer.TryComplete();
        try { st.Client.Dispose(); } catch { }
    }

    // ---------------------------------------------------------------- UDP / DNS

    private static IPAddress? _dnsCache;
    private static long _dnsCacheTicks;

    /// <summary>The PC's own DNS server, so the phone resolves names exactly like the PC does.</summary>
    private static IPAddress PcDnsServer()
    {
        if (_dnsCache != null && Environment.TickCount64 - _dnsCacheTicks < 60000) return _dnsCache;
        IPAddress? found = null;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var props = nic.GetIPProperties();
                if (props.GatewayAddresses.Count == 0) continue;
                found = props.DnsAddresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
                if (found != null) break;
            }
        }
        catch { }
        _dnsCache = found ?? IPAddress.Parse("8.8.8.8");
        _dnsCacheTicks = Environment.TickCount64;
        return _dnsCache;
    }

    private async Task HandleUdpAsync(Frame f, bool dns)
    {
        var p = f.Payload;
        if (p.Length < 8) return;
        var header = p[..8];
        var dstIp = new IPAddress(p.AsSpan(2, 4));
        int dstPort = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6));
        var data = p[8..];

        IPEndPoint target;
        if (dns) target = new IPEndPoint(PcDnsServer(), 53);
        else
        {
            if (!IsAllowed(dstIp)) return;
            target = new IPEndPoint(dstIp, dstPort);
        }

        string key = (dns ? "d" : "u") + Convert.ToHexString(header);
        if (!_udp.TryGetValue(key, out var flow))
        {
            // Bound explicitly so the receive loop can start before the first datagram is sent.
            flow = new UdpFlow { Client = new UdpClient(new IPEndPoint(IPAddress.Any, 0)), Header = header, Dns = dns };
            if (!_udp.TryAdd(key, flow))
            {
                flow.Client.Dispose();
                if (!_udp.TryGetValue(key, out flow)) return;
            }
            else
            {
                _stats.UdpDelta(1);
                _ = UdpReceiveLoopAsync(key, flow);
            }
        }
        flow.LastUseTicks = Environment.TickCount64;
        try
        {
            _stats.AddUp(data.Length);
            await flow.Client.SendAsync(data, target, _cts.Token).ConfigureAwait(false);
        }
        catch { }
    }

    private async Task UdpReceiveLoopAsync(string key, UdpFlow flow)
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var r = await flow.Client.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                if (r.Buffer.Length > MsgPayloadLimit) continue;
                flow.LastUseTicks = Environment.TickCount64;
                var payload = new byte[8 + r.Buffer.Length];
                Buffer.BlockCopy(flow.Header, 0, payload, 0, 8);
                Buffer.BlockCopy(r.Buffer, 0, payload, 8, r.Buffer.Length);
                _stats.AddDown(r.Buffer.Length);
                await SendAsync(flow.Dns ? MsgType.DnsReply : MsgType.UdpData, 0, payload);
            }
        }
        catch { }
        finally
        {
            if (_udp.TryRemove(key, out _)) _stats.UdpDelta(-1);
            try { flow.Client.Dispose(); } catch { }
        }
    }

    private const int MsgPayloadLimit = SecureChannel.MaxPayload - 16;

    // ---------------------------------------------------------------- keep-alive & cleanup

    private async Task KeepAliveLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(10000, ct).ConfigureAwait(false);
                if (Environment.TickCount64 - _lastRx > 35000)
                {
                    _log($"{DeviceName}: אין תגובה, החיבור נסגר");
                    _cts.Cancel();
                    return;
                }
                await SendAsync(MsgType.Ping, 0, Array.Empty<byte>());

                long now = Environment.TickCount64;
                foreach (var kv in _udp)
                {
                    long idle = now - kv.Value.LastUseTicks;
                    if (idle > (kv.Value.Dns ? 15000 : 90000))
                    {
                        if (_udp.TryRemove(kv.Key, out _)) _stats.UdpDelta(-1);
                        try { kv.Value.Client.Dispose(); } catch { }
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        _cts.Cancel();
        foreach (var st in _tcp.Values) RemoveTcp(st);
        foreach (var kv in _udp)
        {
            if (_udp.TryRemove(kv.Key, out _)) _stats.UdpDelta(-1);
            try { kv.Value.Client.Dispose(); } catch { }
        }
        _ch.Dispose();
    }
}
