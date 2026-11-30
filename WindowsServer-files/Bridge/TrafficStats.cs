namespace BluetoothInternetBridge.Server.Bridge;

/// <summary>Only byte counters are kept. No hostnames, addresses or content are recorded anywhere.</summary>
public sealed class TrafficStats
{
    private long _down, _up;
    private int _tcpOpen, _udpFlows;

    /// <summary>Bytes received from the Internet and sent to the phone.</summary>
    public long Down => Interlocked.Read(ref _down);

    /// <summary>Bytes received from the phone and sent to the Internet.</summary>
    public long Up => Interlocked.Read(ref _up);

    public int OpenTcp => Volatile.Read(ref _tcpOpen);
    public int UdpFlows => Volatile.Read(ref _udpFlows);

    public void AddDown(int n) => Interlocked.Add(ref _down, n);
    public void AddUp(int n) => Interlocked.Add(ref _up, n);
    public void TcpDelta(int d) => Interlocked.Add(ref _tcpOpen, d);
    public void UdpDelta(int d) => Interlocked.Add(ref _udpFlows, d);
}
