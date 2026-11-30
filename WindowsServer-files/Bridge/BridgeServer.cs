using BluetoothInternetBridge.Server.Protocol;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Rfcomm;
using Windows.Networking.Sockets;
using Windows.Storage.Streams;

namespace BluetoothInternetBridge.Server.Bridge;

public sealed record DeviceInfo(string Name, DateTime Since);

/// <summary>Publishes the RFCOMM service (SDP record), accepts phones, authenticates them and runs sessions.</summary>
public sealed class BridgeServer
{
    /// <summary>Same UUID as Proto.SERVICE_UUID in the Android app.</summary>
    public static readonly Guid ServiceUuid = Guid.Parse("7d0b1a56-3c2e-4e7a-9f4b-5b1d1c0a8e21");

    private RfcommServiceProvider? _provider;
    private StreamSocketListener? _listener;
    private string _secret = "";
    private readonly List<Session> _sessions = new();
    private readonly object _lock = new();

    public TrafficStats Stats { get; } = new();
    public bool IsRunning { get; private set; }

    public event Action<string>? Log;
    public event Action? DevicesChanged;

    public IReadOnlyList<DeviceInfo> Devices
    {
        get { lock (_lock) return _sessions.Select(s => new DeviceInfo(s.DeviceName, s.ConnectedAt)).ToList(); }
    }

    public async Task StartAsync(string normalizedSecret)
    {
        if (IsRunning) return;
        _secret = normalizedSecret;

        var provider = await RfcommServiceProvider.CreateAsync(RfcommServiceId.FromUuid(ServiceUuid));
        var listener = new StreamSocketListener();
        listener.ConnectionReceived += OnConnectionReceived;
        await listener.BindServiceNameAsync(provider.ServiceId.AsString(),
            SocketProtectionLevel.BluetoothEncryptionAllowNullAuthentication);

        // Standard SDP attribute 0x100 = service name.
        var w = new DataWriter { UnicodeEncoding = UnicodeEncoding.Utf8 };
        const string name = "Bluetooth Internet Bridge";
        w.WriteByte(0x25);
        w.WriteByte((byte)name.Length);
        w.WriteString(name);
        provider.SdpRawAttributes.Add(0x100, w.DetachBuffer());

        provider.StartAdvertising(listener, true);

        _provider = provider;
        _listener = listener;
        IsRunning = true;
        Log?.Invoke("השרת הופעל. ממתין לטלפון (הוא חייב להיות מצומד למחשב הזה).");
    }

    public void Stop()
    {
        if (!IsRunning) return;
        IsRunning = false;
        try { _provider?.StopAdvertising(); } catch { }
        try { _listener?.Dispose(); } catch { }
        _provider = null;
        _listener = null;
        List<Session> copy;
        lock (_lock) copy = _sessions.ToList();
        foreach (var s in copy) s.Dispose();
        Log?.Invoke("השרת נעצר.");
    }

    private async void OnConnectionReceived(StreamSocketListener sender, StreamSocketListenerConnectionReceivedEventArgs args)
    {
        var socket = args.Socket;
        string remote = "מכשיר לא מזוהה";
        try
        {
            var dev = await BluetoothDevice.FromHostNameAsync(socket.Information.RemoteHostName);
            if (dev != null && !string.IsNullOrWhiteSpace(dev.Name)) remote = dev.Name;
        }
        catch { }

        Log?.Invoke($"חיבור Bluetooth נכנס מ-{remote}");
        Session? session = null;
        try
        {
            var input = socket.InputStream.AsStreamForRead();
            var output = socket.OutputStream.AsStreamForWrite();
            var channel = new SecureChannel(input, output);

            using var hs = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var phoneName = await Handshake.ServerAsync(channel, _secret, hs.Token);
            if (phoneName == null)
            {
                Log?.Invoke($"{remote} נדחה: האימות נכשל (קוד צימוד שגוי).");
                channel.Dispose();
                return;
            }

            session = new Session(channel, phoneName, Stats, m => Log?.Invoke(m));
            lock (_lock) _sessions.Add(session);
            DevicesChanged?.Invoke();
            Log?.Invoke($"{phoneName} אומת. המנהרה המוצפנת פעילה.");
            await session.RunAsync();
        }
        catch (Exception ex)
        {
            Log?.Invoke($"{remote}: {ex.GetType().Name}");
        }
        finally
        {
            if (session != null)
            {
                lock (_lock) _sessions.Remove(session);
                Log?.Invoke($"{session.DeviceName} התנתק.");
                DevicesChanged?.Invoke();
            }
            try { socket.Dispose(); } catch { }
        }
    }
}
