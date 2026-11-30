using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using BluetoothInternetBridge.Server.Bridge;
using BluetoothInternetBridge.Server.Protocol;

namespace BluetoothInternetBridge.Server;

public partial class MainWindow : Window
{
    private readonly BridgeServer _server = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private string _secret;
    private long _lastDown, _lastUp;

    public MainWindow()
    {
        InitializeComponent();
        _secret = SecretStore.LoadOrCreate();
        ShowSecret();
        IpText.Text = GetLocalAddresses();

        _server.Log += AppendLog;
        _server.DevicesChanged += () => Dispatcher.BeginInvoke(RefreshDevices);

        _timer.Tick += (_, _) => Tick();
        _timer.Start();
        Closing += (_, _) => _server.Stop();
    }

    private void ShowSecret() => SecretText.Text = Handshake.FormatSecret(_secret);

    private void AppendLog(string msg)
    {
        Dispatcher.BeginInvoke(() =>
        {
            LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
            LogBox.ScrollToEnd();
        });
    }

    private async void StartButton_Click(object sender, RoutedEventArgs e)
    {
        StartButton.IsEnabled = false;
        try
        {
            await _server.StartAsync(_secret);
            StopButton.IsEnabled = true;
            RegenButton.IsEnabled = false;
            SetStatus(true, "פועל - ממתין לטלפון");
        }
        catch (Exception ex)
        {
            StartButton.IsEnabled = true;
            AppendLog("לא ניתן להפעיל: " + ex.Message + " (האם ה-Bluetooth פועל?)");
            SetStatus(false, "עצור");
        }
    }

    private void StopButton_Click(object sender, RoutedEventArgs e)
    {
        _server.Stop();
        StopButton.IsEnabled = false;
        StartButton.IsEnabled = true;
        RegenButton.IsEnabled = true;
        SetStatus(false, "עצור");
        RefreshDevices();
    }

    private void CopyButton_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Handshake.FormatSecret(_secret)); AppendLog("קוד הצימוד הועתק."); } catch { }
    }

    private void RegenButton_Click(object sender, RoutedEventArgs e)
    {
        _secret = SecretStore.Regenerate();
        ShowSecret();
        AppendLog("נוצר קוד צימוד חדש. יש להקליד אותו שוב בטלפון.");
    }

    private void SetStatus(bool on, string text)
    {
        StatusDot.Fill = new SolidColorBrush(on ? Color.FromRgb(0x22, 0xC5, 0x5E) : Color.FromRgb(0x6B, 0x72, 0x80));
        StatusText.Text = text;
    }

    private void RefreshDevices()
    {
        DevicesList.Items.Clear();
        var devs = _server.Devices;
        foreach (var d in devs) DevicesList.Items.Add($"{d.Name}   (מאז {d.Since:HH:mm})");
        if (_server.IsRunning)
            SetStatus(true, devs.Count > 0 ? $"מחובר: {devs.Count} מכשירים" : "פועל - ממתין לטלפון");
    }

    private void Tick()
    {
        long down = _server.Stats.Down, up = _server.Stats.Up;
        DownSpeedText.Text = Speed(down - _lastDown);
        UpSpeedText.Text = Speed(up - _lastUp);
        _lastDown = down;
        _lastUp = up;
        TotalText.Text = $"{FormatSize(down)} / {FormatSize(up)}";
        FlowsText.Text = $"{_server.Stats.OpenTcp} / {_server.Stats.UdpFlows}";
        IpText.Text = GetLocalAddresses();
    }

    private static string Speed(long bytesPerSec) =>
        bytesPerSec >= 1024 * 1024 ? $"{bytesPerSec / 1048576.0:F2} MB/s" : $"{bytesPerSec / 1024.0:F1} KB/s";

    private static string FormatSize(long b) =>
        b >= 1L << 30 ? $"{b / 1073741824.0:F2} GB" : b >= 1L << 20 ? $"{b / 1048576.0:F1} MB" : $"{b / 1024.0:F0} KB";

    private static string GetLocalAddresses()
    {
        try
        {
            var list = new List<string>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var props = nic.GetIPProperties();
                if (props.GatewayAddresses.Count == 0) continue;
                foreach (var ua in props.UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork) list.Add(ua.Address.ToString());
            }
            return list.Count > 0 ? string.Join(", ", list) : "לא זוהה חיבור לאינטרנט";
        }
        catch
        {
            return "לא ידוע";
        }
    }
}
