using BluetoothInternetBridge.Server.Protocol;

namespace BluetoothInternetBridge.Server.Bridge;

/// <summary>Stores only the pairing code, in the current user's AppData folder.</summary>
public static class SecretStore
{
    private static string FilePath
    {
        get
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "BluetoothInternetBridge");
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "pairing-code.txt");
        }
    }

    public static string LoadOrCreate()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var s = Handshake.NormalizeSecret(File.ReadAllText(FilePath));
                if (s.Length == 20) return s;
            }
        }
        catch { }
        return Regenerate();
    }

    public static string Regenerate()
    {
        var s = Handshake.GenerateSecret();
        try { File.WriteAllText(FilePath, s); } catch { }
        return s;
    }
}
