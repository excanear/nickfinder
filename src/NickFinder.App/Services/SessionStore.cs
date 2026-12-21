using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NickFinder.App.Services;

public sealed record StoredSession(string AccessToken, DateTimeOffset ExpiresAt, string? RefreshToken, string? ProfileName, bool Manual);

/// <summary>Guarda a sessão criptografada com o DPAPI do Windows (só o seu usuário consegue ler).</summary>
public static class SessionStore
{
    private static string FilePath => Path.Combine(AppSettings.DataFolder, "session.bin");

    public static StoredSession? Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return null;
            var bytes = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), null, DataProtectionScope.CurrentUser);
            return JsonSerializer.Deserialize<StoredSession>(Encoding.UTF8.GetString(bytes));
        }
        catch (Exception)
        {
            return null;
        }
    }

    public static void Save(StoredSession session)
    {
        Directory.CreateDirectory(AppSettings.DataFolder);
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(session));
        File.WriteAllBytes(FilePath, ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
    }

    public static void Clear()
    {
        if (File.Exists(FilePath)) File.Delete(FilePath);
    }
}
