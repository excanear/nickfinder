using Microsoft.Toolkit.Uwp.Notifications;

namespace NickFinder.App.Services;

/// <summary>Notificações do Windows (central de ações).</summary>
public static class Notifier
{
    public static void Show(string title, string text)
    {
        try
        {
            new ToastContentBuilder().AddText(title).AddText(text).Show();
        }
        catch (Exception)
        {
            // Notificações desativadas no sistema: ignora.
        }
    }
}
