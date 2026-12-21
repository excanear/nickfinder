using System.IO;
using System.Windows;
using System.Windows.Threading;
using NickFinder.App.Services;
using NickFinder.App.ViewModels;

namespace NickFinder.App;

public partial class App : Application
{
    private static Mutex? _singleInstance;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Uma instância só: duas varreduras em paralelo dividiriam o mesmo limite de IP.
        _singleInstance = new Mutex(true, "NickFinder.SingleInstance", out var isNew);
        if (!isNew)
        {
            System.Windows.MessageBox.Show("O NickFinder já está aberto.", "NickFinder");
            Shutdown();
            return;
        }

        DispatcherUnhandledException += OnUnhandled;

        var services = AppServices.Create();
        ThemeService.Apply();

        var vm = new MainViewModel(services);
        var window = new MainWindow(vm);
        MainWindow = window;
        window.Show();

        await services.Account.InitializeAsync();
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(AppSettings.DataFolder);
            File.AppendAllText(Path.Combine(AppSettings.DataFolder, "erros.log"), $"[{DateTime.Now:s}] {e.Exception}\n\n");
        }
        catch (Exception)
        {
        }
        System.Windows.MessageBox.Show($"Ocorreu um erro inesperado:\n\n{e.Exception.Message}", "NickFinder",
            MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _singleInstance?.Dispose();
        base.OnExit(e);
    }
}
