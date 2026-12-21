using System.ComponentModel;
using System.Windows.Input;
using NickFinder.App.ViewModels;
using Wpf.Ui.Controls;

namespace NickFinder.App;

public partial class MainWindow : FluentWindow
{
    private readonly MainViewModel _vm;
    private bool _closing;

    public MainWindow(MainViewModel vm)
    {
        _vm = vm;
        DataContext = vm;
        InitializeComponent();
    }

    private void Account_Click(object sender, System.Windows.RoutedEventArgs e) => _vm.Navigate(_vm.SettingsItem);

    protected override async void OnClosing(CancelEventArgs e)
    {
        // Pausa as varreduras e salva o progresso antes de fechar.
        if (_closing || !_vm.AnyRunning) return;
        e.Cancel = true;
        _closing = true;
        await _vm.ShutdownAsync();
        // Fecha depois que o evento atual termina (não dá para chamar Close dentro do OnClosing).
        _ = Dispatcher.BeginInvoke(Close);
    }
}
