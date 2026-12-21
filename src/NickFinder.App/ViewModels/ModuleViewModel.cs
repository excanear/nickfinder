using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using NickFinder.App.Services;
using NickFinder.Core.Mojang;
using NickFinder.Core.Names;
using NickFinder.Core.Scanning;
using NickFinder.Core.Storage;

namespace NickFinder.App.ViewModels;

/// <summary>Um módulo de busca: nicks de um tamanho fixo (3, 4, 5 ou 6 caracteres).</summary>
public sealed partial class ModuleViewModel : ResultsViewModelBase
{
    private readonly ScanRunner _runner;
    private bool _loading;

    public ModuleViewModel(int length, AppServices services, Action<string> toast) : base(services, toast)
    {
        Length = length;
        _runner = services.CreateRunner(length);
        _runner.Updated += u => OnUi(() => OnUpdated(u));
        _runner.StateChanged += s => OnUi(() => HandleRunnerState(s));
        _runner.Notice += m => OnUi(() => Notice = m);
        _runner.Failed += ex => OnUi(() => Notice = $"A varredura parou: {ex.Message}");

        _loading = true;
        var job = _runner.Job;
        if (job is not null)
        {
            ApplySpec(job.Spec);
        }
        else
        {
            // 3 e 4: varrer tudo. 5 e 6: aleatório só com letras, que rende nicks mais bonitos mais rápido.
            SelectedModeIndex = length <= 4 ? 0 : 1;
            if (length >= 5) { Digits = false; Underscore = false; }
        }
        _loading = false;

        RefreshSpecPreview();
        RefreshJobState(job?.State ?? JobState.Idle);
        RefreshStats();
        Reload();
    }

    public int Length { get; }
    public string Title => $"{Length} caracteres";
    public string Subtitle => $"{Format.Number(NameSources.Count(new ScanSpec { Length = Length }))} combinações possíveis com a-z, 0-9 e _";

    protected override int? LengthFilter => Length;
    protected override string ExportFileName => $"nicks-{Length}-caracteres";

    // ---------- Configuração da busca ----------

    public string[] ModeOptions { get; } = ["Varrer tudo", "Aleatório", "Lista de palavras"];

    [ObservableProperty] private int _selectedModeIndex;
    [ObservableProperty] private bool _letters = true;
    [ObservableProperty] private bool _digits = true;
    [ObservableProperty] private bool _underscore = true;
    [ObservableProperty] private string _prefix = "";
    [ObservableProperty] private string _suffix = "";
    [ObservableProperty] private string _pattern = "";
    [ObservableProperty] private string _wordListPath = "";

    [ObservableProperty] private string _combinationsText = "";
    [ObservableProperty] private string _estimateText = "";
    [ObservableProperty] private string? _specError;

    public bool IsWordListMode => SelectedModeIndex == 2;
    public string ModeHint => SelectedModeIndex switch
    {
        0 => "Percorre todas as combinações em ordem alfabética.",
        1 => "Percorre todas as combinações em ordem embaralhada, sem repetir. Bom para achar nicks variados logo.",
        _ => "Verifica só as palavras de um arquivo .txt que tenham o tamanho certo.",
    };

    partial void OnSelectedModeIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsWordListMode));
        OnPropertyChanged(nameof(ModeHint));
        RefreshSpecPreview();
    }
    partial void OnLettersChanged(bool value) => RefreshSpecPreview();
    partial void OnDigitsChanged(bool value) => RefreshSpecPreview();
    partial void OnUnderscoreChanged(bool value) => RefreshSpecPreview();
    partial void OnPrefixChanged(string value) => RefreshSpecPreview();
    partial void OnSuffixChanged(string value) => RefreshSpecPreview();
    partial void OnPatternChanged(string value) => RefreshSpecPreview();
    partial void OnWordListPathChanged(string value) => RefreshSpecPreview();

    private ScanSpec BuildSpec() => new()
    {
        Length = Length,
        Mode = (ScanMode)SelectedModeIndex,
        Letters = Letters,
        Digits = Digits,
        Underscore = Underscore,
        Prefix = Prefix,
        Suffix = Suffix,
        Pattern = Pattern.Trim(),
        WordListPath = WordListPath,
    };

    private void ApplySpec(ScanSpec s)
    {
        SelectedModeIndex = (int)s.Mode;
        Letters = s.Letters;
        Digits = s.Digits;
        Underscore = s.Underscore;
        Prefix = s.Prefix;
        Suffix = s.Suffix;
        Pattern = s.Pattern;
        WordListPath = s.WordListPath;
    }

    private long _specCount;

    private void RefreshSpecPreview()
    {
        if (_loading) return;
        try
        {
            _specCount = NameSources.Count(BuildSpec());
            SpecError = null;
            CombinationsText = Format.Number(_specCount);
            EstimateText = Format.Duration(ScanRunner.Estimate(_specCount, Services.Client));
        }
        catch (SpecException ex)
        {
            _specCount = 0;
            SpecError = ex.Message;
            CombinationsText = "—";
            EstimateText = "—";
        }
        StartCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand]
    private void BrowseWordList()
    {
        var dialog = new OpenFileDialog { Filter = "Lista de palavras (*.txt)|*.txt|Todos os arquivos|*.*" };
        if (dialog.ShowDialog() == true) WordListPath = dialog.FileName;
    }

    [RelayCommand]
    private void ClearFilters()
    {
        Letters = Digits = Underscore = true;
        Prefix = Suffix = Pattern = "";
    }

    // ---------- Execução ----------

    [ObservableProperty] private JobState _state;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private string _progressText = "Nenhuma varredura iniciada";
    [ObservableProperty] private string _rateText = "—";
    [ObservableProperty] private string _etaText = "—";
    [ObservableProperty] private string? _notice;

    public bool IsRunning => State == JobState.Running;
    public bool CanResume => State == JobState.Paused;
    public string StateText => State switch
    {
        JobState.Running => "Em andamento",
        JobState.Paused => "Pausada",
        JobState.Completed => "Concluída",
        _ => "Pronta",
    };

    partial void OnStateChanged(JobState value)
    {
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(CanResume));
        OnPropertyChanged(nameof(StateText));
        StartCommand.NotifyCanExecuteChanged();
    }

    private bool CanStart() => !IsRunning && SpecError is null && _specCount > 0;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task Start()
    {
        var spec = BuildSpec();
        var estimate = ScanRunner.Estimate(_specCount, Services.Client);

        var job = _runner.Job;
        if (job is { State: JobState.Paused } && job.NextIndex > 0)
        {
            if (!await Confirm("Começar uma nova varredura?",
                    $"A varredura pausada ({Format.Number(job.NextIndex)} de {Format.Number(job.Total)}) será descartada. Os nicks já encontrados continuam salvos.",
                    "Começar do zero"))
                return;
        }

        if (estimate > TimeSpan.FromHours(24))
        {
            if (!await Confirm("Esta varredura é muito longa",
                    $"São {Format.Number(_specCount)} nomes. No ritmo atual ({Services.Settings.RequestsPerMinute:0} consultas por minuto, 10 nomes por consulta), " +
                    $"levaria cerca de {Format.Duration(estimate)}.\n\nDá para pausar e retomar quando quiser, inclusive depois de fechar o app. " +
                    (SelectedModeIndex == 1
                        ? "No modo Aleatório os nicks livres aparecem desde o começo; não é preciso terminar."
                        : "Para resultados mais rápidos, use filtros (só letras, padrão, prefixo) ou o modo Aleatório."),
                    "Iniciar mesmo assim"))
                return;
        }

        try
        {
            Notice = null;
            _runner.StartNew(spec);
        }
        catch (SpecException ex)
        {
            SpecError = ex.Message;
        }
    }

    [RelayCommand]
    private void Resume()
    {
        Notice = null;
        try
        {
            _runner.Resume();
        }
        catch (SpecException ex)
        {
            Notice = ex.Message;
        }
    }

    [RelayCommand]
    private async Task Pause()
    {
        Notice = "Pausando…";
        await _runner.PauseAsync();
        Notice = null;
    }

    public Task StopForExitAsync() => _runner.PauseAsync();

    public void ResetAfterClear()
    {
        _runner.Forget();
        State = JobState.Idle;
        Progress = 0;
        ProgressText = "Nenhuma varredura iniciada";
        RateText = EtaText = "—";
        Notice = null;
        RefreshStats();
        Reload();
    }

    // ---------- Estatísticas ----------

    [ObservableProperty] private long _freeCount;
    [ObservableProperty] private long _confirmedCount;
    [ObservableProperty] private long _takenCount;
    [ObservableProperty] private long _checkedCount;

    public string FreeText => Format.Number(FreeCount);
    public string TakenText => Format.Number(TakenCount);
    public string CheckedText => Format.Number(CheckedCount);
    public string ConfirmedText => ConfirmedCount > 0 ? $"{Format.Number(ConfirmedCount)} confirmados" : "nenhum confirmado ainda";

    partial void OnFreeCountChanged(long value) => OnPropertyChanged(nameof(FreeText));
    partial void OnConfirmedCountChanged(long value) => OnPropertyChanged(nameof(ConfirmedText));
    partial void OnTakenCountChanged(long value) => OnPropertyChanged(nameof(TakenText));
    partial void OnCheckedCountChanged(long value) => OnPropertyChanged(nameof(CheckedText));

    /// <summary>Avisa o menu lateral para atualizar o contador.</summary>
    public event Action? StatsChanged;

    public void RefreshStats()
    {
        var s = Services.Database.GetStats(Length);
        FreeCount = s.Free;
        ConfirmedCount = s.Confirmed;
        TakenCount = s.Taken;
        CheckedCount = s.Checked;
        StatsChanged?.Invoke();
    }

    // ---------- Eventos do motor ----------

    private void RefreshJobState(JobState state)
    {
        State = state;
        var job = _runner.Job;
        if (job is null) return;
        Progress = job.Total == 0 ? 0 : job.NextIndex * 100.0 / job.Total;
        ProgressText = $"{Format.Number(job.NextIndex)} de {Format.Number(job.Total)} ({Progress:0.##}%)";
        if (state != JobState.Running)
        {
            RateText = "—";
            EtaText = state == JobState.Completed ? "concluída" : Format.Duration(ScanRunner.Estimate(job.Total - job.NextIndex, Services.Client));
        }
    }

    private void HandleRunnerState(JobState state)
    {
        RefreshJobState(state);
        RefreshStats();
        if (state == JobState.Completed)
        {
            Notice = null;
            if (Services.Settings.NotifyOnComplete)
                Notifier.Show("Varredura concluída", $"{Title}: {Format.Number(FreeCount)} nicks livres encontrados.");
        }
    }

    private void OnUpdated(ScanUpdate u)
    {
        Progress = u.Total == 0 ? 0 : u.Done * 100.0 / u.Total;
        ProgressText = $"{Format.Number(u.Done)} de {Format.Number(u.Total)} ({Progress:0.##}%)";
        RateText = u.NamesPerMinute > 0 ? $"{Format.Number((long)u.NamesPerMinute)} nomes/min" : "calculando…";
        EtaText = Format.Duration(u.Eta);
        if (u.Batch.Count > 0 && Notice is not null && !Notice.StartsWith("Pausando")) Notice = null;

        foreach (var (name, status) in u.Batch)
        {
            CheckedCount++;
            if (status.IsFree()) FreeCount++;
            if (status == NameStatus.Available) ConfirmedCount++;
            if (status == NameStatus.Taken) TakenCount++;

            if (Shown.Contains(name))
            {
                var existing = Results.FirstOrDefault(r => r.Name == name);
                if (existing is not null) { existing.Status = status; existing.CheckedAt = DateTimeOffset.UtcNow; }
                continue;
            }
            if (Results.Count < MaxRows && Matches(name, status, false))
            {
                Results.Add(new NickItemViewModel(new NickRecord(name, status, DateTimeOffset.UtcNow, false)));
                Shown.Add(name);
            }
        }

        if (u.Batch.Any(b => b.Status.IsFree()))
        {
            UpdateInfo();
            StatsChanged?.Invoke();
        }

        // Login expirou durante a varredura.
        if (Services.Client.AccessToken is null && Services.Account.IsSignedIn)
            Services.Account.Expire("A sessão expirou durante a varredura. Entre novamente.");
    }

    // ---------- Utilidades ----------

    private static void OnUi(Action action) => Application.Current?.Dispatcher.BeginInvoke(action);

    private static async Task<bool> Confirm(string title, string text, string primary)
    {
        var box = new Wpf.Ui.Controls.MessageBox
        {
            Title = title,
            Content = new System.Windows.Controls.TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxWidth = 420 },
            PrimaryButtonText = primary,
            CloseButtonText = "Cancelar",
        };
        return await box.ShowDialogAsync() == Wpf.Ui.Controls.MessageBoxResult.Primary;
    }
}
