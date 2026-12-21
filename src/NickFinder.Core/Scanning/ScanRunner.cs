using NickFinder.Core.Mojang;
using NickFinder.Core.Names;
using NickFinder.Core.Storage;

namespace NickFinder.Core.Scanning;

public sealed record ScanUpdate(
    long Done,
    long Total,
    IReadOnlyList<(string Name, NameStatus Status)> Batch,
    double NamesPerMinute,
    TimeSpan? Eta);

/// <summary>
/// Executa a varredura de um módulo (um tamanho de nick) em segundo plano.
/// O progresso fica salvo no banco a cada lote, então dá para fechar o app e retomar depois.
/// </summary>
public sealed class ScanRunner(int length, NickDatabase db, NameChecker checker, MojangClient client, ICheckSettings settings)
{
    private const int PeekSize = 200;

    private CancellationTokenSource? _cts;
    private Task? _task;
    private readonly Queue<(DateTimeOffset At, int Count)> _history = new();

    public int Length { get; } = length;
    // Um job salvo como "em andamento" significa que o app fechou no meio: trata como pausado.
    public ScanJob? Job { get; private set; } = AsPaused(db.GetJob(length));

    private static ScanJob? AsPaused(ScanJob? job)
    {
        if (job is { State: JobState.Running }) job.State = JobState.Paused;
        return job;
    }
    public bool IsRunning => _task is { IsCompleted: false };

    public event Action<ScanUpdate>? Updated;
    public event Action<JobState>? StateChanged;
    public event Action<string>? Notice;
    public event Action<Exception>? Failed;

    /// <summary>Começa uma varredura nova, descartando o progresso anterior deste módulo.</summary>
    public void StartNew(ScanSpec spec)
    {
        if (IsRunning) throw new InvalidOperationException("Já existe uma varredura em andamento.");
        spec = spec with { Length = Length };
        var seed = Random.Shared.NextInt64(1, long.MaxValue);
        var source = NameSources.Create(spec, seed);
        if (source.Total == 0) throw new SpecException("Nenhum nome corresponde aos filtros.");

        Job = new ScanJob
        {
            Length = Length,
            Spec = spec,
            Seed = seed,
            Total = source.Total,
            NextIndex = 0,
            State = JobState.Running,
            StartedAt = DateTimeOffset.UtcNow,
        };
        db.SaveJob(Job);
        Run(source);
    }

    /// <summary>Esquece o job em memória (depois que o histórico foi apagado do banco).</summary>
    public void Forget()
    {
        if (!IsRunning) Job = null;
    }

    public void Resume()
    {
        if (IsRunning || Job is null || Job.State == JobState.Completed) return;
        var source = NameSources.Create(Job.Spec, Job.Seed);
        Job.State = JobState.Running;
        db.SaveJob(Job);
        Run(source);
    }

    public async Task PauseAsync()
    {
        if (!IsRunning) return;
        _cts?.Cancel();
        try
        {
            await _task!.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>Tempo estimado para verificar <paramref name="names"/> nomes no ritmo configurado.</summary>
    public static TimeSpan Estimate(long names, MojangClient client)
    {
        var requests = Math.Ceiling(names / (double)MojangClient.BulkLimit);
        var seconds = requests * client.PublicLimiter.Interval.TotalSeconds;
        return TimeSpan.FromSeconds(Math.Min(seconds, TimeSpan.MaxValue.TotalSeconds / 2));
    }

    private void Run(INameSource source)
    {
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _history.Clear();
        checker.Notice += OnNotice;
        StateChanged?.Invoke(JobState.Running);
        _task = Task.Run(() => LoopAsync(source, ct), ct).ContinueWith(t =>
        {
            checker.Notice -= OnNotice;
            var job = Job!;
            if (t.IsFaulted && t.Exception!.InnerException is not OperationCanceledException)
            {
                job.State = JobState.Paused;
                db.SaveJob(job);
                Failed?.Invoke(t.Exception.InnerException!);
            }
            else if (job.NextIndex >= job.Total)
            {
                job.State = JobState.Completed;
                db.SaveJob(job);
            }
            else
            {
                job.State = JobState.Paused;
                db.SaveJob(job);
            }
            StateChanged?.Invoke(job.State);
        }, TaskScheduler.Default);
    }

    private void OnNotice(string message) => Notice?.Invoke($"[{Length} caracteres] {message}");

    private async Task LoopAsync(INameSource source, CancellationToken ct)
    {
        var job = Job!;
        while (job.NextIndex < job.Total)
        {
            ct.ThrowIfCancellationRequested();

            // Pega os próximos nomes e pula os que já foram verificados recentemente.
            long idx = job.NextIndex;
            long end = Math.Min(job.Total, idx + PeekSize);
            var peek = new List<string>((int)(end - idx));
            for (long i = idx; i < end; i++) peek.Add(source.GetName(i));

            var since = DateTimeOffset.UtcNow.AddHours(-Math.Max(0, CacheHours()));
            var recent = CacheHours() > 0 ? db.GetRecentlyChecked(peek, since) : [];

            var batch = new List<string>(MojangClient.BulkLimit);
            foreach (var name in peek)
            {
                idx++;
                if (recent.Contains(name)) continue;
                batch.Add(name);
                if (batch.Count == MojangClient.BulkLimit) break;
            }

            List<(string Name, NameStatus Status)> results = [];
            if (batch.Count > 0)
            {
                results = await checker.CheckBatchAsync(batch, ct).ConfigureAwait(false);
                db.SaveResults(results);
            }

            job.NextIndex = idx;
            db.SaveJob(job);

            Track(batch.Count);
            Updated?.Invoke(new ScanUpdate(job.NextIndex, job.Total, results, Rate(), Eta(job)));
        }
    }

    private int CacheHours() => settings.CacheHours;

    private void Track(int checkedNames)
    {
        var now = DateTimeOffset.UtcNow;
        _history.Enqueue((now, checkedNames));
        while (_history.Count > 0 && now - _history.Peek().At > TimeSpan.FromMinutes(2)) _history.Dequeue();
    }

    private double Rate()
    {
        if (_history.Count < 2) return 0;
        var span = (_history.Last().At - _history.Peek().At).TotalMinutes;
        return span <= 0 ? 0 : _history.Skip(1).Sum(h => h.Count) / span;
    }

    private TimeSpan? Eta(ScanJob job)
    {
        var remaining = job.Total - job.NextIndex;
        var rate = Rate();
        if (rate > 0) return TimeSpan.FromMinutes(Math.Min(remaining / rate, TimeSpan.MaxValue.TotalMinutes / 2));
        return Estimate(remaining, client);
    }
}
