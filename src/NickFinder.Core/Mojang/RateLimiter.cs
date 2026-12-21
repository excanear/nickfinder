namespace NickFinder.Core.Mojang;

/// <summary>
/// Limita a quantidade de requisições por minuto e aplica espera extra quando a API responde 429.
/// Uma instância é compartilhada por todas as varreduras, porque o limite da Mojang é por IP.
/// </summary>
public sealed class RateLimiter
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTimeOffset _nextSlot = DateTimeOffset.MinValue;
    private DateTimeOffset _cooldownUntil = DateTimeOffset.MinValue;
    private int _consecutive429;

    public RateLimiter(double requestsPerMinute) => RequestsPerMinute = requestsPerMinute;

    public double RequestsPerMinute
    {
        get => _rpm;
        set => _rpm = Math.Clamp(value, 1, 6000);
    }
    private double _rpm;

    public TimeSpan Interval => TimeSpan.FromMinutes(1 / RequestsPerMinute);

    /// <summary>Quando o limite foi atingido, até que horas o app fica esperando.</summary>
    public DateTimeOffset? CooldownUntil => _cooldownUntil > DateTimeOffset.UtcNow ? _cooldownUntil : null;

    public async Task WaitAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var start = Max(now, Max(_nextSlot, _cooldownUntil));
            var delay = start - now;
            if (delay > TimeSpan.Zero)
                await Task.Delay(delay, ct).ConfigureAwait(false);
            _nextSlot = start + Interval;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Chamado quando a API responde 429: espera <paramref name="retryAfter"/> ou um tempo crescente.</summary>
    public TimeSpan ReportTooManyRequests(TimeSpan? retryAfter)
    {
        _consecutive429++;
        var wait = retryAfter ?? TimeSpan.FromSeconds(Math.Min(30 * Math.Pow(2, _consecutive429 - 1), 600));
        _cooldownUntil = DateTimeOffset.UtcNow + wait;
        return wait;
    }

    public void ReportSuccess() => _consecutive429 = 0;

    private static DateTimeOffset Max(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;
}
