using System.Net;
using System.Text;
using NickFinder.Core.Mojang;
using NickFinder.Core.Scanning;

namespace NickFinder.Core.Tests;

public class MojangClientTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            return Task.FromResult(respond(request));
        }
    }

    private sealed class Settings(bool verify) : ICheckSettings
    {
        public bool VerifyWithAccount => verify;
        public int CacheHours => 0;
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode code = HttpStatusCode.OK) =>
        new(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Bulk_lookup_marks_returned_names_as_taken()
    {
        var handler = new FakeHandler(_ => Json("""[{"id":"1","name":"ABC"}]"""));
        var client = new MojangClient(new HttpClient(handler));
        client.PublicLimiter.RequestsPerMinute = 6000;

        var checker = new NameChecker(client, new Settings(false));
        var results = await checker.CheckBatchAsync(["abc", "xq_"], CancellationToken.None);

        Assert.Equal(NameStatus.Taken, results[0].Status);
        Assert.Equal(NameStatus.ProbablyAvailable, results[1].Status);
    }

    [Fact]
    public async Task Exact_check_with_token_upgrades_probably_free_names()
    {
        var handler = new FakeHandler(req => req.Method == HttpMethod.Post
            ? Json("[]")
            : Json(req.RequestUri!.AbsolutePath.Contains("/zzz/") ? """{"status":"NOT_ALLOWED"}""" : """{"status":"AVAILABLE"}"""));
        var client = new MojangClient(new HttpClient(handler)) { AccessToken = "token" };
        client.PublicLimiter.RequestsPerMinute = 6000;
        client.AuthLimiter.RequestsPerMinute = 6000;

        var checker = new NameChecker(client, new Settings(true));
        var results = await checker.CheckBatchAsync(["abc", "zzz"], CancellationToken.None);

        Assert.Equal(NameStatus.Available, results[0].Status);
        Assert.Equal(NameStatus.Blocked, results[1].Status);
        Assert.All(handler.Requests.Where(r => r.Method == HttpMethod.Get),
            r => Assert.Equal("Bearer", r.Headers.Authorization!.Scheme));
    }

    [Fact]
    public async Task Rate_limit_429_sets_cooldown()
    {
        var calls = 0;
        var handler = new FakeHandler(_ => ++calls == 1
            ? new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new(TimeSpan.FromMilliseconds(200)) } }
            : Json("[]"));
        var client = new MojangClient(new HttpClient(handler));
        client.PublicLimiter.RequestsPerMinute = 6000;

        var notices = new List<string>();
        var checker = new NameChecker(client, new Settings(false));
        checker.Notice += notices.Add;
        var results = await checker.CheckBatchAsync(["abc"], CancellationToken.None);

        Assert.Equal(2, calls);
        Assert.Single(notices);
        Assert.Equal(NameStatus.ProbablyAvailable, results[0].Status);
    }
}
