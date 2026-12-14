using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DynamicIPv6App;

public sealed class App : IDnsApplication, IDnsAppRecordRequestHandler
{
    private const int MaxCachedEntries = 1024;
    private readonly ConcurrentDictionary<string, RecordSettings?> _configs = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (DnsResourceRecord Soa, DateTime Expires)> _soaCache =
        new(StringComparer.OrdinalIgnoreCase);
    private IDnsServer? _server;

    public string Description => "Publishes matching IPv6 PTR and AAAA records for configured networks.";

    public string ApplicationRecordDataTemplate => """
        {
          "mode": "aaaa",
          "allowedPrefixes": ["2001:db8::/64"]
        }
        """;

    public Task InitializeAsync(IDnsServer dnsServer, string? config)
    {
        ArgumentNullException.ThrowIfNull(dnsServer);
        _server = dnsServer;
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        _configs.Clear();
        _soaCache.Clear();
    }

    public async Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP,
        DnsTransportProtocol protocol, bool isRecursionAllowed, string zoneName, string appRecordName,
        uint appRecordTtl, string appRecordData)
    {
        var server = _server ?? throw new InvalidOperationException("DNS app is not initialized.");
        if (request.Question.Count == 0)
            return null;

        var question = request.Question[0];
        DnsDatagram Reply(DnsResponseCode code, IReadOnlyList<DnsResourceRecord>? answer = null,
            IReadOnlyList<DnsResourceRecord>? authority = null) =>
            new(request.Identifier, true, request.OPCODE, true, false, request.RecursionDesired,
                isRecursionAllowed, false, request.CheckingDisabled, code, request.Question, answer, authority);

        var configKey = appRecordData ?? string.Empty;
        if (!_configs.TryGetValue(configKey, out var settings))
        {
            try
            {
                settings = RecordSettings.Parse(appRecordData);
            }
            catch (JsonException ex)
            {
                server.WriteLog($"Invalid DynamicIPv6App record '{Sanitize(appRecordName)}': {Sanitize(ex.Message)}");
                settings = null;
            }
            if (_configs.Count >= MaxCachedEntries)
                _configs.Clear();
            _configs[configKey] = settings;
        }

        if (settings is null)
            return Reply(DnsResponseCode.ServerFailure);

        var code = DnsResponseCode.NoError;
        if (question.Class == DnsClass.IN)
        {
            var domain = appRecordName.StartsWith("*.", StringComparison.Ordinal) ? appRecordName[2..] : zoneName;
            var data = settings.Resolve(question.Name, domain);
            if (data is null)
                code = DnsResponseCode.NxDomain;
            else if (question.Type == settings.Type)
                return Reply(code, [new(question.Name, question.Type, DnsClass.IN, appRecordTtl, data)]);
        }

        // Never re-enter this handler if it was mistakenly installed on a zone without an SOA.
        if (question.Type == DnsResourceRecordType.SOA && question.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
            return null;

        if (!_soaCache.TryGetValue(zoneName, out var cached) || cached.Expires < DateTime.UtcNow)
        {
            var soa = await server.DirectQueryAsync(new DnsQuestionRecord(zoneName, DnsResourceRecordType.SOA, DnsClass.IN));
            if (soa.RCODE != DnsResponseCode.NoError || soa.Answer.Count != 1 ||
                soa.Answer[0].Type != DnsResourceRecordType.SOA ||
                !soa.Answer[0].Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
            {
                server.WriteLog($"DynamicIPv6App: cannot obtain the authoritative SOA for '{Sanitize(zoneName)}'.");
                return Reply(DnsResponseCode.ServerFailure);
            }
            cached = (soa.Answer[0], DateTime.UtcNow.AddSeconds(Math.Min(Math.Max(soa.Answer[0].TTL, 5u), 60u)));
            if (_soaCache.Count >= MaxCachedEntries)
                _soaCache.Clear();
            _soaCache[zoneName] = cached;
        }
        return Reply(code, authority: [cached.Soa]);
    }

    private static string Sanitize(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;
        var buffer = new char[value.Length];
        var length = 0;
        foreach (var c in value)
        {
            if (!char.IsControl(c))
                buffer[length++] = c;
        }
        var cleaned = new string(buffer, 0, length);
        return cleaned.Length <= 256 ? cleaned : cleaned[..256];
    }
}
