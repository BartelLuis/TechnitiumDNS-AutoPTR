using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DynamicIPv6App;

public sealed class App : IDnsApplication, IDnsAppRecordRequestHandler
{
    private const int MaxCachedConfigs = 1024;
    private readonly ConcurrentDictionary<string, RecordSettings?> _configs = new(StringComparer.Ordinal);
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

    public void Dispose() => _configs.Clear();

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
                server.WriteLog($"Invalid DynamicIPv6App record '{appRecordName}': {ex.Message}");
                settings = null;
            }
            if (_configs.Count >= MaxCachedConfigs)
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

        var soa = await server.DirectQueryAsync(new DnsQuestionRecord(zoneName, DnsResourceRecordType.SOA, DnsClass.IN));
        if (soa.RCODE != DnsResponseCode.NoError || soa.Answer.Count != 1 ||
            soa.Answer[0].Type != DnsResourceRecordType.SOA ||
            !soa.Answer[0].Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
        {
            server.WriteLog($"DynamicIPv6App: cannot obtain the authoritative SOA for '{zoneName}'.");
            return Reply(DnsResponseCode.ServerFailure);
        }
        return Reply(code, authority: soa.Answer);
    }
}
