using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DynamicIPv6App;

public sealed class App : IDnsApplication, IDnsAppRecordRequestHandler
{
    private readonly ConcurrentDictionary<string, (string Data, RecordSettings? Settings)> _records =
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
        _server = dnsServer;
        return Task.CompletedTask;
    }

    public void Dispose() => _records.Clear();

    public async Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP,
        DnsTransportProtocol protocol, bool isRecursionAllowed, string zoneName, string appRecordName,
        uint appRecordTtl, string appRecordData)
    {
        var server = _server ?? throw new InvalidOperationException("DNS app is not initialized.");
        var question = request.Question[0];
        DnsDatagram Reply(DnsResponseCode code, IReadOnlyList<DnsResourceRecord>? answer = null,
            IReadOnlyList<DnsResourceRecord>? authority = null) =>
            new(request.Identifier, true, request.OPCODE, true, false, request.RecursionDesired,
                isRecursionAllowed, false, request.CheckingDisabled, code, request.Question, answer, authority);

        if (!_records.TryGetValue(appRecordName, out var entry) || entry.Data != appRecordData)
        {
            try
            {
                entry = (appRecordData, RecordSettings.Parse(appRecordData));
            }
            catch (JsonException ex)
            {
                server.WriteLog($"Invalid DynamicIPv6App record '{appRecordName}': {ex.Message}");
                entry = (appRecordData, null);
            }
            _records[appRecordName] = entry;
        }

        if (entry.Settings is null)
            return Reply(DnsResponseCode.ServerFailure);

        var code = DnsResponseCode.NoError;
        if (question.Class == DnsClass.IN && question.Type == entry.Settings.Type)
        {
            var data = entry.Settings.Resolve(question.Name, zoneName);
            if (data is not null)
                return Reply(code, [new(question.Name, question.Type, DnsClass.IN, appRecordTtl, data)]);
            code = DnsResponseCode.NxDomain;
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
