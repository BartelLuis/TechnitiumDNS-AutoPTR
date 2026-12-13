using System.IO.Compression;
using System.Net;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

const string appName = "DynamicIPv6App";
const string forward = "v6.example.net";
const string reverse = "b.1.0.8.a.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
const string host = "2001-0db8-000a-801b-0000-0000-0000-1234." + forward;
const string ptrJson = """{"mode":"ptr","targetDomain":"v6.example.net."}""";
const string aaaaJson = """{"mode":"aaaa","allowedPrefixes":["2001:db8:a:801b::/64","2001:db8::8/125"]}""";

using var package = File.OpenRead(args.Single());
using (var zip = new ZipArchive(package, ZipArchiveMode.Read, leaveOpen: true))
{
    Check(zip.Entries.Select(e => e.FullName).Order(StringComparer.Ordinal).SequenceEqual(
        new[] { "DynamicIPv6App.deps.json", "DynamicIPv6App.dll", "LICENSE" }), "ZIP contents");
}
package.Position = 0;

var temp = Directory.CreateTempSubdirectory("DynamicIPv6App-tests-");
try
{
    await using var log = new LogManager(true, temp.FullName);
    await using var server = new DnsServer(temp.FullName, temp.FullName, [new IPEndPoint(IPAddress.Loopback, 0)], log, "ns.example.test");
    var app = await server.DnsApplicationManager.InstallApplicationAsync(appName, package);
    Check(app.DnsAppRecordRequestHandlers.ContainsKey("DynamicIPv6App.App"), "Installed handler");
    var zones = server.AuthZoneManager;
    zones.CreatePrimaryZone(forward);
    zones.CreatePrimaryZone(reverse);
    void SetApp(string zone, string owner, string json) =>
        zones.SetRecord(zone, new DnsResourceRecord(owner, DnsResourceRecordType.APP, DnsClass.IN, 3600,
            new DnsApplicationRecordData(appName, "DynamicIPv6App.App", json)));
    SetApp(forward, "*." + forward, aaaaJson);
    SetApp(reverse, "*." + reverse, ptrJson);

    async Task<DnsDatagram> Query(string name, DnsResourceRecordType type)
    {
        var q = new DnsQuestionRecord(name, type, DnsClass.IN);
        var req = new DnsDatagram(1029, false, DnsOpcode.StandardQuery, false, false, false, false, false, false,
            DnsResponseCode.NoError, [q]);
        var res = await server.DirectQueryAsync(req);
        Check(res.Identifier == req.Identifier && res.IsResponse && res.Question.Single().Equals(q), $"Response header: {name}");
        return res;
    }

    async Task ExpectAnswer(string name, DnsResourceRecordType type, string expected, uint ttl = 3600)
    {
        var res = await Query(name, type);
        Check(res.AuthoritativeAnswer && res.RCODE == DnsResponseCode.NoError && res.Answer.Count == 1,
            $"{type} {name}: expected one answer, got {res.RCODE} ({res.Answer.Count})");
        var rr = res.Answer[0];
        string? value = rr.RDATA switch { DnsPTRRecordData p => p.Domain, DnsAAAARecordData a => a.Address.ToString(), _ => null };
        Check(rr.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && rr.Type == type &&
            rr.Class == DnsClass.IN && rr.TTL == ttl && value == expected, $"{type} {name}: got {value}, TTL {rr.TTL}");
    }

    async Task ExpectNegative(string name, DnsResourceRecordType type, DnsResponseCode code, string zone)
    {
        var res = await Query(name, type);
        Check(res.AuthoritativeAnswer && res.RCODE == code && res.Answer.Count == 0 &&
            res.Authority.Any(rr => rr.Type == DnsResourceRecordType.SOA && rr.Name == zone),
            $"{type} {name}: expected {code} with SOA, got {res.RCODE} ({res.Answer.Count})");
    }

    const string ip = "2001:db8:a:801b::1234";
    await ExpectAnswer(ReverseName(ip), DnsResourceRecordType.PTR, host);
    await ExpectAnswer(host.ToUpperInvariant(), DnsResourceRecordType.AAAA, ip);
    Console.WriteLine("OK: wildcard PTR -> AAAA round trip, case, TTL and authority");

    await ExpectNegative("2001-0db8-0000-0000-0000-0000-0000-0001." + forward, DnsResourceRecordType.AAAA, DnsResponseCode.NxDomain, forward);
    await ExpectNegative("foo-bar." + forward, DnsResourceRecordType.AAAA, DnsResponseCode.NxDomain, forward);
    await ExpectNegative("extra." + host, DnsResourceRecordType.AAAA, DnsResponseCode.NxDomain, forward);
    await ExpectNegative(host.Replace("-801b", "-801g"), DnsResourceRecordType.AAAA, DnsResponseCode.NxDomain, forward);
    await ExpectNegative(ReverseName(ip)[2..], DnsResourceRecordType.PTR, DnsResponseCode.NxDomain, reverse);
    await ExpectNegative("g" + ReverseName(ip)[1..], DnsResourceRecordType.PTR, DnsResponseCode.NxDomain, reverse);
    await ExpectNegative(host, DnsResourceRecordType.TXT, DnsResponseCode.NoError, forward);
    await ExpectNegative(ReverseName(ip), DnsResourceRecordType.AAAA, DnsResponseCode.NoError, reverse);
    await ExpectAnswer("2001-0db8-0000-0000-0000-0000-0000-000f." + forward, DnsResourceRecordType.AAAA, "2001:db8::f");
    await ExpectNegative("2001-0db8-0000-0000-0000-0000-0000-0010." + forward, DnsResourceRecordType.AAAA, DnsResponseCode.NxDomain, forward);
    Console.WriteLine("OK: invalid names, foreign prefix, bit-level /125 boundary, NXDOMAIN vs NODATA with zone SOA");

    string overrideName = ReverseName("2001:db8:a:801b::25");
    zones.SetRecord(reverse, new DnsResourceRecord(overrideName, DnsResourceRecordType.PTR, DnsClass.IN, 90, new DnsPTRRecordData("mx01.example.test")));
    await ExpectAnswer(overrideName, DnsResourceRecordType.PTR, "mx01.example.test", 90);
    await ExpectAnswer(ReverseName(ip), DnsResourceRecordType.PTR, host);
    await ExpectAnswer(ReverseName("2001:db8:a:801b::24"), DnsResourceRecordType.PTR,
        "2001-0db8-000a-801b-0000-0000-0000-0024." + forward);
    const string staticHost = "2001-0db8-000a-801b-0000-0000-0000-0025." + forward;
    zones.SetRecord(forward, new DnsResourceRecord(staticHost, DnsResourceRecordType.AAAA, DnsClass.IN, 91, new DnsAAAARecordData(IPAddress.Parse("2001:db8::99"))));
    await ExpectAnswer(staticHost, DnsResourceRecordType.AAAA, "2001:db8::99", 91);
    Console.WriteLine("OK: static PTR and AAAA win; neighboring IPv6 address still resolves dynamically");

    foreach (string bad in new[] { "[]", """{"mode":"bad"}""", """{"mode":"aaaa","allowedPrefixes":[]}""",
        """{"mode":"aaaa","allowedPrefixes":["2001:db8::1/64"]}""",
        """{"mode":"aaaa","allowedPrefixes":["2001:db8:a:801b::/64","192.0.2.0/24"]}""" })
    {
        SetApp(forward, "*." + forward, bad);
        Check((await Query(host, DnsResourceRecordType.AAAA)).RCODE == DnsResponseCode.ServerFailure, "Invalid config must fail closed");
    }
    SetApp(forward, "*." + forward, """{"mode":"aaaa","allowedPrefixes":["2001:db8::f/128"]}""");
    await ExpectNegative(host, DnsResourceRecordType.AAAA, DnsResponseCode.NxDomain, forward);
    await ExpectAnswer("2001-0db8-0000-0000-0000-0000-0000-000f." + forward, DnsResourceRecordType.AAAA, "2001:db8::f");
    SetApp(forward, "*." + forward, aaaaJson);
    await ExpectAnswer(host, DnsResourceRecordType.AAAA, ip);
    SetApp(reverse, "*." + reverse, """{"mode":"ptr","targetDomain":"v6..example"}""");
    Check((await Query(ReverseName(ip), DnsResourceRecordType.PTR)).RCODE == DnsResponseCode.ServerFailure, "Invalid PTR target");
    SetApp(reverse, "*." + reverse, ptrJson);
    await ExpectAnswer(ReverseName(ip), DnsResourceRecordType.PTR, host);
    Console.WriteLine("OK: invalid configuration returns SERVFAIL; corrected APP data takes effect without restart");
}
finally
{
    temp.Delete(recursive: true);
}

static string ReverseName(string ip) =>
    string.Join(".", Convert.ToHexString(IPAddress.Parse(ip).GetAddressBytes()).ToLowerInvariant().Reverse()) + ".ip6.arpa";

static void Check(bool success, string message)
{
    if (!success) throw new InvalidOperationException(message);
}
