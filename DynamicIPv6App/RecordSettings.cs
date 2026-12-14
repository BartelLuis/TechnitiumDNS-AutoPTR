using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DynamicIPv6App;

internal abstract record RecordSettings(DnsResourceRecordType Type, bool ServeWhenSigned)
{
    private const int HostLabelLength = 39;
    private sealed record Fields(string? Mode, string? TargetDomain, string?[]? AllowedPrefixes, string? SignedZone);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false
    };

    public abstract DnsResourceRecordData? Resolve(string name, string domain);

    public static RecordSettings Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new JsonException("APP record data must be a JSON object.");

        var fields = JsonSerializer.Deserialize<Fields>(json, JsonOptions);
        bool serveWhenSigned;
        switch (fields?.SignedZone)
        {
            case null:
            case "fail":
                serveWhenSigned = false;
                break;
            case "serve":
                serveWhenSigned = true;
                break;
            default:
                throw new JsonException("signedZone must be 'fail' or 'serve'.");
        }
        switch (fields?.Mode)
        {
            case "ptr":
                if (fields.AllowedPrefixes is { Length: 0 })
                    throw new JsonException("allowedPrefixes must contain at least one IPv6 network when present.");
                var domain = fields.TargetDomain;
                if (domain?.EndsWith('.') == true)
                    domain = domain[..^1];
                if (string.IsNullOrEmpty(domain) || domain.Length + 1 + HostLabelLength > 253 ||
                    !domain.Split('.').All(label => label.Length is > 0 and <= 63 &&
                        label[0] != '-' && label[^1] != '-' && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')))
                    throw new JsonException("targetDomain must be a DNS hostname with room for the IPv6 label.");
                if (fields.AllowedPrefixes is { } ptrPrefixes)
                    return new Reverse(domain.ToLowerInvariant(), Array.ConvertAll(ptrPrefixes, ParsePrefix), serveWhenSigned);
                return new Reverse(domain.ToLowerInvariant(), null, serveWhenSigned);

            case "aaaa":
                if (fields.TargetDomain is not null)
                    throw new JsonException("targetDomain is only valid when mode is 'ptr'.");
                if (fields.AllowedPrefixes is not { Length: > 0 } prefixes)
                    throw new JsonException("allowedPrefixes must contain at least one IPv6 network in CIDR notation.");
                return new Forward(Array.ConvertAll(prefixes, ParsePrefix), serveWhenSigned);

            default:
                throw new JsonException("mode must be 'ptr' or 'aaaa'.");
        }
    }

    private static IPNetwork ParsePrefix(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Any(char.IsWhiteSpace) || text.Contains('%') || text.Contains('[') ||
            !IPNetwork.TryParse(text, out var prefix) || prefix.BaseAddress.AddressFamily != AddressFamily.InterNetworkV6 ||
            !prefix.BaseAddress.Equals(IPAddress.Parse(text.AsSpan(0, text.IndexOf('/')))))
            throw new JsonException($"Invalid IPv6 network '{text}'; use a network address and prefix length.");
        return prefix;
    }

    private sealed record Reverse(string Target, IPNetwork[]? Prefixes, bool ServeWhenSigned)
        : RecordSettings(DnsResourceRecordType.PTR, ServeWhenSigned)
    {
        public override DnsResourceRecordData? Resolve(string name, string domain)
        {
            const string suffix = "ip6.arpa";
            if (name.Length != 64 + suffix.Length || !name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return null;

            Span<char> label = stackalloc char[HostLabelLength];
            Span<byte> address = stackalloc byte[16];
            address.Clear();
            for (int i = 0, pos = 0; i < 32; i++)
            {
                int source = 2 * (31 - i);
                if (name[source + 1] != '.' || !char.IsAsciiHexDigit(name[source]))
                    return null;
                if (i > 0 && i % 4 == 0)
                    label[pos++] = '-';
                char digit = char.ToLowerInvariant(name[source]);
                label[pos++] = digit;
                address[i / 2] |= (byte)(Uri.FromHex(digit) << (i % 2 == 0 ? 4 : 0));
            }
            if (Prefixes is not null)
            {
                var parsed = new IPAddress(address);
                if (!Array.Exists(Prefixes, prefix => prefix.Contains(parsed)))
                    return null;
            }
            return new DnsPTRRecordData($"{label}.{Target}");
        }
    }

    private sealed record Forward(IPNetwork[] Prefixes, bool ServeWhenSigned) : RecordSettings(DnsResourceRecordType.AAAA, ServeWhenSigned)
    {
        public override DnsResourceRecordData? Resolve(string name, string domain)
        {
            if (domain.Length == 0)
            {
                if (name.Length != HostLabelLength)
                    return null;
            }
            else if (name.Length != HostLabelLength + 1 + domain.Length || name[HostLabelLength] != '.' ||
                     !name.EndsWith(domain, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            Span<char> literal = stackalloc char[HostLabelLength];
            for (int i = 0; i < literal.Length; i++)
            {
                bool separator = i % 5 == 4;
                if (separator ? name[i] != '-' : !char.IsAsciiHexDigit(name[i]))
                    return null;
                literal[i] = separator ? ':' : name[i];
            }
            var address = IPAddress.Parse(literal);
            return Array.Exists(Prefixes, prefix => prefix.Contains(address)) ? new DnsAAAARecordData(address) : null;
        }
    }
}
