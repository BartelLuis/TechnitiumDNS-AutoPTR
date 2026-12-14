# DynamicIPv6App für Technitium DNS Server

[![Build and test](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/actions/workflows/build.yml)
[![Security audit](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/actions/workflows/security.yml)
[![Dependabot](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/security/dependabot)
[![Release](https://img.shields.io/badge/release-v0.2.0--beta.1-blue.svg)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/releases)
[![Letzter Commit](https://img.shields.io/github/last-commit/BartelLuis/TechnitiumDNS-AutoPTR)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/commits/main)
[![Stars](https://img.shields.io/github/stars/BartelLuis/TechnitiumDNS-AutoPTR)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/stargazers)
[![Forks](https://img.shields.io/github/forks/BartelLuis/TechnitiumDNS-AutoPTR)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/forks)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![NuGet dependencies](https://img.shields.io/badge/NuGet%20dependencies-0-brightgreen.svg)](https://github.com/BartelLuis/TechnitiumDNS-AutoPTR/network/dependencies)
[![Technitium DNS](https://img.shields.io/badge/Technitium%20DNS-15.6.2-2088FF.svg)](https://download.technitium.com/dns/archive/15.6.2/)
[![.NET](https://img.shields.io/badge/.NET-10.0-512BD4.svg)](https://dotnet.microsoft.com/download/dotnet/10.0)

Eine native DNS-App für **Technitium 15.6.2 (.NET 10)**. Sie erzeugt IPv6-PTRs und passende AAAA-Records auf Anfrage, ohne pro Adresse einen Zonenrecord zu speichern. Beispiel:

```text
PTR   2001:db8:a:801b::1234 → 2001-0db8-000a-801b-0000-0000-0000-1234.v6.example.net.
AAAA  2001-0db8-000a-801b-0000-0000-0000-1234.v6.example.net. → 2001:db8:a:801b::1234
```

## Installation

1. `DynamicIPv6App.zip` aus **GitHub Releases → Assets** herunterladen. Gibt es noch kein Release, das ZIP [selbst bauen](#selbst-bauen-und-testen) oder aus einem erfolgreichen GitHub-Actions-Lauf herunterladen. GitHubs „Source code (zip)“ ist **kein** Installationspaket.
2. In der Technitium-Weboberfläche **Apps → Install** öffnen. Als **App Name** exakt `DynamicIPv6App` eintragen, als **App Zip File** das ZIP unverändert auswählen. Auf dem DNS-Server muss kein SDK installiert werden.
3. Unter **Zones** die beiden unten beschriebenen `APP`-Records anlegen. Beim Nutzbetrieb die Beispieldomain und das Präfix durch die eigenen ersetzen. Beide Zonen müssen auf dem DNS-Server autoritativ sein. Für öffentliches Reverse DNS muss der Netzbetreiber die Reverse-Zone an die eigenen Nameserver delegiert haben.

**Im nativen Technitium-Cluster 15.6.2:** Das ZIP auf dem **Cluster-Primary** installieren. Der [Cluster-Konfigurationsabgleich](https://github.com/TechnitiumSoftware/DnsServer/blob/v15.6.2/DnsServerCore/Cluster/ClusterManager.cs) verteilt DNS-Apps an die Secondaries. Die beiden Primary-Zonen für automatische Bereitstellung dem **Cluster Catalog** zuordnen oder die zugehörigen Secondary-Zonen explizit konfigurieren. **Bei unabhängigen Servern mit normalen Zonentransfers** das ZIP hingegen auf *jedem* Technitium-Server mit demselben App-Namen installieren: AXFR/IXFR überträgt die APP-Records, nicht den ausführbaren Code.

## Die beiden APP-Records

Für beide gilt: **Name** `*`, **Type** `APP`, **TTL** z. B. `3600`, **App Name** `DynamicIPv6App`, **Class Path** `DynamicIPv6App.App`. Das JSON gehört in **Record Data**, nicht in eine globale App-Konfiguration.

**1. Reverse-Zone** `b.1.0.8.a.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa` für `2001:db8:a:801b::/64`:

```json
{
  "mode": "ptr",
  "targetDomain": "v6.example.net",
  "allowedPrefixes": ["2001:db8:a:801b::/64"]
}
```

Das optionale `allowedPrefixes` schränkt die dynamischen PTRs auf die gelisteten Netze ein. Es ist dringend empfohlen, wenn die Reverse-Zone breiter als das eigene Netz delegiert ist (z. B. `::/48`-Zone): Ohne das Feld antwortet die App für **jede** vollständige IPv6-Adresse innerhalb der Reverse-Zone. Die bitgenaue Präfixprüfung funktioniert auch hier, z. B. bei `/65` oder `/125`.

**2. Forward-Zone** `v6.example.net`:

```json
{
  "mode": "aaaa",
  "allowedPrefixes": ["2001:db8:a:801b::/64"]
}
```

Für weitere Netze einen PTR-Wildcard in der jeweiligen Reverse-Zone anlegen und das Netz in die **gemeinsame** Forward-Liste aufnehmen. Die Präfixprüfung ist bitgenau, auch z. B. bei `/65` oder `/127`. IPv6-Netzadressen ohne gesetzte Hostbits angeben. `::/0` würde den gesamten IPv6-Adressraum freigeben. APP-Änderungen wirken auf neue autoritative Antworten ohne Neustart; bereits bei Clients oder Resolvern gecachte Antworten behalten ihre TTL.

**Optionales Feld `signedZone`** (beide Modi): `"fail"` (Standard) oder `"serve"`. Steuert das Verhalten, wenn die Zone DNSSEC-signiert ist (siehe [DNSSEC](#dnssec)).

## Verhalten

| Anfrage | Autoritative Antwort |
| --- | --- |
| PTR für eine vollständige IPv6-Reverse-Adresse | Zielname mit allen acht vierstelligen Hex-Gruppen |
| PTR für eine Adresse außerhalb der optionalen `allowedPrefixes` | `NXDOMAIN`, kein Answer, Zonen-SOA |
| AAAA für ein gültiges Label in einem erlaubten Netz | Exakt die im Label codierte Adresse |
| AAAA für ein fremdes Netz, ein fehlerhaftes Label oder einen zusätzlichen Namensbestandteil (auch bei anderen Fragetypen wie `A` oder `TXT`) | `NXDOMAIN`, kein Answer, Zonen-SOA |
| PTR für einen unvollständigen oder fehlerhaften Reverse-Namen, der den Handler erreicht | `NXDOMAIN`, kein Answer, Zonen-SOA |
| Anderer Fragetyp (z. B. `A` oder `TXT`) für einen gültigen generierten Namen | `NOERROR`, kein Answer (`NODATA`), Zonen-SOA |
| Ungültige APP-Konfiguration, z. B. leere oder fehlerhafte Präfixliste | `SERVFAIL` und Hinweis im Technitium-Log; keine teilweise Freigabe |
| Die App-Zone ist DNSSEC-signiert und `signedZone` ist `fail` (Standard) | `SERVFAIL` und Hinweis im Technitium-Log; es werden keine unsignierten Daten im Namen einer signierten Zone ausgeliefert |

**Statische Ausnahmen:** Am vollständigen Namen einen normalen PTR- bzw. AAAA-Record anlegen. Technitium beantwortet diesen vor dem Wildcard-APP-Record. Zeigt ein statischer PTR z. B. auf `mx01.example.net`, muss dessen statischer AAAA für bestätigtes Reverse DNS ebenfalls auf diese IP zeigen. Die App verändert keine bestehenden Records.

**DNSSEC:** Die Technitium-App-Schnittstelle bietet keinen Zugriff auf die ZSK der Zone; dynamische Antworten könnten also gar nicht signiert werden. Der Server schließt die Kombination deshalb selbst aus: Technitium 15.6.2 verweigert sowohl das Signieren einer Zone mit APP-Records als auch das Anlegen von APP-Records in einer bereits signierten Zone — die App-Zonen bleiben systemisch unsigniert. **DNSSEC-konformer Betrieb:** Reverse- und Forward-Zone im Parent **ohne DS-Record** delegieren; auch bei signiertem Parent behandeln Validatoren diese Delegation als bewiesen unsicher (*insecure delegation*) und akzeptieren die dynamischen Antworten vollständig. Zusätzlich prüft die App selbstständig per DNSKEY-Abfrage an den Zonen-Apex (60 Sekunden Cache), ob eine Zone signiert ist — falls eine signierte Zone den Handler über künftige Serverversionen oder andere Wege doch erreicht, antwortet sie standardmäßig mit `SERVFAIL` und liefert keine unsignierten Daten im Namen einer signierten Zone. Nur `"signedZone": "serve"` im APP-Record hebt diese Sperre bewusst auf (Antworten scheitern dann an der DNSSEC-Validierung).

## Prüfen

`192.0.2.53` durch die Adresse **eines autoritativen Nodes** ersetzen und die Abfragen auf jedem Node wiederholen. `+norecurse` prüft den jeweiligen Server direkt; die Kopfzeile zeigt Status und Answer-Anzahl.

```sh
dig @192.0.2.53 +norecurse -x 2001:db8:a:801b::1234
dig @192.0.2.53 +norecurse AAAA 2001-0db8-000a-801b-0000-0000-0000-1234.v6.example.net
dig @192.0.2.53 +norecurse AAAA 2001-0db8-0000-0000-0000-0000-0000-0001.v6.example.net
dig @192.0.2.53 +norecurse AAAA foo-bar.v6.example.net
dig @192.0.2.53 +norecurse TXT 2001-0db8-000a-801b-0000-0000-0000-1234.v6.example.net
dig @192.0.2.53 +norecurse -x 2001:db8:a:801b::25
```

Erwartung der Reihe nach: Beispiel-PTR, ursprüngliche IPv6, `NXDOMAIN`, `NXDOMAIN`, `NODATA`, statischer PTR für `::25` (falls angelegt, andernfalls der generierte PTR).

## Selbst bauen und testen

Unter Windows mit .NET-10-SDK, PowerShell und `tar.exe` im Projektordner:

```powershell
.\build.ps1
```

Das [Buildskript](build.ps1) lädt die [offizielle portable Serverversion](https://download.technitium.com/dns/archive/15.6.2/) als Build-Referenz und prüft deren fest hinterlegte SHA-256-Summe. Das Installationspaket enthält `DynamicIPv6App.dll`, die vom Technitium-App-Loader benötigte `DynamicIPv6App.deps.json` und den Lizenztext. Die Server-DLLs werden nicht mitgeliefert.

Die [Integrationstests](tests/Program.cs) installieren genau dieses ZIP in einen isolierten Technitium-Serverkern mit temporären Zonen und stellen direkte DNS-Anfragen. Sie öffnen keine Netzwerkports und verändern keine vorhandene Serverinstallation. Erst nach bestandenen Tests wird das Installationspaket unter `artifacts` abgelegt.

## GitHub-Build und Release (CI/CD)

Der Workflow **Build and test** ([.github/workflows/build.yml](.github/workflows/build.yml)) baut bei Pushes, Pull Requests und Versionstags das ZIP und führt die Integrationstests aus. Der Workflow **Security audit** ([.github/workflows/security.yml](.github/workflows/security.yml)) prüft bei jedem Push sowie wöchentlich die NuGet-Pakete auf bekannte Sicherheitslücken (CVE) und durchsucht alle versionierten Dateien nach versehentlich hinterlegten Geheimnissen wie Tokens und privaten Schlüsseln. **Dependabot** ([.github/dependabot.yml](.github/dependabot.yml)) überwacht zusätzlich die in den Workflows eingesetzten GitHub Actions.

Beim Push eines `v*`-Tags erstellt die Pipeline automatisch ein GitHub **Release** und hängt genau das zuvor getestete `DynamicIPv6App.zip` an; Tags mit Bindestrich (z. B. `v0.1.0-beta.1`) werden als Pre-Release markiert und das Release-Badge in dieser README automatisch aktualisiert. Manuelle Downloads sind weiterhin unter **Artifacts** möglich. Alle Workflows nutzen nur das eingebaute `GITHUB_TOKEN` mit minimalen Rechten; nur der Release-Job erhält temporär `contents: write`. CodeQL-Security-Scanning steht in privaten Repositories nur mit GitHub Advanced Security zur Verfügung und ist daher nicht konfiguriert.

## Lizenz

Der Plugin-Code steht unter der [GNU General Public License](LICENSE), Version 3 oder einer späteren Version (`GPL-3.0-or-later`).
