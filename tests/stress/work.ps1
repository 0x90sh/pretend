# A long day in Windows PowerShell 5.1. It prints the same everywhere.
$ErrorActionPreference = 'Stop'; [Threading.Thread]::CurrentThread.CurrentCulture = 'en-US'; [Threading.Thread]::CurrentThread.CurrentUICulture = 'en-US'
class Shape { [string]$Name; Shape([string]$n) { $this.Name = $n } [double] Area() { return 0 } [string] ToString() { return "$($this.Name) $($this.Area().ToString('0.00'))" } }
class Circle : Shape { [double]$R; Circle([double]$r) : base('circle') { $this.R = $r } [double] Area() { return [math]::PI * $this.R * $this.R } }
enum Level { Low = 1; High = 5 }
"$([Circle]::new(2))"; [Level]'High' -as [int]; [Level].GetEnumNames() -join ','
function Get-Even { [CmdletBinding()] param([Parameter(ValueFromPipeline)][int]$N, [ValidateRange(1, 9)][int]$By = 2) begin { $c = 0 } process { if ($N % $By -eq 0) { $c++; $N } } end { "count $c" } }
(1..10 | Get-Even -By 3) -join ' '; try { 1 | Get-Even -By 99 } catch { $_.CategoryInfo.Category }
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class Native { [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern uint GetFileAttributesW(string n); public static int Twice(int x) { return checked(x * 2); } }'
[Native]::Twice(21); [Native]::GetFileAttributesW('C:\none\none'); [Runtime.InteropServices.Marshal]::GetLastWin32Error(); try { [Native]::Twice([int]::MaxValue) } catch { $_.Exception.InnerException.GetType().Name }
$sb = { param($a) $a * $k }; $k = 7; & $sb 6; $z = 5; $g = $sb.GetNewClosure(); $k = 1; & $g 6
$r = [runspacefactory]::CreateRunspacePool(1, 3); $r.Open(); $jobs = 1..5 | ForEach-Object { $p = [powershell]::Create().AddScript({ param($n) Start-Sleep -Milliseconds (60 - 10 * $n); $n * $n }).AddArgument($_); $p.RunspacePool = $r; @{ P = $p; H = $p.BeginInvoke() } }
($jobs | ForEach-Object { $_.P.EndInvoke($_.H); $_.P.Dispose() }) -join ' '; $r.Close()
$j = Start-Job { 6 * 7; Write-Error 'told' }; $j | Wait-Job | Out-Null; Receive-Job $j -ErrorAction SilentlyContinue; $j.State; $j.ChildJobs[0].Error.Count; Remove-Job $j
1..60 | ForEach-Object { [pscustomobject]@{ Kind = 'k' + $_ % 4; N = $_ * $_ % 53 } } | Group-Object Kind | Sort-Object Name | ForEach-Object { '{0} {1} {2}' -f $_.Name, $_.Count, ($_.Group | Measure-Object N -Maximum -Sum).Sum }
$t = @'
<shop><item id="1" price="2.50">bolt</item><item id="2" price="10">nut</item></shop>
'@; $x = [xml]$t; $x.SelectNodes('//item[@price > 5]') | ForEach-Object { $_.InnerText }; ($x.shop.item | Measure-Object -Property price -Sum).Sum
$n = $x.CreateElement('item'); $n.SetAttribute('id', '3'); $x.shop.AppendChild($n) | Out-Null; $x.shop.OuterXml.Length
$d = Join-Path $env:TEMP 'work-ps'; Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue; New-Item -ItemType Directory $d | Out-Null; Push-Location $d
1..200 | ForEach-Object { "row $_,$($_ % 7)" } | Set-Content a.csv -Encoding UTF8; (Import-Csv a.csv -Header a, b | Where-Object b -eq 3 | Select-Object -Last 1).a; (Get-Item a.csv).Length
$w = [IO.File]::Open("$d\b", 'Create'); $w.SetLength(100000); $w.Position = 99999; $w.WriteByte(65); $w.Close(); (Get-FileHash b).Hash.Substring(0, 16)
Compress-Archive a.csv z.zip; Expand-Archive z.zip out; Compare-Object (Get-Content a.csv) (Get-Content out\a.csv) | Measure-Object | ForEach-Object Count
Export-Clixml o.xml -InputObject @{ when = [datetime]'2026-01-02'; list = 1..3 }; $o = Import-Clixml o.xml; $o.when.DayOfWeek; $o.list.Count; (Get-ChildItem -Recurse -File | Measure-Object).Count; Pop-Location; Remove-Item -Recurse -Force $d
$a = [Security.Cryptography.Aes]::Create(); $a.Key = [byte[]](1..32); $a.IV = [byte[]](1..16); $e = $a.CreateEncryptor().TransformFinalBlock([Text.Encoding]::UTF8.GetBytes('secret text'), 0, 11); [BitConverter]::ToString($e) -replace '-'
$s = New-Object Security.SecureString; 'pw'.ToCharArray() | ForEach-Object { $s.AppendChar($_) }; [Net.NetworkCredential]::new('', $s).Password
$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $c = [Net.Sockets.TcpClient]::new('127.0.0.1', $l.LocalEndpoint.Port); $q = $l.AcceptTcpClient(); $o = [IO.StreamWriter]::new($c.GetStream()); $o.WriteLine('over the wire'); $o.Flush(); [IO.StreamReader]::new($q.GetStream()).ReadLine(); $c.Close(); $l.Stop()
cmd /c 'echo from cmd & exit /b 3'; $LASTEXITCODE; 'b', 'a' | sort.exe; $p = Start-Process cmd -ArgumentList '/c exit 9' -PassThru -Wait -WindowStyle Hidden; $p.ExitCode
[regex]::Matches('a1 b22 c333', '(?<l>[a-z])(?<d>\d+)') | ForEach-Object { $_.Groups['d'].Value + $_.Groups['l'].Value }; 'one two' -creplace '(\w+) (\w+)', '$2 $1'; 'x{0:N2}y{1:x}z{2:P0}' -f 1234.5, 255, 0.5
switch -Regex ('abc', '12') { '^\d+$' { "number $_" } '^a' { "text $_"; continue } }; $i = 0; while ($true) { if (++$i -gt 4) { break }; if ($i % 2) { continue }; $i }
filter Up { $_.ToUpper() }; 'pipe' | Up; [math]::Round(2.5), [math]::Truncate(-2.5), (7 / 2), [int]2.5, (1kb * 3), 0x7f -join ' '; [guid]::new('0' * 32).ToString('B'); [version]'1.10' -gt [version]'1.9'
[Convert]::ToString(10, 2).PadLeft(8, '0'); [bigint]::Pow(2, 100).ToString(); ([ordered]@{ b = 1; a = 2 }).Keys -join ''; $null -eq $undefined; (Get-Date '2026-03-01').AddDays(-1).ToString('yyyy-MM-dd'); [TimeSpan]::FromMinutes(90).ToString()
exit 11
