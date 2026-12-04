#requires -version 2.0
<#
SMTP-GREET-01 v1.2: протокольный тест для изолированного стенда Stalwart.
PowerShell 2.0 / .NET Framework, TCP SMTP (без STARTTLS, AUTH и доставки писем).
Baseline (по умолчанию) снимает ответы обычного сервера без оценок PASS/FAIL.
Другие профили задают ОЖИДАЕМЫЕ настройки; скрипт не меняет extensions.json или AllowedIp.
Не более четырёх проверочных приветствий в одной сессии, пауза между сессиями.
При потере соединения/баннера тест останавливается; оставшиеся случаи НЕ ПРОВЕРЕНЫ.
Для однозначных 250 на лабораторном listener отключите штатные EHLO Non-FQDN,
SPF EHLO, и внешние фильтры на стадии EHLO. Не меняйте продуктивный listener.
После изменения extensions.json перезапустите лабораторный сервер.
#>
[CmdletBinding()]
param(
    [string]$Server = '127.0.0.1',
    [ValidateRange(1,65535)][int]$Port = 25,
    [ValidateSet('Baseline','Off','Bare','Bracketed','Both','Invalid','OutOfScope')]
    [string]$Mode = 'Baseline',
    [switch]$AllowedIp,
    [ValidateRange(0,120)][int]$TarpitSeconds = 0,
    [ValidateRange(250,10000)][int]$TimingToleranceMs = 1500,
    [ValidateRange(1,120)][int]$ConnectTimeoutSeconds = 10,
    [ValidateRange(0,3600)][int]$PauseSeconds = 5,
    [string]$SourceIp = '',
    [string]$GreetingName = 'mail.example.org',
    [switch]$Extended,
    [string]$LogPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:Passed = 0
$script:Failed = 0
$script:Warnings = 0
$script:Observed = 0
$script:Aborted = $false
$script:TransportBroken = $false
$script:Attempts = 0
$script:Planned = 0
$script:ReadTimeoutMs = [int]([Math]::Max(15, $TarpitSeconds + 10) * 1000)
$script:RejectText = '550 5.7.1 IP address greetings are not accepted by local policy.'
$script:InvalidText = '451 4.3.0 Temporary greeting policy configuration failure.'
$script:NeedGreeting = '503 5.5.1 Polite people say EHLO first.'

if ($GreetingName -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\.[A-Za-z][A-Za-z0-9-]*$') {
    throw 'GreetingName: укажите обычное полное доменное имя без пробелов.'
}
if ([string]::IsNullOrEmpty($LogPath)) {
    $LogPath = Join-Path (Get-Location).Path ('SMTP-GREET-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.log')
}
if (-not [System.IO.Path]::IsPathRooted($LogPath)) {
    $LogPath = Join-Path (Get-Location).Path $LogPath
}
$script:LogFile = [System.IO.Path]::GetFullPath($LogPath)
if (Test-Path -LiteralPath $script:LogFile) {
    throw 'Файл журнала уже существует. Укажите другое имя.'
}
$script:Utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $true

function Trace([string]$Message) {
    $line = ('{0} {1}' -f (Get-Date -Format 'HH:mm:ss.fff'), $Message)
    [System.IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine, $script:Utf8)
}
function Status([string]$Message, [ConsoleColor]$Color = 'Gray') {
    Trace $Message
    Write-Host $Message -ForegroundColor $Color
}
# Optional version detection; a local executable does not identify a remote SMTP peer.
function Test-LocalSmtpTarget([string]$Name) {
    if ($Name -eq 'localhost' -or $Name -eq $env:COMPUTERNAME) { return $true }
    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($Name, [ref]$address)) { return $false }
    if ([System.Net.IPAddress]::IsLoopback($address)) { return $true }
    foreach ($adapter in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        foreach ($unicast in $adapter.GetIPProperties().UnicastAddresses) {
            if ($address.Equals($unicast.Address)) { return $true }
        }
    }
    return $false
}

function Read-StalwartVersion([string]$Path) {
    $child = $null
    try {
        if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = $Path
        $info.Arguments = '--version'
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $child = [System.Diagnostics.Process]::Start($info)
        if ($null -eq $child) { return $null }
        if (-not $child.WaitForExit(5000)) {
            try { $child.Kill() } catch {}
            return $null
        }
        if ($child.ExitCode -ne 0) { return $null }
        $version = $child.StandardOutput.ReadToEnd().Trim()
        if ($version -match '^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)*$') { return $version }
    } catch {
        # Missing access, missing metadata or launch failure must not fail the test.
    } finally {
        if ($null -ne $child) { $child.Dispose() }
    }
    return $null
}

function Show-LocalStalwartVersion {
    try {
        if (-not (Test-LocalSmtpTarget $Server)) { return }
    } catch { return }
    $paths = @()
    try {
        $paths = @(Get-WmiObject -Class Win32_Process -Filter "Name = 'stalwart.exe'" -ErrorAction Stop |
            ForEach-Object { $_.ExecutablePath } |
            Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } |
            Sort-Object -Unique)
    } catch {}
    if ($paths.Count -eq 1) {
        $version = Read-StalwartVersion $paths[0]
        if ($version) {
            Status ('Версия Stalwart: {0} (исполняемый файл запущенного процесса)' -f $version)
            return
        }
    }
    $version = Read-StalwartVersion 'C:\Program Files\Stalwart\bin\stalwart.exe'
    if ($version) {
        Status ('Версия Stalwart: {0} (стандартный путь)' -f $version)
    }
}

function Read-Reply($Connection) {
    try {
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $code = ''
    for ($i = 0; $i -lt 100; $i++) {
        $line = $Connection.Reader.ReadLine()
        if ($null -eq $line) { throw 'Сервер закрыл соединение до полного ответа.' }
        $lines.Add($line)
        $m = [regex]::Match($line, '^([0-9]{3})([- ])(.*)$')
        if (-not $m.Success) { throw ('Некорректная строка SMTP: ' + $line) }
        if ($i -eq 0) { $code = $m.Groups[1].Value }
        if ($m.Groups[1].Value -ne $code) { throw 'Код многострочного ответа изменился.' }
        if ($m.Groups[2].Value -eq ' ') {
            return (New-Object PSObject -Property @{
                Code = [int]$code
                Lines = $lines.ToArray()
                Ms = [long]0
            })
        }
    }
    throw 'Слишком много строк SMTP-ответа.'
    } catch {
        $script:TransportBroken = $true
        throw
    }
}
function Log-Reply($Reply) {
    foreach ($line in $Reply.Lines) { Trace ('S> ' + $line) }
    Trace ('Время ответа: {0} мс' -f $Reply.Ms)
}
function Send-Wire($Connection, [string]$Wire) {
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Wire)
    try {
        $Connection.Stream.Write($bytes, 0, $bytes.Length)
        $Connection.Stream.Flush()
    } catch {
        $script:TransportBroken = $true
        throw
    }
}
function Command($Connection, [string]$Line) {
    Trace ('C> ' + $Line)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Send-Wire $Connection ($Line + "`r`n")
    $reply = Read-Reply $Connection
    $sw.Stop()
    $reply.Ms = $sw.ElapsedMilliseconds
    Log-Reply $reply
    if ($reply.Code -eq 421) {
        $script:TransportBroken = $true
        throw ('Сервер завершает SMTP-сеанс: ' + ($reply.Lines -join ' | '))
    }
    return $reply
}
function Open-Smtp {
    if ($script:Attempts -gt 0 -and $PauseSeconds -gt 0) {
        Trace ('Пауза перед следующим TCP-соединением: {0} с' -f $PauseSeconds)
        Start-Sleep -Seconds $PauseSeconds
    }
    $script:Attempts++
    $script:TransportBroken = $false
    $stage = 'TCP connect'
    $family = [System.Net.Sockets.AddressFamily]::InterNetwork
    $source = $null
    if ($SourceIp) {
        $source = [System.Net.IPAddress]::Parse($SourceIp)
        $family = $source.AddressFamily
    } elseif ($Server.Contains(':')) {
        $family = [System.Net.Sockets.AddressFamily]::InterNetworkV6
    }
    $client = New-Object System.Net.Sockets.TcpClient -ArgumentList $family
    try {
        if ($null -ne $source) {
            $ep = New-Object System.Net.IPEndPoint -ArgumentList @($source, 0)
            $client.Client.Bind($ep)
        }
        $client.NoDelay = $true
        $ar = $client.BeginConnect($Server, $Port, $null, $null)
        try {
            if (-not $ar.AsyncWaitHandle.WaitOne($ConnectTimeoutSeconds * 1000, $false)) {
                throw 'Истекло время подключения TCP.'
            }
            $client.EndConnect($ar)
        } finally {
            $ar.AsyncWaitHandle.Close()
        }
        Trace ('TCP: {0} -> {1}' -f $client.Client.LocalEndPoint, $client.Client.RemoteEndPoint)
        $stage = 'ожидание баннера SMTP 220'
        $stream = $client.GetStream()
        $stream.ReadTimeout = $script:ReadTimeoutMs
        $stream.WriteTimeout = $script:ReadTimeoutMs
        $reader = New-Object System.IO.StreamReader -ArgumentList @($stream, [System.Text.Encoding]::ASCII)
        $connection = New-Object PSObject -Property @{ Client = $client; Stream = $stream; Reader = $reader }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $banner = Read-Reply $connection
        $sw.Stop()
        $banner.Ms = $sw.ElapsedMilliseconds
        Log-Reply $banner
        if ($banner.Code -ne 220) {
            throw ('Ожидалось SMTP 220, получено: ' + ($banner.Lines -join ' | '))
        }
        Status ('TCP OK: {0} -> {1}' -f $client.Client.LocalEndPoint, $client.Client.RemoteEndPoint) DarkGray
        return $connection
    } catch {
        $client.Close()
        $script:TransportBroken = $true
        throw ('{0}: {1}' -f $stage, $_.Exception.Message)
    }
}
function Close-Smtp($Connection) {
    if ($null -ne $Connection) {
        try { $Connection.Reader.Close() } catch { }
        try { $Connection.Client.Close() } catch { }
    }
}
function Expected([string]$Kind) {
    if ($Mode -eq 'Baseline') { return 'Observe' }
    if ($Mode -eq 'Invalid') { return 'Invalid' }
    if (($Kind -eq 'Bare') -and ($Mode -eq 'Bare' -or $Mode -eq 'Both')) { return 'Reject' }
    if (($Kind -eq 'Bracketed') -and ($Mode -eq 'Bracketed' -or $Mode -eq 'Both') -and -not $AllowedIp) { return 'Reject' }
    return 'Accept'
}
function Check-Reply($Reply, [string]$Expectation) {
    $expectedCode = 250
    $expectedText = ''
    $delay = 0
    switch ($Expectation) {
        'Reject' { $expectedCode = 550; $expectedText = $script:RejectText; $delay = $TarpitSeconds * 1000 }
        'Invalid' { $expectedCode = 451; $expectedText = $script:InvalidText }
        'NeedGreeting' { $expectedCode = 503; $expectedText = $script:NeedGreeting }
        'Syntax' { $expectedCode = 501 }
        'Quit' { $expectedCode = 221 }
        'Accept' { $expectedCode = 250 }
        default { throw ('Неизвестное ожидание: ' + $Expectation) }
    }
    if ($Reply.Code -ne $expectedCode) {
        throw ('Ожидалось {0}, получено {1}: {2}' -f $expectedCode, $Reply.Code, ($Reply.Lines -join ' | '))
    }
    if ($expectedText -and ($Reply.Lines.Count -ne 1 -or $Reply.Lines[0] -cne $expectedText)) {
        throw ('Код совпал, но текст не от нашего правила: ' + ($Reply.Lines -join ' | '))
    }
    # Только локальные отказы имеют гарантированную планируемую задержку.
    if ($Expectation -eq 'Reject' -or $Expectation -eq 'Invalid') {
        $min = [Math]::Max(0, $delay - 150)
        $max = $delay + $TimingToleranceMs
        if ($Reply.Ms -lt $min -or $Reply.Ms -gt $max) {
            throw ('Tarpit: получено {0} мс, ожидалось {1}..{2} мс. Проверьте бюджет сессии и нагрузку.' -f $Reply.Ms, $min, $max)
        }
    } elseif ($Expectation -eq 'Accept' -and $Reply.Ms -gt $TimingToleranceMs) {
        $script:Warnings++
        Status ('  WARN: принято за {0} мс; проверьте штатные фильтры/сеть.' -f $Reply.Ms) Yellow
    }
}
function Check-Command($Connection, [string]$Line, [string]$Expectation) {
    $reply = Command $Connection $Line
    Check-Reply $reply $Expectation
    Status ('  {0} -> {1} ({2} мс)' -f $Line, $reply.Code, $reply.Ms) Gray
}
function Stop-Tests([string]$Reason) {
    $script:Aborted = $true
    Status ('STOP: ' + $Reason) Yellow
    Status 'Оставшиеся проверки не выполняются. Проверьте журнал Stalwart и лимиты входящих соединений.' Yellow
}
function Run-Case([string]$Name, [scriptblock]$Body) {
    if ($script:Aborted) { return }
    $connection = $null
    Trace ('=== ' + $Name + ' ===')
    try {
        $connection = Open-Smtp
        & $Body $connection
        Check-Reply (Command $connection 'QUIT') 'Quit'
        $script:Passed++
        Status ('PASS: ' + $Name) Green
    } catch {
        if ($null -eq $connection -or $script:TransportBroken) {
            Stop-Tests ('{0}: {1}' -f $Name, $_.Exception.Message)
        } else {
            $script:Failed++
            Status ('FAIL: {0} — {1}' -f $Name, $_.Exception.Message) Red
        }
    } finally {
        Close-Smtp $connection
    }
}

Status 'SMTP-GREET-01 v1.2 | лабораторный SMTP-тест Stalwart' Cyan
Show-LocalStalwartVersion
Status ('Цель: {0}:{1}; профиль: {2}; AllowedIp (ожидание): {3}; Tarpit: {4} с' -f $Server, $Port, $Mode, $AllowedIp.IsPresent, $TarpitSeconds)
Status ('Источник: {0}; допустимое имя: {1}; таймаут ответа: {2} мс; пауза: {3} с' -f $(if ($SourceIp) {$SourceIp} else {'автоматически'}), $GreetingName, $script:ReadTimeoutMs, $PauseSeconds)
Status ('Журнал: ' + $script:LogFile)
Status 'Только SMTP-команды; RCPT TO, DATA, BDAT и AUTH не отправляются.'
if ($Mode -eq 'Baseline') {
    Status 'Режим Baseline: записываем штатные ответы EHLO/HELO без ожидания 250 и без MAIL FROM.' Cyan
}

$cases = @(
    @('FQDN', $GreetingName, 'Other'),
    @('IPv4 без скобок', '192.0.2.10', 'Bare'),
    @('IPv4 в скобках', '[192.0.2.10]', 'Bracketed'),
    @('IPv6 без скобок', '2001:db8::1', 'Bare'),
    @('IPv6 в скобках', '[IPv6:2001:db8::1]', 'Bracketed'),
    @('IP внутри имени', 'mail-192-0-2-10.example.org', 'Other')
)
if ($Extended) {
    $cases += @(
        @('IPv4 с ведущими нулями', '192.000.002.010', 'Bare'),
        @('IPv4 с ведущими нулями в скобках', '[192.000.002.010]', 'Bracketed'),
        @('IPv6 без префикса в скобках', '[2001:db8::1]', 'Bracketed'),
        @('Mapped IPv4 без скобок', '::ffff:192.0.2.10', 'Bare'),
        @('Mapped IPv4 в скобках', '[iPv6:::ffff:192.0.2.10]', 'Bracketed'),
        @('IPv6 unspecified', '::', 'Bare'),
        @('IPv6 unspecified в скобках', '[IPv6:::]', 'Bracketed')
    )
}
# Не больше четырёх greeting в сеансе (в Stalwart предел смен имени — 5).
# Отдельные проверки SMTP state ниже начинают новые сеансы.
$script:Planned = $cases.Count * 2
$bad = $null
$badExpectation = ''
if ($Mode -ne 'Baseline' -and $Mode -ne 'OutOfScope') {
    $script:Planned += 2
    if ((Expected 'Bare') -ne 'Accept') { $bad = '192.0.2.10'; $badExpectation = Expected 'Bare' }
    elseif ((Expected 'Bracketed') -ne 'Accept') { $bad = '[192.0.2.10]'; $badExpectation = Expected 'Bracketed' }
    if ($null -ne $bad) { $script:Planned += 2 }
}
foreach ($verb in @('EHLO','HELO')) {
    for ($start = 0; $start -lt $cases.Count; $start += 4) {
        if ($script:Aborted) { break }
        $connection = $null
        $last = [Math]::Min($start + 3, $cases.Count - 1)
        try {
            $connection = Open-Smtp
            for ($index = $start; $index -le $last; $index++) {
                $item = $cases[$index]
                $label = $item[0]
                $argument = $item[1]
                $expectation = Expected $item[2]
                $name = '{0}: {1}' -f $verb, $label
                $line = $verb + ' ' + $argument
                Trace ('=== ' + $name + ' ===')
                # Ошибка транспорта приводит к STOP, а не серии ложных FAIL.
                $reply = Command $connection $line
                if ($Mode -eq 'Baseline') {
                    $script:Observed++
                    Status ('OBS: {0} -> {1} ({2} мс)' -f $line, $reply.Lines[0], $reply.Ms) Cyan
                } else {
                    try {
                        Check-Reply $reply $expectation
                        $script:Passed++
                        Status ('PASS: {0} -> {1} ({2} мс)' -f $line, $reply.Code, $reply.Ms) Green
                    } catch {
                        $script:Failed++
                        Status ('FAIL: {0} — {1}' -f $name, $_.Exception.Message) Red
                    }
                }
            }
            Check-Reply (Command $connection 'QUIT') 'Quit'
        } catch {
            Stop-Tests $_.Exception.Message
        } finally {
            Close-Smtp $connection
        }
    }
}

# Ready (даже false/false) и Invalid требуют реального принятого greeting.
if ($Mode -ne 'Baseline' -and $Mode -ne 'OutOfScope') {
    Run-Case 'MAIL без приветствия не принимается' {
        param($c)
        Check-Command $c 'MAIL FROM:<>' 'NeedGreeting'
    }
    Run-Case 'EHLO без аргумента не обходит политику' {
        param($c)
        Check-Command $c 'EHLO' 'Syntax'
        Check-Command $c 'MAIL FROM:<>' 'NeedGreeting'
    }

    # Проверять только реально запрещённый тип (или Invalid).
    if ($null -ne $bad) {
        Run-Case 'Повтор отказа; MAIL после отклонённого greeting' {
            param($c)
            Check-Command $c ('EHLO ' + $bad) $badExpectation
            Check-Command $c ('HELO ' + $bad) $badExpectation
            Check-Command $c 'MAIL FROM:<>' 'NeedGreeting'
            if ($Mode -ne 'Invalid') {
                Check-Command $c ('EHLO ' + $GreetingName) 'Accept'
                Check-Command $c ('HELO ' + $bad) $badExpectation
                Check-Command $c 'RSET' 'Accept'
            }
        }
        Run-Case 'Pipeline: запрещённый EHLO и MAIL в одной TCP-записи' {
            param($c)
            $greeting = 'EHLO ' + $bad
            Trace ('C> ' + $greeting + ' [pipeline]')
            Trace 'C> MAIL FROM:<> [pipeline]'
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            Send-Wire $c ($greeting + "`r`nMAIL FROM:<>`r`n")
            $a = Read-Reply $c
            $sw.Stop()
            $a.Ms = $sw.ElapsedMilliseconds
            Log-Reply $a
            Check-Reply $a $badExpectation
            $secondWatch = [System.Diagnostics.Stopwatch]::StartNew()
            $b = Read-Reply $c
            $secondWatch.Stop()
            $b.Ms = $secondWatch.ElapsedMilliseconds
            Log-Reply $b
            Check-Reply $b 'NeedGreeting'
            Status ('  Pipeline -> {0}, {1}; задержка первого ответа {2} мс' -f $a.Code, $b.Code, $a.Ms)
        }
    }
}

$notRun = $script:Planned - $script:Passed - $script:Failed - $script:Observed
$color = 'Green'
if ($script:Aborted -or $script:Warnings -gt 0) { $color = 'Yellow' }
if ($script:Failed -gt 0) { $color = 'Red' }
Status ('ИТОГ: PASS={0}; FAIL={1}; OBS={2}; НЕ ПРОВЕРЕНО={3}; WARN={4}; TCP={5}. Журнал: {6}' -f $script:Passed, $script:Failed, $script:Observed, $notRun, $script:Warnings, $script:Attempts, $script:LogFile) $color
if ($script:Aborted) { exit 2 }
if ($script:Failed -gt 0) { exit 1 }
exit 0
