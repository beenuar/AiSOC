<#
.SYNOPSIS
    Forward Windows Security and Sysmon events to AiSOC.

.DESCRIPTION
    Reads the event channels you name, in record order, and posts them to
    AiSOC's ingest API in batches. Each channel keeps a bookmark (the last
    record AiSOC accepted), so a restart or a reboot neither loses events nor
    sends them twice. A batch is retried with backoff; the bookmark only moves
    once AiSOC has accounted for every event in it.

    Events go out in the exact envelope the windows_event connector produces,
    with System and EventData lifted to the top level, because that is the
    shape the shipped Windows detection rules were proven against.

    Send through the console's address (https://aisoc.example.com), which
    proxies /v1/ingest to ingest, or straight to a published ingest port. No
    compose change is needed for the first.

.PARAMETER Url
    The AiSOC console origin, for example https://aisoc.example.com, or an
    ingest address such as http://aisoc-host:8081.

.PARAMETER Token
    An ingest token from `make ingest-token` on the AiSOC host. With -Install
    it is stored encrypted for this machine, readable by SYSTEM and
    Administrators only, and never written in plain text.

.PARAMETER Channels
    Event channels to forward. Defaults to Security and Sysmon.

.PARAMETER Install
    Register a scheduled task that runs the forwarder as SYSTEM at startup
    and restarts it if it stops. Run from an elevated prompt.

.PARAMETER Uninstall
    Remove the scheduled task. The bookmark and token stay unless you delete
    the state folder.

.PARAMETER Once
    Send what is waiting, then exit. Useful to test a setup.

.EXAMPLE
    .\aisoc-forwarder.ps1 -Url https://aisoc.example.com -Token $token -Install

.EXAMPLE
    .\aisoc-forwarder.ps1 -Url http://10.0.0.5:8081 -Token $token -Once
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [string]$Url,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [string]$Token,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Install')]
    [string[]]$Channels = @('Security', 'Microsoft-Windows-Sysmon/Operational'),

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Install')]
    [ValidateRange(1, 1000)]
    [int]$BatchSize = 200,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Install')]
    [ValidateRange(1, 3600)]
    [int]$IntervalSeconds = 10,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Install')]
    [string]$StateDir = (Join-Path $env:ProgramData 'AiSOC\forwarder'),

    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [switch]$Install,

    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Run')]
    [switch]$Once
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:TaskName = 'AiSOC Event Forwarder'

# A scheduled task runs this with -File, which hands -Channels over as one
# literal string: array syntax is not parsed there. So channels may arrive
# comma-separated; split them, and drop any quotes around each.
$Channels = @($Channels | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim("'").Trim('"') } | Where-Object { $_ })
$script:ConnectorType = 'windows_event'

# Severity by Event ID, kept identical to _HIGH_EVENT_IDS in
# services/connectors/app/connectors/windows_event.py. The contract tests fail
# if the two disagree.
$script:SeverityByEventId = @{
    '1102' = 'high'
    '4720' = 'medium'
    '4728' = 'medium'
    '4732' = 'medium'
    '4672' = 'low'
    '7045' = 'high'
    '4688' = 'low'
    '1'    = 'low'
    '8'    = 'high'
    '10'   = 'high'
    '11'   = 'low'
    '13'   = 'low'
    '22'   = 'low'
}

$script:SystemTextFields = @('EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'EventRecordID', 'Channel', 'Computer')

function New-AiSocMap {
    <#
    .SYNOPSIS
        An insertion-ordered dictionary whose keys are case-sensitive.
    .DESCRIPTION
        PowerShell's [ordered]@{} ignores case, so Sysmon's System/Execution
        "ProcessID" and EventData's "ProcessId" would collapse into one key
        holding the wrong value. The connector keeps both, and detection
        fields are matched by exact name, so this must too.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return , (New-Object System.Collections.Specialized.OrderedDictionary ([System.StringComparer]::Ordinal))
}

function ConvertFrom-AiSocEventXml {
    <#
    .SYNOPSIS
        Extract System and EventData from an event's XML, as strings.
    .DESCRIPTION
        The same rules as the reference implementation in
        tests/test_windows_forwarder_contract.py: Provider_Name from
        Provider/@Name, System text fields, TimeCreated from @SystemTime,
        ProcessID and ThreadID from Execution, UserID from Security/@UserID,
        each Data/@Name from EventData, and for events that carry UserData
        instead, the children of its record element.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Xml)

    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($Xml)
    $system = New-AiSocMap
    $data = New-AiSocMap
    foreach ($section in $doc.DocumentElement.ChildNodes) {
        if ($section.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        switch ($section.LocalName) {
            'System' {
                foreach ($child in $section.ChildNodes) {
                    if ($child.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                    $tag = $child.LocalName
                    if ($tag -eq 'Provider' -and $child.HasAttribute('Name')) {
                        $system['Provider_Name'] = $child.GetAttribute('Name')
                    }
                    elseif ($script:SystemTextFields -contains $tag) {
                        $system[$tag] = $child.InnerText.Trim()
                    }
                    elseif ($tag -eq 'TimeCreated' -and $child.HasAttribute('SystemTime')) {
                        $system['TimeCreated'] = $child.GetAttribute('SystemTime')
                    }
                    elseif ($tag -eq 'Execution') {
                        foreach ($attr in @('ProcessID', 'ThreadID')) {
                            if ($child.HasAttribute($attr)) { $system[$attr] = $child.GetAttribute($attr) }
                        }
                    }
                    elseif ($tag -eq 'Security' -and $child.HasAttribute('UserID')) {
                        $system['UserID'] = $child.GetAttribute('UserID')
                    }
                }
            }
            'EventData' {
                foreach ($item in $section.ChildNodes) {
                    if ($item.NodeType -eq [System.Xml.XmlNodeType]::Element -and $item.LocalName -eq 'Data' -and $item.HasAttribute('Name')) {
                        $data[$item.GetAttribute('Name')] = $item.InnerText
                    }
                }
            }
            'UserData' {
                $record = $section.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element } | Select-Object -First 1
                if ($null -ne $record) {
                    foreach ($item in $record.ChildNodes) {
                        if ($item.NodeType -eq [System.Xml.XmlNodeType]::Element) { $data[$item.LocalName] = $item.InnerText }
                    }
                }
            }
        }
    }
    $raw = New-AiSocMap
    $raw['System'] = $system
    $raw['EventData'] = $data
    return , $raw
}

function Get-FirstValue {
    # Python's `a or b or c`: the first value that is neither null nor empty,
    # and when none is, the last one as it stands ("" stays "", null stays null).
    param([object[]]$Values)
    foreach ($v in $Values) {
        if ($null -ne $v -and "$v" -ne '') { return $v }
    }
    if ($Values.Count -gt 0) { return $Values[-1] }
    return $null
}

function ConvertTo-AiSocEnvelope {
    <#
    .SYNOPSIS
        The windows_event connector's normalize(), for an extracted event.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary]$Raw)

    $system = $Raw['System']
    $data = $Raw['EventData']
    $eventId = "$(Get-FirstValue @($system['EventID']))"
    $channel = Get-FirstValue @($system['Channel'])
    $computer = Get-FirstValue @($system['Computer'])
    $severity = 'info'
    if ($script:SeverityByEventId.ContainsKey($eventId)) { $severity = $script:SeverityByEventId[$eventId] }
    $channelOrEvent = 'event'
    if ($null -ne $channel -and "$channel" -ne '') { $channelOrEvent = "$channel" }
    $computerText = 'None'
    if ($null -ne $computer) { $computerText = "$computer" }
    $externalId = Get-FirstValue @($system['EventRecordID'])
    if ($null -eq $externalId) { $externalId = '' }

    # System, then EventData, then the event's own top level: most specific
    # last, originals kept, as _lift_containers does.
    $lifted = New-AiSocMap
    foreach ($container in @($system, $data)) {
        foreach ($key in $container.Keys) { $lifted[$key] = $container[$key] }
    }
    foreach ($key in $Raw.Keys) { $lifted[$key] = $Raw[$key] }

    $channelText = ''
    if ($null -ne $channel) { $channelText = "$channel" }
    return [ordered]@{
        source       = $script:ConnectorType
        category     = 'edr'
        severity     = $severity
        title        = "Windows $channelOrEvent EventID $eventId"
        description  = "channel=$channelText; event_id=$eventId; computer=$computerText"
        external_id  = "$externalId"
        hostname     = $computer
        username     = Get-FirstValue @($data['TargetUserName'], $data['SubjectUserName'], $data['User'])
        process_name = Get-FirstValue @($data['Image'], $data['NewProcessName'])
        event_type   = "windows.$($channelOrEvent.ToLowerInvariant()).$eventId"
        created_at   = Get-FirstValue @($system['TimeCreated'])
        raw_event    = $lifted
    }
}

function Get-IngestUri {
    param([Parameter(Mandatory = $true)][string]$BaseUrl)
    $trimmed = $BaseUrl.TrimEnd('/')
    if ($trimmed -match '/v1/ingest/batch$') { return $trimmed }
    return "$trimmed/v1/ingest/batch"
}

function Test-AiSocReceipt {
    <#
    .SYNOPSIS
        True when AiSOC accounted for every event in the batch.
    .DESCRIPTION
        Ingest answers with accepted and rejected counts that add up to the
        events sent. Anything else (a proxy's page, an empty body) is not proof
        the batch arrived, so the bookmark must not move.
    #>
    param([object]$Receipt, [int]$Sent)
    if ($null -eq $Receipt) { return $false }
    # Not `.Properties.Name`: under StrictMode an object with no properties
    # makes that member enumeration throw instead of giving an empty list.
    $names = @($Receipt.PSObject.Properties | ForEach-Object { $_.Name })
    if (-not ($names -contains 'accepted' -and $names -contains 'rejected')) { return $false }
    $accepted = $Receipt.accepted
    $rejected = $Receipt.rejected
    if (-not ($accepted -is [int] -or $accepted -is [long]) -or -not ($rejected -is [int] -or $rejected -is [long])) { return $false }
    if ($accepted -lt 0 -or $rejected -lt 0) { return $false }
    return (($accepted + $rejected) -eq $Sent)
}

function Send-AiSocBatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$BearerToken,
        [Parameter(Mandatory = $true)][object[]]$Envelopes,
        [int]$MaxAttempts = 6
    )
    $body = @{ connector_type = $script:ConnectorType; events = $Envelopes } | ConvertTo-Json -Depth 12 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
    $headers = @{ Authorization = "Bearer $BearerToken" }
    $delay = 2
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            $receipt = Invoke-RestMethod -Method Post -Uri $Uri -Headers $headers -ContentType 'application/json; charset=utf-8' -Body $bytes -TimeoutSec 60
            if (Test-AiSocReceipt -Receipt $receipt -Sent $Envelopes.Count) {
                if ($receipt.rejected -gt 0) {
                    Write-Warning "AiSOC rejected $($receipt.rejected) of $($Envelopes.Count) events in a batch."
                }
                return $true
            }
            Write-Warning 'AiSOC answered without a valid receipt; the batch will be sent again.'
        }
        catch {
            $status = $null
            $retryAfter = $null
            $response = $null
            $responseProperty = $_.Exception.PSObject.Properties['Response']
            if ($null -ne $responseProperty) { $response = $responseProperty.Value }
            if ($null -ne $response) {
                $status = [int]$response.StatusCode
                try { $retryAfter = $response.Headers['Retry-After'] } catch { $retryAfter = $null }
            }
            if ($status -eq 401 -or $status -eq 403) {
                throw "AiSOC refused the token (HTTP $status). Mint a new one with `make ingest-token` and reinstall."
            }
            Write-Warning "Sending a batch failed (attempt $attempt of $MaxAttempts): $($_.Exception.Message)"
            if ($null -ne $retryAfter -and "$retryAfter" -match '^\d+$') { $delay = [int]"$retryAfter" }
        }
        if ($attempt -lt $MaxAttempts) {
            Start-Sleep -Seconds ([Math]::Min($delay, 300))
            $delay = [Math]::Min($delay * 2, 300)
        }
    }
    return $false
}

function Get-BookmarkPath {
    param([string]$Dir, [string]$Channel)
    $safe = ($Channel -replace '[^A-Za-z0-9_.-]', '_')
    return (Join-Path $Dir "bookmark-$safe.txt")
}

function Get-AiSocBookmark {
    param([string]$Dir, [string]$Channel)
    $path = Get-BookmarkPath -Dir $Dir -Channel $Channel
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $text = (Get-Content -LiteralPath $path -Raw).Trim()
    if ($text -match '^\d+$') { return [long]$text }
    return $null
}

function Set-AiSocBookmark {
    param([string]$Dir, [string]$Channel, [long]$RecordId)
    $path = Get-BookmarkPath -Dir $Dir -Channel $Channel
    # Written beside the bookmark and moved over it, so a power cut leaves the
    # old bookmark or the new one, never half of one.
    $temp = "$path.tmp"
    Set-Content -LiteralPath $temp -Value "$RecordId" -Encoding ASCII
    Move-Item -LiteralPath $temp -Destination $path -Force
}

function Get-AiSocNewEvent {
    param([string]$Channel, [object]$After, [int]$Max)
    if ($null -eq $After) {
        # First run: start from now rather than replaying the whole log.
        $latest = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($null -eq $latest) { return @() }
        return , @{ StartAt = [long]$latest.RecordId }
    }
    $filter = "*[System[EventRecordID > $After]]"
    $events = Get-WinEvent -LogName $Channel -FilterXPath $filter -MaxEvents $Max -Oldest -ErrorAction SilentlyContinue
    if ($null -eq $events) { return @() }
    return @($events)
}

function Protect-AiSocToken {
    param([string]$Plain, [string]$Dir)
    Add-Type -AssemblyName System.Security
    $cipher = [System.Security.Cryptography.ProtectedData]::Protect(
        [System.Text.Encoding]::UTF8.GetBytes($Plain), $null,
        [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    $path = Join-Path $Dir 'token.bin'
    [System.IO.File]::WriteAllBytes($path, $cipher)
    # LocalMachine scope means any local account could decrypt it, so the
    # file itself is limited to SYSTEM and Administrators.
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl
    return $path
}

function Unprotect-AiSocToken {
    param([string]$Dir)
    Add-Type -AssemblyName System.Security
    $path = Join-Path $Dir 'token.bin'
    if (-not (Test-Path -LiteralPath $path)) { throw "No stored token at $path. Run with -Install and -Token." }
    $plain = [System.Security.Cryptography.ProtectedData]::Unprotect(
        [System.IO.File]::ReadAllBytes($path), $null,
        [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [System.Text.Encoding]::UTF8.GetString($plain)
}

function Install-AiSocForwarder {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing needs an elevated PowerShell (Run as administrator).'
    }
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $tokenPath = Protect-AiSocToken -Plain $Token -Dir $StateDir
    $installed = Join-Path $StateDir 'aisoc-forwarder.ps1'
    if ($PSCommandPath -ne $installed) { Copy-Item -LiteralPath $PSCommandPath -Destination $installed -Force }
    $channelArg = $Channels -join ','
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$installed`" -Url `"$Url`" -StateDir `"$StateDir`" -BatchSize $BatchSize -IntervalSeconds $IntervalSeconds -Channels `"$channelArg`""
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $taskPrincipal -Force | Out-Null
    Start-ScheduledTask -TaskName $script:TaskName
    Write-Host "Installed '$($script:TaskName)'. Token stored encrypted at $tokenPath; bookmarks in $StateDir."
}

function Uninstall-AiSocForwarder {
    if (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false
        Write-Host "Removed '$($script:TaskName)'. Bookmarks and the token remain in $StateDir."
    }
    else {
        Write-Host "'$($script:TaskName)' is not installed."
    }
}

function Invoke-AiSocForwarder {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $bearer = $Token
    if (-not $bearer) { $bearer = Unprotect-AiSocToken -Dir $StateDir }
    $uri = Get-IngestUri -BaseUrl $Url
    Write-Host "Forwarding $($Channels -join ', ') to $uri"
    do {
        foreach ($channel in $Channels) {
            $after = Get-AiSocBookmark -Dir $StateDir -Channel $channel
            $batch = @(Get-AiSocNewEvent -Channel $channel -After $after -Max $BatchSize)
            if ($batch.Count -eq 1 -and $batch[0] -is [hashtable] -and $batch[0].ContainsKey('StartAt')) {
                Set-AiSocBookmark -Dir $StateDir -Channel $channel -RecordId $batch[0].StartAt
                Write-Host "Started '$channel' at record $($batch[0].StartAt); earlier events are not sent."
                continue
            }
            if ($batch.Count -eq 0) { continue }
            $envelopes = @($batch | ForEach-Object { ConvertTo-AiSocEnvelope -Raw (ConvertFrom-AiSocEventXml -Xml $_.ToXml()) })
            if (Send-AiSocBatch -Uri $uri -BearerToken $bearer -Envelopes $envelopes) {
                Set-AiSocBookmark -Dir $StateDir -Channel $channel -RecordId ([long]$batch[-1].RecordId)
            }
            else {
                Write-Warning "A batch from '$channel' was not accepted; it will be sent again on the next pass."
            }
        }
        if (-not $Once) { Start-Sleep -Seconds $IntervalSeconds }
    } while (-not $Once)
}

# Dot-sourced (the Pester tests do this) defines the functions and stops here.
if ($MyInvocation.InvocationName -ne '.') {
    switch ($PSCmdlet.ParameterSetName) {
        'Install' { Install-AiSocForwarder }
        'Uninstall' { Uninstall-AiSocForwarder }
        default {
            if (-not $Url) { throw 'Give -Url, the AiSOC console origin or an ingest address.' }
            Invoke-AiSocForwarder
        }
    }
}
