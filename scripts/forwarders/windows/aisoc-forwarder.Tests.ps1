# Pester 5 tests for aisoc-forwarder.ps1. Run on Windows:
#   Invoke-Pester -Path scripts/forwarders/windows
#
# The fixtures in testdata/ are shared with tests/test_windows_forwarder_contract.py,
# which checks the same documents against the Python connector. Together they
# hold the forwarder to the envelope the Windows detection rules were proven on.

BeforeAll {
    . (Join-Path $PSScriptRoot 'aisoc-forwarder.ps1')
    $script:TestData = Join-Path $PSScriptRoot 'testdata'

    function ConvertTo-Canonical {
        # JSON with keys sorted at every level, so two documents compare by content.
        param($Value)
        if ($null -eq $Value) { return 'null' }
        if ($Value -is [string]) { return ($Value | ConvertTo-Json -Compress) }
        if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
        if ($Value -is [System.Collections.IDictionary]) {
            $parts = foreach ($k in ($Value.Keys | Sort-Object -CaseSensitive)) { ($k | ConvertTo-Json -Compress) + ':' + (ConvertTo-Canonical $Value[$k]) }
            return '{' + ($parts -join ',') + '}'
        }
        if ($Value -is [System.Management.Automation.PSCustomObject]) {
            $parts = foreach ($k in ($Value.PSObject.Properties.Name | Sort-Object -CaseSensitive)) { ($k | ConvertTo-Json -Compress) + ':' + (ConvertTo-Canonical $Value.$k) }
            return '{' + ($parts -join ',') + '}'
        }
        if ($Value -is [System.Collections.IEnumerable]) {
            return '[' + ((@($Value) | ForEach-Object { ConvertTo-Canonical $_ }) -join ',') + ']'
        }
        return ($Value | ConvertTo-Json -Compress)
    }

    function ConvertFrom-JsonElement {
        param($Element)
        switch ($Element.ValueKind.ToString()) {
            'Object' {
                $map = New-Object System.Collections.Specialized.OrderedDictionary ([System.StringComparer]::Ordinal)
                foreach ($p in $Element.EnumerateObject()) { $map[$p.Name] = ConvertFrom-JsonElement $p.Value }
                return , $map
            }
            'Array' { return , @(foreach ($item in $Element.EnumerateArray()) { ConvertFrom-JsonElement $item }) }
            'String' { return $Element.GetString() }
            'Number' {
                $long = 0L
                if ($Element.TryGetInt64([ref]$long)) { return $long }
                return $Element.GetDouble()
            }
            'True' { return $true }
            'False' { return $false }
            default { return $null }
        }
    }

    function Read-Fixture {
        param([string]$Name, [string]$Kind)
        ConvertFrom-CaseSensitiveJson (Get-Content -LiteralPath (Join-Path $script:TestData "$Name.$Kind.json") -Raw -Encoding UTF8)
    }

    function ConvertFrom-CaseSensitiveJson {
        # Case-sensitive on both engines: a Sysmon envelope carries both
        # "ProcessID" and "ProcessId", which ConvertFrom-Json refuses (5.1) or
        # folds together. Windows PowerShell has JavaScriptSerializer;
        # PowerShell 7 has System.Text.Json.
        param([string]$Text)
        $text = $Text
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            $doc = [System.Text.Json.JsonDocument]::Parse($text)
            try { return , (ConvertFrom-JsonElement $doc.RootElement) } finally { $doc.Dispose() }
        }
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $serializer.MaxJsonLength = [int]::MaxValue
        return , $serializer.DeserializeObject($text)
    }
}

Describe 'Extraction and envelope match the Python connector' {
    $cases = Get-ChildItem -Path (Join-Path $PSScriptRoot 'testdata') -Filter '*.xml' | ForEach-Object { @{ Name = $_.BaseName } }

    It 'extracts <Name>.xml into the checked-in raw document' -TestCases $cases {
        param($Name)
        $xml = Get-Content -LiteralPath (Join-Path $script:TestData "$Name.xml") -Raw -Encoding UTF8
        $raw = ConvertFrom-AiSocEventXml -Xml $xml
        ConvertTo-Canonical $raw | Should -BeExactly (ConvertTo-Canonical (Read-Fixture $Name 'raw'))
    }

    It 'builds the same envelope as normalize() for <Name>' -TestCases $cases {
        param($Name)
        $xml = Get-Content -LiteralPath (Join-Path $script:TestData "$Name.xml") -Raw -Encoding UTF8
        $envelope = ConvertTo-AiSocEnvelope -Raw (ConvertFrom-AiSocEventXml -Xml $xml)
        ConvertTo-Canonical $envelope | Should -BeExactly (ConvertTo-Canonical (Read-Fixture $Name 'envelope'))
    }

    It 'keeps System ProcessID and EventData ProcessId apart, as the connector does' {
        $xml = Get-Content -LiteralPath (Join-Path $script:TestData 'sysmon-1.xml') -Raw -Encoding UTF8
        $lifted = (ConvertTo-AiSocEnvelope -Raw (ConvertFrom-AiSocEventXml -Xml $xml))['raw_event']
        $keys = @($lifted.Keys)
        $keys -ccontains 'ProcessID' | Should -BeTrue
        $keys -ccontains 'ProcessId' | Should -BeTrue
        $lifted['ProcessID'] | Should -Not -Be $lifted['ProcessId']
    }

    It 'keeps the severity table identical to the connector' {
        $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\..\services\connectors\app\connectors\windows_event.py') -Raw
        $block = [regex]::Match($source, '_HIGH_EVENT_IDS = \{(?<body>[^}]*)\}').Groups['body'].Value
        $python = @{}
        foreach ($m in [regex]::Matches($block, '"(?<id>\d+)":\s*"(?<sev>\w+)"')) { $python[$m.Groups['id'].Value] = $m.Groups['sev'].Value }
        $python.Count | Should -BeGreaterThan 0
        ConvertTo-Canonical $script:SeverityByEventId | Should -BeExactly (ConvertTo-Canonical $python)
    }
}

Describe 'Channels from a scheduled task' {
    It 'splits a comma-separated -Channels value the way -File delivers it' {
        $Channels = @("Security,Microsoft-Windows-Sysmon/Operational")
        $split = @($Channels | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim("'").Trim('"') } | Where-Object { $_ })
        $split | Should -Be @('Security', 'Microsoft-Windows-Sysmon/Operational')
        $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'aisoc-forwarder.ps1') -Raw
        $source | Should -Match ([regex]::Escape("`$Channels = @(`$Channels | ForEach-Object { `$_ -split ',' }"))
    }
}

Describe 'Receipts' {
    It 'accepts a receipt that accounts for every event' {
        Test-AiSocReceipt -Receipt ([pscustomobject]@{ accepted = 199; rejected = 1 }) -Sent 200 | Should -BeTrue
    }
    It 'refuses <Why>' -TestCases @(
        @{ Why = 'a missing count'; Receipt = [pscustomobject]@{ accepted = 200 } }
        @{ Why = 'counts that do not add up'; Receipt = [pscustomobject]@{ accepted = 150; rejected = 0 } }
        @{ Why = 'a negative count'; Receipt = [pscustomobject]@{ accepted = 201; rejected = -1 } }
        @{ Why = 'a count that is not a number'; Receipt = [pscustomobject]@{ accepted = '200'; rejected = 0 } }
        @{ Why = 'no body'; Receipt = $null }
        @{ Why = 'an empty object'; Receipt = [pscustomobject]@{} }
    ) {
        param($Why, $Receipt)
        Test-AiSocReceipt -Receipt $Receipt -Sent 200 | Should -BeFalse
    }
}

Describe 'Addresses' {
    It 'turns <In> into <Out>' -TestCases @(
        @{ In = 'https://aisoc.example.com'; Out = 'https://aisoc.example.com/v1/ingest/batch' }
        @{ In = 'https://aisoc.example.com/'; Out = 'https://aisoc.example.com/v1/ingest/batch' }
        @{ In = 'http://10.0.0.5:8081/v1/ingest/batch'; Out = 'http://10.0.0.5:8081/v1/ingest/batch' }
    ) {
        param($In, $Out)
        Get-IngestUri -BaseUrl $In | Should -BeExactly $Out
    }
}

Describe 'Bookmarks' {
    It 'round-trips a record id per channel' {
        Set-AiSocBookmark -Dir $TestDrive -Channel 'Microsoft-Windows-Sysmon/Operational' -RecordId 48213
        Set-AiSocBookmark -Dir $TestDrive -Channel 'Security' -RecordId 912101
        Get-AiSocBookmark -Dir $TestDrive -Channel 'Microsoft-Windows-Sysmon/Operational' | Should -Be 48213
        Get-AiSocBookmark -Dir $TestDrive -Channel 'Security' | Should -Be 912101
    }
    It 'treats a damaged bookmark as no bookmark' {
        Set-Content -LiteralPath (Get-BookmarkPath -Dir $TestDrive -Channel 'Damaged') -Value 'not-a-number'
        Get-AiSocBookmark -Dir $TestDrive -Channel 'Damaged' | Should -BeNullOrEmpty
    }
}

Describe 'Sending a batch' {
    BeforeAll {
        $script:Envelopes = @(
            (ConvertTo-AiSocEnvelope -Raw (ConvertFrom-AiSocEventXml -Xml (Get-Content -LiteralPath (Join-Path $script:TestData 'sysmon-1.xml') -Raw -Encoding UTF8)))
        )
    }
    BeforeEach { Mock Start-Sleep {} }

    It 'succeeds when ingest accounts for the batch, and sends the connector type' {
        Mock Invoke-RestMethod { [pscustomobject]@{ accepted = 1; rejected = 0 } }
        Send-AiSocBatch -Uri 'https://aisoc.test/v1/ingest/batch' -BearerToken 't' -Envelopes $script:Envelopes | Should -BeTrue
        Should -Invoke Invoke-RestMethod -Times 1 -ParameterFilter {
            $sent = ConvertFrom-CaseSensitiveJson ([System.Text.Encoding]::UTF8.GetString($Body))
            $Headers.Authorization -eq 'Bearer t' -and $sent['connector_type'] -eq 'windows_event' -and @($sent['events']).Count -eq 1
        }
    }

    It 'retries and reports failure when the answer is not a receipt, so the bookmark stays' {
        Mock Invoke-RestMethod { [pscustomobject]@{} }
        Send-AiSocBatch -Uri 'https://aisoc.test/v1/ingest/batch' -BearerToken 't' -Envelopes $script:Envelopes -MaxAttempts 3 -WarningVariable warned -WarningAction SilentlyContinue | Should -BeFalse
        Should -Invoke Invoke-RestMethod -Times 3
        # Each attempt says why: no receipt. Not an error from reading the answer.
        @($warned).Count | Should -Be 3
        foreach ($w in $warned) { "$w" | Should -BeLike '*without a valid receipt*' }
    }

    It 'stops at once when the token is refused' {
        Mock Invoke-RestMethod {
            $response = [pscustomobject]@{ StatusCode = 401; Headers = @{} }
            $exception = New-Object System.Exception 'Unauthorized'
            $exception | Add-Member -NotePropertyName Response -NotePropertyValue $response
            throw $exception
        }
        { Send-AiSocBatch -Uri 'https://aisoc.test/v1/ingest/batch' -BearerToken 't' -Envelopes $script:Envelopes -MaxAttempts 3 } | Should -Throw '*refused the token*'
        Should -Invoke Invoke-RestMethod -Times 1
    }
}
