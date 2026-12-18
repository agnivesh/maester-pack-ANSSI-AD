BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }

    # A search entry whose attributes answer GetValues, as System.DirectoryServices.Protocols does.
    function New-Response {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([AllowNull()] [string] $CurrentTime, [switch] $NoEntry)
        $attributes = @{}
        if ($CurrentTime) {
            $attribute = [PSCustomObject]@{ Value = $CurrentTime }
            $attribute | Add-Member -MemberType ScriptMethod -Name GetValues -Value {
                , @($this.Value) }
            $attributes['currentTime'] = $attribute
        }
        $entries = @()
        if (-not $NoEntry) { $entries = @([PSCustomObject]@{ Attributes = $attributes }) }
        [PSCustomObject]@{ Entries = $entries }
    }

    function Use-Directory {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param([object] $Response)
        Mock Get-MtAnssiAdLdapEndpoint -ModuleName Maester -MockWith {
            [PSCustomObject]@{ Server = 'dc1.contoso.com'; Port = 636; TlsMode = 'Ldaps' } }
        Mock Get-MtAnssiAdSharedLdapConnection -ModuleName Maester -MockWith { 'connection' }
        Mock Send-MtAnssiAdLdapRequest -ModuleName Maester -MockWith ({ $Response }.GetNewClosure())
    }

    function Read-Time {
        InModuleScope Maester -Parameters @{ Evidence = $script:evidence } {
            Read-MtAnssiAdDirectoryTime -Evidence $Evidence
        }
    }
}

Describe 'Read-MtAnssiAdDirectoryTime' {
    It 'returns the time of the domain controller in UTC, and its name' {
        Use-Directory -Response (New-Response -CurrentTime '20261218123456.0Z')

        $read = Read-Time

        $read.Time | Should -Be ([datetime]::new(2026, 12, 18, 12, 34, 56, [DateTimeKind]::Utc))
        $read.Time.Kind | Should -Be 'Utc'
        $read.Server | Should -Be 'dc1.contoso.com'
    }

    It 'asks the root DSE, with no base, for the current time' {
        Use-Directory -Response (New-Response -CurrentTime '20261218123456.0Z')

        $null = Read-Time

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $Request.DistinguishedName -eq '' -and
            $Request.Scope -eq [System.DirectoryServices.Protocols.SearchScope]::Base -and
            $Request.Attributes -contains 'currentTime'
        }
    }

    It 'throws when the root DSE gives no entry' {
        Use-Directory -Response (New-Response -CurrentTime $null -NoEntry)

        { Read-Time } | Should -Throw '*no root DSE entry*'
    }

    It 'throws when the time is missing' {
        Use-Directory -Response (New-Response -CurrentTime $null)

        { Read-Time } | Should -Throw '*currentTime*'
    }

    It 'throws when the time is not a generalized time (<Value>)' -ForEach @(
        @{ Value = 'yesterday' }
        @{ Value = '2026121812' }
        @{ Value = '20261318123456.0Z' }
    ) {
        Use-Directory -Response (New-Response -CurrentTime $Value)

        { Read-Time } | Should -Throw '*currentTime*'
    }

    It 'lets the error of the connection reach the caller' {
        Mock Get-MtAnssiAdLdapEndpoint -ModuleName Maester -MockWith { throw 'no evidence' }

        { Read-Time } | Should -Throw 'no evidence'
    }
}
