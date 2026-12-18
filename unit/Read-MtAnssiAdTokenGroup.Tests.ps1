BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }

    # The binary form of S-1-5-32-544 and of S-1-5-21-1-2-3-512.
    $script:administrators = [byte[]]@(1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0)
    $script:domainAdmins = [byte[]]@(1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0,
        3, 0, 0, 0, 0, 2, 0, 0)

    function New-Response {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([byte[][]] $Sid, [switch] $NoEntry)
        $attributes = @{}
        if ($Sid) {
            $attribute = [PSCustomObject]@{ Value = $Sid }
            $attribute | Add-Member -MemberType ScriptMethod -Name GetValues -Value {
                , @($this.Value) }
            $attributes['tokenGroups'] = $attribute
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

    function Read-Token {
        InModuleScope Maester -Parameters @{ Evidence = $script:evidence } {
            Read-MtAnssiAdTokenGroup -Evidence $Evidence
        }
    }
}

Describe 'Read-MtAnssiAdTokenGroup' {
    It 'returns the SIDs of the token of the bound identity, and the server' {
        Use-Directory -Response (New-Response -Sid @($administrators, $domainAdmins))

        $read = Read-Token

        $read.Sid | Should -Be @('S-1-5-32-544', 'S-1-5-21-1-2-3-512')
        $read.Server | Should -Be 'dc1.contoso.com'
    }

    It 'asks the root DSE, with no base, for tokenGroups by name' {
        Use-Directory -Response (New-Response -Sid @(, $administrators))

        $null = Read-Token

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $Request.DistinguishedName -eq '' -and
            $Request.Scope -eq [System.DirectoryServices.Protocols.SearchScope]::Base -and
            $Request.Attributes -contains 'tokenGroups'
        }
    }

    It 'returns no SID when the root DSE has no tokenGroups' {
        Use-Directory -Response (New-Response -Sid $null)

        @((Read-Token).Sid).Count | Should -Be 0
    }

    It 'leaves out a value that is not a SID' {
        Use-Directory -Response (New-Response -Sid @($administrators, [byte[]]@(9, 9)))

        @((Read-Token).Sid) | Should -Be @('S-1-5-32-544')
    }

    It 'throws when the root DSE gives no entry' {
        Use-Directory -Response (New-Response -Sid $null -NoEntry)

        { Read-Token } | Should -Throw '*no root DSE entry*'
    }
}
