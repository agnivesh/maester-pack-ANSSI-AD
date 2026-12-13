BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # The state of a domain, with what the search of the Partitions container gives.
    function Get-Root {
        param(
            [string] $DnsRoot = 'b.child.root.com', [string] $Forest = 'root.com',
            [AllowNull()] [object[]] $Trust = @(), [string] $RootDn = 'DC=root,DC=com',
            [string] $Configuration = 'CN=Configuration,DC=root,DC=com',
            [object[]] $Reference = @([PSCustomObject]@{
                    DistinguishedName = 'DC=root,DC=com'; Sid = 'S-1-5-21-7-8-9' })
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = $DnsRoot; Forest = $Forest
                DomainSID = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3' } }
            Trusts           = $Trust
            RootDSE          = [PSCustomObject]@{
                RootDomainNamingContext = $RootDn; ConfigurationNamingContext = $Configuration }
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1' }
        }
        $script:row = [PSCustomObject]@{ DistinguishedName = 'CN=ROOT'; Reference = $Reference }
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -MockWith { $script:row }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdForestRoot -State $State
        }
    }
}

Describe 'Get-MtAnssiAdForestRoot' {
    It 'gives the SID of the domain itself in the forest root, without a search' {
        $root = Get-Root -DnsRoot 'root.com'

        $root.Sid | Should -BeExactly 'S-1-5-21-1-2-3'
        $root.Reason | Should -BeNullOrEmpty
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly
    }

    It 'takes the SID from the trust with the root, without a search' {
        $root = Get-Root -DnsRoot 'child.root.com' -Trust @([PSCustomObject]@{
                TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = 'S-1-5-21-4-5-6' })

        $root.Sid | Should -BeExactly 'S-1-5-21-4-5-6'
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly
    }

    It 'takes the SID from the cross-reference of the root when <Name>' -ForEach @(
        @{ Name = 'the parent is not the root'; Trust = @([PSCustomObject]@{
                    TrustPartner = 'child.root.com'; TrustAttributes = 0x20
                    Sid = 'S-1-5-21-4-5-6' }) }
        @{ Name = 'the trusts were not collected'; Trust = $null }
    ) {
        $root = Get-Root -Trust $Trust

        $root.Sid | Should -BeExactly 'S-1-5-21-7-8-9'
        $root.Reason | Should -BeNullOrEmpty
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $SearchBase -eq 'CN=Partitions,CN=Configuration,DC=root,DC=com' -and
            $Scope -eq 'OneLevel' -and $Attribute -eq 'nCName' -and
            $Filter -eq '(nCName=DC=root,DC=com)'
        }
    }

    It 'gives no SID, with the reason, when the cross-reference <Name>' -ForEach @(
        @{ Name = 'was not found'; Reference = @() }
        @{ Name = 'gives no SID'; Reference = @([PSCustomObject]@{
                    DistinguishedName = 'DC=root,DC=com'; Sid = '' }) }
        @{ Name = 'is that of another domain'; Reference = @([PSCustomObject]@{
                    DistinguishedName = 'DC=child,DC=root,DC=com'; Sid = 'S-1-5-21-4-5-6' }) }
        @{ Name = 'gives the SID of an account'; Reference = @([PSCustomObject]@{
                    DistinguishedName = 'DC=root,DC=com'; Sid = 'S-1-5-21-4-5-6-500' }) }
    ) {
        $root = Get-Root -Reference $Reference

        $root.Sid | Should -BeNullOrEmpty
        $root.Reason | Should -Match 'not found among the trusts.*cross-reference'
    }

    It 'gives no SID, without a search, when the RootDSE lacks <Name>' -ForEach @(
        @{ Name = 'the root domain'; Set = @{ RootDn = '' } }
        @{ Name = 'the configuration partition'; Set = @{ Configuration = '' } }
    ) {
        $root = Get-Root @Set

        $root.Sid | Should -BeNullOrEmpty
        $root.Reason | Should -Match 'RootDSE'
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly
    }

    It 'gives the error when the search fails' {
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -MockWith { throw 'Down.' }
        $state = [PSCustomObject]@{
            Domain  = [PSCustomObject]@{ DnsRoot = 'child.root.com'; Forest = 'root.com' }
            RootDSE = [PSCustomObject]@{ RootDomainNamingContext = 'DC=root,DC=com'
                ConfigurationNamingContext = 'CN=Configuration,DC=root,DC=com' }
        }
        $root = InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdForestRoot -State $State
        }

        $root.Sid | Should -BeNullOrEmpty
        $root.Reason | Should -Match 'Down\.'
    }

    It 'gives no SID, without a search, when the name of the forest is not known' {
        $root = Get-Root -Forest ''

        $root.Sid | Should -BeNullOrEmpty
        $root.Reason | Should -Match 'no DNS name or forest'
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly
    }
}
