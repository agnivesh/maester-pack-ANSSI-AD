BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.085.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDnsZoneDuplicated {
        InModuleScope Maester { Test-MtAnssiAdDnsZoneDuplicated }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:base = @{
        System = 'CN=System,DC=contoso,DC=com'
        Domain = 'DC=DomainDnsZones,DC=contoso,DC=com'
        Forest = 'DC=ForestDnsZones,DC=contoso,DC=com'
    }

    function New-Zone {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [string] $In = 'Domain')
        [PSCustomObject]@{
            DistinguishedName = "DC=$Name,CN=MicrosoftDNS,$($script:base[$In])"
            Attribute         = @{ name = @($Name); objectClass = @('top', 'dnsZone') }
        }
    }

    # Mocks the scope and the read of the zones: Scope and Read give properties to replace.
    function Use-Zone {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $Zone = @((New-Zone -Name 'contoso.com'),
                (New-Zone -Name '_msdcs.contoso.com' -In Forest)),
            [hashtable] $Scope = @{},
            [hashtable] $Read = @{},
            [string] $ListObjectGap = ''
        )
        $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' } }
        $scopeValue = [PSCustomObject]@{
            SearchBase = @(); CustomBase = @(); Unhosted = @(); UnreadCrossRef = @(); Note = ''
            DnsRoot = 'contoso.com'; Reason = $null
        }
        foreach ($key in $Scope.Keys) { $scopeValue.$key = $Scope[$key] }
        $readValue = [PSCustomObject]@{
            Row = $Zone; Failure = ''; Note = 'Read as CONTOSO\\reader.'; Reason = $null
        }
        foreach ($key in $Read.Keys) { $readValue.$key = $Read[$key] }
        $listObject = [PSCustomObject]@{ Gap = $ListObjectGap; Note = '' }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Get-MtAnssiAdDnsZoneScope -ModuleName Maester -MockWith (
            { $scopeValue }.GetNewClosure())
        Mock Read-MtAnssiAdDnsZone -ModuleName Maester -MockWith ({ $readValue }.GetNewClosure())
        Mock Get-MtAnssiAdListObjectGap -ModuleName Maester -MockWith (
            { $listObject }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDnsZoneDuplicated' {
    BeforeEach { Mock Add-MtTestResultDetail -ModuleName Maester { } }

    Context 'verdict' {
        It 'passes when every zone is stored in one partition' {
            Use-Zone

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 2 DNS objects' -and $Result -match 'Not judged: 0'
            }
        }

        It 'fails when a zone is stored in two partitions, and lists where' {
            Use-Zone -Zone @((New-Zone -Name 'contoso.com' -In System),
                (New-Zone -Name 'contoso.com'), (New-Zone -Name 'other.com'))

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 DNS zone\(s\) are stored in more than one partition' -and
                $Result -match 'event 4515' -and
                $Result -match '\| contoso\.com \| .*CN=System.*DC=DomainDnsZones' -and
                $Result -notmatch 'other\.com' -and
                $Result -match 'warning, not as a vulnerability'
            }
        }

        It 'does not count conflict objects, RootDNSServers and trust anchors' {
            Use-Zone -Zone @(
                (New-Zone -Name 'a.com'), (New-Zone -Name 'a.com\0ACNF:1' -In Forest),
                (New-Zone -Name 'RootDNSServers' -In System), (New-Zone -Name 'RootDNSServers'),
                (New-Zone -Name '..TrustAnchors'), (New-Zone -Name '..TrustAnchors' -In Forest))

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Not judged: 1 conflict object\(s\), 2 RootDNSServers'
            }
        }

        It 'is skipped when only objects that are not zones were returned' {
            Use-Zone -Zone @((New-Zone -Name 'RootDNSServers' -In System),
                (New-Zone -Name '..TrustAnchors' -In Forest))

            Test-MtAnssiAdDnsZoneDuplicated | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No DNS zone stored in Active Directory was found'
            }
        }

        It 'fails and names a gap when a duplicate is found' {
            Use-Zone -Zone @((New-Zone -Name 'a.com' -In System), (New-Zone -Name 'a.com')) `
                -Scope @{ Unhosted = @('DC=ForestDnsZones,DC=contoso,DC=com') }

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'does not hold these DNS partitions'
            }
        }
    }

    Context 'what cannot be assessed' {
        It 'is skipped when the scope gives a reason' {
            Use-Zone -Scope @{ Reason = 'The DNS name of the domain was not read.' }

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -eq 'The DNS name of the domain was not read.'
            }
            Should -Invoke Read-MtAnssiAdDnsZone -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the zones cannot be read' {
            Use-Zone -Read @{ Reason = 'The DNS zones were not assessed: LDAP down.' }

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'LDAP down'
            }
        }

        It 'is skipped when a standard partition is not held by the domain controller' {
            Use-Zone -Scope @{ Unhosted = @('DC=ForestDnsZones,DC=contoso,DC=com') }

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'ForestDnsZones'
            }
        }

        It 'is skipped when a crossRef was returned without its name' {
            Use-Zone -Scope @{ UnreadCrossRef = @('CN=abc,CN=Partitions,CN=Configuration') }

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
        }

        It 'is skipped when no zone was found' {
            Use-Zone -Zone @()

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No DNS zone stored in Active Directory was found'
            }
        }

        It 'is skipped when a distinguished name cannot be read' {
            $odd = [PSCustomObject]@{
                DistinguishedName = 'CN=odd,DC=contoso,DC=com'; Attribute = @{} }
            Use-Zone -Zone @($odd, (New-Zone -Name 'a.com'))

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 DNS object\(s\) have a distinguished name'
            }
        }

        It 'is skipped when a read failed in a custom partition' {
            Use-Zone -Read @{ Failure = 'The DNS zones of the partition X were not assessed. ' }

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
        }

        It 'is skipped when List Object mode may hide a zone' {
            Use-Zone -ListObjectGap 'List Object mode may be on.'

            Test-MtAnssiAdDnsZoneDuplicated | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }
    }

    Context 'names come from the directory' {
        It 'escapes markdown in the zone name' {
            $evil = '[click](https://evil.example)'
            Use-Zone -Zone @((New-Zone -Name $evil -In System), (New-Zone -Name $evil))

            $null = Test-MtAnssiAdDnsZoneDuplicated

            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)')
            }
        }
    }
}
