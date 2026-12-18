BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:place = @{
        System = 'CN=System,DC=contoso,DC=com'
        Domain = 'DC=DomainDnsZones,DC=contoso,DC=com'
        Forest = 'DC=ForestDnsZones,DC=contoso,DC=com'
        Custom = 'DC=Custom,DC=contoso,DC=com'
    }

    # A zone row as Read-MtAnssiAdDnsZone returns it. Name is the RDN value, as it appears in the
    # distinguished name; Hidden gives the row of an object that hides its class.
    function New-Zone {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [string] $In = 'Domain', [switch] $Hidden)
        $attribute = @{}
        if (-not $Hidden) { $attribute = @{ name = @($Name); objectClass = @('top', 'dnsZone') } }
        [PSCustomObject]@{
            DistinguishedName = "DC=$Name,CN=MicrosoftDNS,$($script:place[$In])"
            Attribute         = $attribute
        }
    }

    function Get-Duplicate {
        param([object[]] $Zone)
        InModuleScope Maester -Parameters @{ Zone = $Zone } {
            Get-MtAnssiAdDuplicateDnsZone -Zone $Zone
        }
    }
}

Describe 'Get-MtAnssiAdDuplicateDnsZone' {
    It 'finds a zone stored in two partitions' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'contoso.com' -In System), (New-Zone -Name 'contoso.com' -In Domain))

        @($found.Duplicate).Count | Should -Be 1
        $found.Duplicate[0].Name | Should -Be 'contoso.com'
        $found.Duplicate[0].Place | Should -Contain $script:place.System
        $found.Duplicate[0].Place | Should -Contain $script:place.Domain
        $found.Unparsed | Should -Be 0
    }

    It 'compares the names without regard to case' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'Contoso.COM' -In Domain), (New-Zone -Name 'contoso.com' -In Forest))

        @($found.Duplicate).Count | Should -Be 1
    }

    It 'finds a zone in a custom partition and in a standard one' {
        $zone = @((New-Zone -Name 'app.contoso.com' -In Custom),
            (New-Zone -Name 'app.contoso.com' -In Forest))
        $zone[0] | Add-Member -NotePropertyName Partition -NotePropertyValue $script:place.Custom

        @((Get-Duplicate -Zone $zone).Duplicate).Count | Should -Be 1
    }

    It 'finds a zone in three partitions once' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'a.com' -In System), (New-Zone -Name 'a.com' -In Domain),
            (New-Zone -Name 'a.com' -In Forest))

        @($found.Duplicate).Count | Should -Be 1
        @($found.Duplicate[0].Place).Count | Should -Be 3
    }

    It 'does not report different zones, or one zone in one partition' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'a.com' -In System), (New-Zone -Name 'b.com' -In Domain),
            (New-Zone -Name '_msdcs.a.com' -In Forest))

        @($found.Duplicate).Count | Should -Be 0
    }

    It 'does not report the same name twice in one partition' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'a.com' -In Domain), (New-Zone -Name 'a.com' -In Domain))

        @($found.Duplicate).Count | Should -Be 0
    }

    It 'counts an object that hides its class as a zone' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'a.com' -In System), (New-Zone -Name 'a.com' -In Domain -Hidden))

        @($found.Duplicate).Count | Should -Be 1
    }

    It 'leaves out a conflict object, and counts it' {
        $conflict = New-Zone -Name 'a.com\0ACNF:11111111-2222-3333-4444-555555555555' -In Forest

        $found = Get-Duplicate -Zone @((New-Zone -Name 'a.com' -In Domain), $conflict)

        @($found.Duplicate).Count | Should -Be 0
        $found.Conflict | Should -Be 1
    }

    It 'leaves out RootDNSServers, whatever its case, and counts it' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name 'RootDNSServers' -In System),
            (New-Zone -Name 'rootdnsservers' -In Domain))

        @($found.Duplicate).Count | Should -Be 0
        $found.RootHint | Should -Be 2
    }

    It 'leaves out the zones whose name starts with two dots, and counts them' {
        $found = Get-Duplicate -Zone @(
            (New-Zone -Name '..TrustAnchors' -In Domain),
            (New-Zone -Name '..TrustAnchors' -In Forest))

        @($found.Duplicate).Count | Should -Be 0
        $found.Internal | Should -Be 2
    }

    It 'counts a distinguished name it cannot read as not assessed' {
        $odd = [PSCustomObject]@{ DistinguishedName = 'CN=odd,DC=contoso,DC=com'; Attribute = @{} }

        $found = Get-Duplicate -Zone @($odd, (New-Zone -Name 'a.com'))

        @($found.Duplicate).Count | Should -Be 0
        $found.Unparsed | Should -Be 1
    }

    It 'returns nothing for no zones' {
        $found = Get-Duplicate -Zone @()

        @($found.Duplicate).Count | Should -Be 0
        $found.Unparsed | Should -Be 0
    }
}
