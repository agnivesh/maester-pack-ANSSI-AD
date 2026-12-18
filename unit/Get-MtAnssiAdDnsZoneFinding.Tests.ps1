BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-PropertyValue {
        param([uint32] $Id, [byte[]] $Data)
        $bytes = [System.Collections.Generic.List[byte]]::new()
        foreach ($value in [uint32]$Data.Length, 1, 0, 1, $Id) {
            $bytes.AddRange([BitConverter]::GetBytes([uint32]$value))
        }
        $bytes.AddRange($Data)
        $bytes.Add(0)
        , $bytes.ToArray()
    }

    # A DNS zone as the pack's search returns it.
    function Get-ZoneFixture {
        param([string] $Name, [AllowNull()] [object] $AllowUpdate)
        $attribute = @{ name = @($Name) }
        if ($null -ne $AllowUpdate) {
            $attribute['dNSProperty'] = @(
                , (ConvertTo-PropertyValue -Id 1 -Data ([byte[]](1, 0, 0, 0)))
                , (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@([byte]$AllowUpdate)))
            )
        }
        [PSCustomObject]@{
            DistinguishedName = "DC=$Name,CN=MicrosoftDNS,DC=DomainDnsZones,DC=x"
            Attribute         = $attribute
        }
    }

    function Get-Zone {
        param([object[]] $Zone)
        InModuleScope Maester -Parameters @{ Zone = $Zone } {
            param($Zone)
            @(Get-MtAnssiAdDnsZoneFinding -Zone $Zone -DnsRoot 'child.contoso.com')
        }
    }
}

Describe 'Get-MtAnssiAdDnsZoneFinding' {
    It 'gives level 1 to the zone of the domain and to the _msdcs zones, level 3 to others' {
        $result = Get-Zone -Zone @(
            Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1
            Get-ZoneFixture -Name '_msdcs.contoso.com' -AllowUpdate 1
            Get-ZoneFixture -Name 'CHILD.contoso.com' -AllowUpdate 1
            Get-ZoneFixture -Name '_msdcs.child.contoso.com' -AllowUpdate 1
            Get-ZoneFixture -Name 'contoso.com' -AllowUpdate 1
        )

        @($result | ForEach-Object { "$($_.Name):$($_.Level)" }) -join ';' | Should -BeExactly (
            '_msdcs.child.contoso.com:1;_msdcs.contoso.com:1;CHILD.contoso.com:1;' +
            'apps.contoso.com:3;contoso.com:3')
        $result[1].DistinguishedName |
            Should -BeExactly 'DC=_msdcs.contoso.com,CN=MicrosoftDNS,DC=DomainDnsZones,DC=x'
    }

    It 'returns the update setting <Value> of each zone' -ForEach @(
        @{ Value = 0 }
        @{ Value = 1 }
        @{ Value = 2 }
    ) {
        $result = Get-Zone -Zone @(Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate $Value)

        $result[0].AllowUpdate | Should -Be $Value
        $result[0].Type | Should -Be 1
    }

    It 'returns a zone whose update setting was not read, with no setting' {
        $result = Get-Zone -Zone @(Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate $null)

        $result.Count | Should -Be 1
        $null -eq $result[0].AllowUpdate | Should -Be $true
    }

    It 'gives the kind <Kind> to the object <Name>' -ForEach @(
        @{ Name = 'apps.contoso.com'; Kind = 'Zone' }
        @{ Name = '..Deleted-old.contoso.com'; Kind = 'Internal' }
        @{ Name = '..TrustAnchors'; Kind = 'Internal' }
        @{ Name = 'RootDNSServers'; Kind = 'RootHint' }
        @{ Name = 'rootdnsservers'; Kind = 'RootHint' }
        @{ Name = "apps.contoso.com`nCNF:0a1b2c3d-0000-0000-0000-000000000000"; Kind = 'Conflict' }
    ) {
        $result = Get-Zone -Zone @(Get-ZoneFixture -Name $Name -AllowUpdate 1)

        $result.Count | Should -Be 1
        $result[0].Kind | Should -Be $Kind
    }

    It 'gives the kind Conflict when only the DN has the name' {
        $zone = Get-ZoneFixture -Name 'apps.contoso.com\0ACNF:0a1b2c3d' -AllowUpdate 1
        $zone.Attribute.Remove('name')

        (Get-Zone -Zone @($zone))[0].Kind | Should -Be 'Conflict'
    }

    It 'reads the zone name from the DN when the name was not returned' {
        $zone = Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1
        $zone.Attribute.Remove('name')

        (Get-Zone -Zone @($zone))[0].Name | Should -BeExactly 'apps.contoso.com'
    }

    It 'names an object without a readable name by its DN, and goes on with the others' {
        $odd = [PSCustomObject]@{
            DistinguishedName = 'CN=odd,CN=MicrosoftDNS,DC=DomainDnsZones,DC=x'; Attribute = @{}
        }

        $result = Get-Zone -Zone @($odd, (Get-ZoneFixture -Name 'a.com' -AllowUpdate 1))

        $result.Count | Should -Be 2
        $row = $result | Where-Object Name -NE 'a.com'
        $row.Name | Should -Be $odd.DistinguishedName
        $row.Kind | Should -Be 'Zone'
        $row.Type | Should -BeNullOrEmpty
    }

    It 'returns nothing for no zone' {
        (Get-Zone -Zone @()).Count | Should -Be 0
    }
}
