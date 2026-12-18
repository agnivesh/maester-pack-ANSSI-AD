BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Gap {
        param([object[]] $Zone = @(), [string[]] $Unhosted = @(), [string[]] $UnreadCrossRef = @())
        InModuleScope Maester -Parameters @{
            Zone = $Zone; Unhosted = $Unhosted; UnreadCrossRef = $UnreadCrossRef
        } {
            param($Zone, $Unhosted, $UnreadCrossRef)
            Get-MtAnssiAdDnsZoneGap -Zone $Zone -Unhosted $Unhosted -UnreadCrossRef $UnreadCrossRef
        }
    }

    function Get-ZoneRow {
        param([AllowNull()] [object] $AllowUpdate, [AllowNull()] [object] $Type = 1)
        [PSCustomObject]@{ Name = 'z'; Type = $Type; AllowUpdate = $AllowUpdate }
    }
}

Describe 'Get-MtAnssiAdDnsZoneGap' {
    It 'is empty when every zone was read and every DNS partition is held' {
        Get-Gap -Zone @((Get-ZoneRow 0), (Get-ZoneRow 1), (Get-ZoneRow 2)) | Should -BeExactly ''
    }

    It 'counts the primary zones whose update setting is <Name>' -ForEach @(
        @{ Name = 'unread'; Value = $null }
        @{ Name = 'unknown'; Value = 7 }
    ) {
        Get-Gap -Zone @((Get-ZoneRow 2), (Get-ZoneRow $Value)) | Should -BeExactly (
            'DNS zones whose class, type or dynamic update setting could not be read were not ' +
            'assessed (1): z. ')
    }

    It 'names the zones that could not be read, escaped' {
        $zone = [PSCustomObject]@{
            Name = 'a_b[x](https://e.example)'; Type = $null; AllowUpdate = 2
        }

        Get-Gap -Zone @($zone) | Should -BeExactly (
            'DNS zones whose class, type or dynamic update setting could not be read were not ' +
            'assessed (1): a\_b\[x\]\(https\://e.example\). ')
    }

    It 'names ten zones that could not be read and counts the rest' {
        $zone = 1..12 | ForEach-Object {
            [PSCustomObject]@{ Name = "z$_"; Type = $null; AllowUpdate = 2 }
        }

        Get-Gap -Zone $zone | Should -BeExactly (
            'DNS zones whose class, type or dynamic update setting could not be read were not ' +
            'assessed (12): z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, and 2 more. ')
    }

    It 'names ten zones without "and more"' {
        $zone = 1..10 | ForEach-Object {
            [PSCustomObject]@{ Name = "z$_"; Type = $null; AllowUpdate = 2 }
        }

        Get-Gap -Zone $zone | Should -Not -BeLike '*and * more*'
    }

    It 'counts the zones whose type was not read' {
        Get-Gap -Zone @((Get-ZoneRow 2), (Get-ZoneRow 2 -Type $null)) |
            Should -BeLike '*could not be read were not assessed (1): z. '
    }

    It 'does not count a <Name> zone without an update setting, which is not judged' -ForEach @(
        @{ Name = 'secondary'; Type = 2 }
        @{ Name = 'stub'; Type = 3 }
        @{ Name = 'forwarder'; Type = 4 }
    ) {
        Get-Gap -Zone @((Get-ZoneRow 2), (Get-ZoneRow $null -Type $Type)) | Should -BeExactly ''
    }

    It 'names the DNS partitions the domain controller does not hold, escaped' {
        Get-Gap -Zone @(Get-ZoneRow 2) -Unhosted 'DC=ForestDnsZones,DC=a_b,DC=com' |
            Should -BeExactly ('The domain controller read does not hold these DNS partitions, ' +
                'whose zones were not assessed: DC=ForestDnsZones,DC=a\_b,DC=com. ')
    }

    It 'names the crossRef objects that could not be read, escaped' {
        Get-Gap -Zone @(Get-ZoneRow 2) -UnreadCrossRef 'CN=a_b,CN=Partitions,DC=x' |
            Should -BeExactly ('These objects of CN=Partitions were returned without their ' +
                'nCName or their class, so a partition that holds DNS zones may have been ' +
                'missed: ' +
                'CN=a\_b,CN=Partitions,DC=x. ')
    }

    It 'says when no zone was found' {
        Get-Gap -Zone @() | Should -BeLike 'No DNS zone stored in Active Directory was found*'
    }
}
