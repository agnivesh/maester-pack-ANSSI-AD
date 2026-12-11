BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Gap {
        param([object[]] $Zone = @(), [string[]] $Unhosted = @())
        InModuleScope Maester -Parameters @{ Zone = $Zone; Unhosted = $Unhosted } {
            param($Zone, $Unhosted)
            Get-MtAnssiAdDnsZoneGap -Zone $Zone -Unhosted $Unhosted
        }
    }

    function Get-ZoneRow {
        param([AllowNull()] [object] $AllowUpdate)
        [PSCustomObject]@{ Name = 'z'; AllowUpdate = $AllowUpdate }
    }
}

Describe 'Get-MtAnssiAdDnsZoneGap' {
    It 'is empty when every zone was read and every DNS partition is held' {
        Get-Gap -Zone @((Get-ZoneRow 0), (Get-ZoneRow 1), (Get-ZoneRow 2)) | Should -BeExactly ''
    }

    It 'counts the zones whose update setting is <Name>' -ForEach @(
        @{ Name = 'unread'; Value = $null }
        @{ Name = 'unknown'; Value = 7 }
    ) {
        Get-Gap -Zone @((Get-ZoneRow 2), (Get-ZoneRow $Value)) | Should -BeExactly (
            'DNS zones whose dynamic update setting could not be read were not assessed: 1. ')
    }

    It 'names the DNS partitions the domain controller does not hold, escaped' {
        Get-Gap -Zone @(Get-ZoneRow 2) -Unhosted 'DC=ForestDnsZones,DC=a_b,DC=com' |
            Should -BeExactly ('The domain controller read does not hold these DNS partitions, ' +
                'whose zones were not assessed: DC=ForestDnsZones,DC=a\_b,DC=com. ')
    }

    It 'says when no zone was found' {
        Get-Gap -Zone @() | Should -BeLike 'No DNS zone stored in Active Directory was found*'
    }
}
