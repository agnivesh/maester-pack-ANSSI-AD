BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Gap {
        param(
            [hashtable] $Scope = @{}, [hashtable] $Read = @{}, [hashtable] $Result = @{},
            [string] $ListObjectGap = ''
        )
        $scopeValue = [PSCustomObject]@{ Unhosted = @(); UnreadCrossRef = @() }
        foreach ($key in $Scope.Keys) { $scopeValue.$key = $Scope[$key] }
        $readValue = [PSCustomObject]@{ Failure = '' }
        foreach ($key in $Read.Keys) { $readValue.$key = $Read[$key] }
        $resultValue = [PSCustomObject]@{ Compared = 1; Unparsed = 0 }
        foreach ($key in $Result.Keys) { $resultValue.$key = $Result[$key] }
        InModuleScope Maester -Parameters @{
            Scope = $scopeValue; Read = $readValue; Result = $resultValue; List = $ListObjectGap
        } {
            Get-MtAnssiAdDuplicateDnsZoneGap -Scope $Scope -Read $Read -Result $Result `
                -ListObjectGap $List
        }
    }
}

Describe 'Get-MtAnssiAdDuplicateDnsZoneGap' {
    It 'returns nothing when everything could be compared' {
        @(Get-Gap).Count | Should -Be 0
    }

    It 'names the partitions the domain controller does not hold' {
        $gap = @(Get-Gap -Scope @{ Unhosted = @('DC=ForestDnsZones,DC=contoso,DC=com') })

        $gap.Count | Should -Be 1
        $gap[0] | Should -Match 'does not hold these DNS partitions.*ForestDnsZones'
    }

    It 'names the crossRef objects that were returned without a name' {
        $gap = @(Get-Gap -Scope @{ UnreadCrossRef = @('CN=abc,CN=Partitions') })

        $gap[0] | Should -Match 'without their nCName.*CN=abc'
    }

    It 'counts the objects with a distinguished name it cannot read' {
        (Get-Gap -Result @{ Unparsed = 2 }) | Should -Match '^2 DNS object\(s\) have a dist'
    }

    It 'says that no zone was found' {
        (Get-Gap -Result @{ Compared = 0 }) |
            Should -Match 'No DNS zone stored in Active Directory'
    }

    It 'does not say that no zone was found when a name could not be read' {
        @(Get-Gap -Result @{ Compared = 0; Unparsed = 1 }).Count | Should -Be 1
    }

    It 'gives the failure of a custom partition and the List Object mode, trimmed' {
        $gap = @(Get-Gap -Read @{ Failure = 'A partition failed. ' } -ListObjectGap 'List Object. ')

        $gap | Should -Be @('A partition failed.', 'List Object.')
    }
}
