BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Format-Gap {
        param([object[]] $Entry, [bool] $NeedSite)
        InModuleScope Maester -Parameters @{ Entry = $Entry; NeedSite = $NeedSite } {
            param($Entry, $NeedSite)
            Format-MtAnssiAdControllerGap -DomainController $Entry -NeedSite:$NeedSite
        }
    }

    function Get-Entry {
        param([string] $Name, [string] $Reference,
            [string] $Site = ',CN=Servers,CN=P,CN=Sites,DC=x')
        [PSCustomObject]@{ ServerReference = $Reference; DistinguishedName = "CN=$Name$Site" }
    }
}

Describe 'Format-MtAnssiAdControllerGap' {
    It 'is empty when every entry names an account and a site' {
        Format-Gap -Entry @(Get-Entry -Name 'A' -Reference 'CN=A') -NeedSite $true |
            Should -BeNullOrEmpty
    }

    It 'names an entry without a site only when the caller needs it' {
        $entry = Get-Entry -Name 'A' -Reference 'CN=A' -Site ''

        Format-Gap -Entry @($entry) | Should -BeNullOrEmpty
        Format-Gap -Entry @($entry) -NeedSite $true | Should -Match '^1 .*no site.*: CN=A\.$'
    }

    It 'does not speak of sites when the caller does not need them' {
        Format-Gap -Entry @(Get-Entry -Name 'A') | Should -Match 'no computer account, so'
    }

    It 'says that there are others when it names only some of <Count>' -ForEach @(
        @{ Count = 3; Others = $false }, @{ Count = 4; Others = $true }
    ) {
        $entries = 1..$Count | ForEach-Object { Get-Entry -Name "A_$_" }

        $gap = Format-Gap -Entry $entries

        $gap | Should -Match "^$Count domain .*CN=A\\_1"
        $gap -match ', and others\.$' | Should -Be $Others
    }
}
