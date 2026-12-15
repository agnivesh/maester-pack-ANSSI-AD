BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-PrivilegedFixture {
        param([string[]] $Account = @(), [string[]] $Group = @(), [hashtable] $Sid = @{})
        $byDn = @{}
        foreach ($key in $Sid.Keys) { $byDn[$key] = [PSCustomObject]@{ Sid = $Sid[$key] } }
        [PSCustomObject]@{
            Account = @($Account | ForEach-Object { [PSCustomObject]@{ DistinguishedName = $_ } })
            Group   = $Group
            Index   = @{ ByDn = $byDn }
        }
    }

    function Find-Sid {
        param([object] $Privileged)
        InModuleScope Maester -Parameters @{ P = $Privileged } {
            , @(Get-MtAnssiAdPrivilegedSid -Privileged $P)
        }
    }
}

Describe 'Get-MtAnssiAdPrivilegedSid' {
    It 'returns the SIDs of the privileged accounts and of the groups walked' {
        $privileged = Get-PrivilegedFixture -Account 'CN=adm,DC=c' -Group 'CN=ops,DC=c' `
            -Sid @{ 'CN=adm,DC=c' = 'S-1-5-21-1-2-3-1104'; 'CN=ops,DC=c' = 'S-1-5-21-1-2-3-1105' }

        $result = Find-Sid -Privileged $privileged

        $result.Count | Should -Be 2
        $result | Should -Contain 'S-1-5-21-1-2-3-1104'
        $result | Should -Contain 'S-1-5-21-1-2-3-1105'
    }

    It 'leaves out an object whose SID was not read' {
        $privileged = Get-PrivilegedFixture -Account 'CN=adm,DC=c', 'CN=nosid,DC=c' `
            -Sid @{ 'CN=adm,DC=c' = 'S-1-5-21-1-2-3-1104'; 'CN=nosid,DC=c' = '' }

        (Find-Sid -Privileged $privileged).Count | Should -Be 1
    }

    It 'leaves out an object that is not in the index' {
        $privileged = Get-PrivilegedFixture -Group 'CN=gone,DC=c'

        (Find-Sid -Privileged $privileged).Count | Should -Be 0
    }

    It 'returns each SID once' {
        $privileged = Get-PrivilegedFixture -Account 'CN=a,DC=c' -Group 'CN=a,DC=c' `
            -Sid @{ 'CN=a,DC=c' = 'S-1-5-21-1-2-3-1104' }

        (Find-Sid -Privileged $privileged).Count | Should -Be 1
    }

    It 'returns nothing when there is no list' {
        $privileged = [PSCustomObject]@{ Account = @(); Group = @(); Index = $null }

        (Find-Sid -Privileged $privileged).Count | Should -Be 0
    }
}
