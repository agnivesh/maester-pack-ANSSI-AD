BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Find-Dangerous {
        param([object[]] $Object, [string[]] $PrivilegedSid = @())
        InModuleScope Maester -Parameters @{ Object = $Object; Sid = $PrivilegedSid } {
            , @(Get-MtAnssiAdDangerousSidHistory -Object $Object -PrivilegedSid $Sid)
        }
    }

    function Get-ObjectFixture {
        param([string] $Name = 'alice', [string[]] $SidHistory = @())
        [PSCustomObject]@{
            Type              = 'User'
            Name              = $Name
            DistinguishedName = "CN=$Name,DC=north,DC=corp,DC=com"
            SidHistory        = $SidHistory
            LastLogonDate     = [datetime]'2026-09-01'
        }
    }
}

Describe 'Get-MtAnssiAdDangerousSidHistory' {
    It 'returns nothing for ordinary migrated SIDs' {
        $objects = @(Get-ObjectFixture -SidHistory @('S-1-5-21-1-2-3-1104', 'S-1-5-21-1-2-3-5000'))

        (Find-Dangerous -Object $objects).Count | Should -Be 0
    }

    It 'returns each dangerous SID of an object with its risk' {
        $history = @('S-1-5-21-1-2-3-1104', 'S-1-5-21-1-2-3-519', 'S-1-5-32-544')
        $result = Find-Dangerous -Object @(Get-ObjectFixture -Name 'bob' -SidHistory $history)

        $result.Count | Should -Be 2
        $result[0].Sid | Should -Be 'S-1-5-21-1-2-3-519'
        $result[0].Risk | Should -Be 'PrivilegedDomain'
        $result[1].Sid | Should -Be 'S-1-5-32-544'
        $result[1].Risk | Should -Be 'WellKnown'
        $result[0].Name | Should -Be 'bob'
        $result[0].Type | Should -Be 'User'
        $result[0].LastLogonDate | Should -Be ([datetime]'2026-09-01')
    }

    It 'keeps the distinguished name of the object on each SID' {
        $history = @('S-1-5-21-1-2-3-519', 'S-1-1-0')
        $result = Find-Dangerous -Object @(Get-ObjectFixture -Name 'bob' -SidHistory $history)

        $result.Count | Should -Be 2
        $result[0].DistinguishedName | Should -Be 'CN=bob,DC=north,DC=corp,DC=com'
        $result[1].DistinguishedName | Should -Be 'CN=bob,DC=north,DC=corp,DC=com'
    }

    It 'keeps the objects apart' {
        $result = Find-Dangerous -Object @(
            Get-ObjectFixture -Name 'a' -SidHistory @('S-1-1-0')
            Get-ObjectFixture -Name 'b' -SidHistory @('S-1-5-21-1-2-3-1104')
            Get-ObjectFixture -Name 'c' -SidHistory @('S-1-5-18')
        )

        $result.Count | Should -Be 2
        $result[0].Name | Should -Be 'a'
        $result[1].Name | Should -Be 'c'
    }

    It 'writes nothing without objects: <Case>' -ForEach @(
        @{ Case = 'empty list'; Object = @() }
        @{ Case = 'null, the output of a search that found nothing'; Object = $null }
    ) {
        $result = InModuleScope Maester -Parameters @{ Object = $Object } {
            Get-MtAnssiAdDangerousSidHistory -Object $Object
        }

        $null -eq $result | Should -Be $true
    }

    Context 'privileged SIDs of the domain' {
        It 'returns a SID of the list that is no reserved RID, with its own risk' {
            $result = Find-Dangerous -PrivilegedSid @('S-1-5-21-1-2-3-1104') `
                -Object @(Get-ObjectFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104'))

            $result.Count | Should -Be 1
            $result[0].Risk | Should -Be 'PrivilegedList'
            $result[0].Sid | Should -Be 'S-1-5-21-1-2-3-1104'
        }

        It 'compares the SIDs without regard to case' {
            $result = Find-Dangerous -PrivilegedSid @('s-1-5-21-1-2-3-1104') `
                -Object @(Get-ObjectFixture -SidHistory @('S-1-5-21-1-2-3-1104'))

            $result.Count | Should -Be 1
        }

        It 'does not return a SID that is not in the list' {
            $result = Find-Dangerous -PrivilegedSid @('S-1-5-21-1-2-3-1105') `
                -Object @(Get-ObjectFixture -SidHistory @('S-1-5-21-1-2-3-1104'))

            $result.Count | Should -Be 0
        }

        It 'keeps the risk of a reserved RID that is in the list too' {
            $result = Find-Dangerous -PrivilegedSid @('S-1-5-21-1-2-3-512') `
                -Object @(Get-ObjectFixture -SidHistory @('S-1-5-21-1-2-3-512'))

            $result.Count | Should -Be 1
            $result[0].Risk | Should -Be 'PrivilegedDomain'
        }

        It 'returns nothing for ordinary SIDs when the list is empty' {
            (Find-Dangerous -Object @(Get-ObjectFixture -SidHistory @('S-1-5-21-1-2-3-1104'))
            ).Count | Should -Be 0
        }
    }
}
