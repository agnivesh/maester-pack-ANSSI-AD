BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:domainSid = 'S-1-5-21-1-2-3'
    $script:child = @(516, 521, 520, 512, 517, 502 | ForEach-Object { "S-1-5-21-1-2-3-$_" })
    $script:root = @($script:child) + @('S-1-5-21-1-2-3-518', 'S-1-5-21-1-2-3-519')

    function Get-Gap {
        param([AllowNull()] [string[]] $Sid, [switch] $Root, [string] $RootSid)
        if ($Root) { $RootSid = $script:domainSid }
        $parameters = @{ Sid = $Sid; DomainSid = $script:domainSid; Root = $RootSid }
        InModuleScope Maester -Parameters $parameters {
            param($Sid, $DomainSid, $Root)
            Get-MtAnssiAdDeniedGroupGap -MemberSid $Sid -DomainSid $DomainSid -ForestRootSid $Root
        } | ForEach-Object Name
    }
}

Describe 'Get-MtAnssiAdDeniedGroupGap' {
    It 'returns nothing when a child domain group holds its default members' {
        @(Get-Gap -Sid $child).Count | Should -Be 0
    }

    It 'returns nothing when a root domain group holds its default members' {
        @(Get-Gap -Sid $root -Root).Count | Should -Be 0
    }

    It 'reports <Name> when it is missing' -ForEach @(
        @{ Name = 'Domain Controllers'; Rid = 516 }
        @{ Name = 'Read-only Domain Controllers'; Rid = 521 }
        @{ Name = 'Group Policy Creator Owners'; Rid = 520 }
        @{ Name = 'Domain Admins'; Rid = 512 }
        @{ Name = 'Cert Publishers'; Rid = 517 }
        @{ Name = 'krbtgt'; Rid = 502 }
        @{ Name = 'Schema Admins'; Rid = 518 }
        @{ Name = 'Enterprise Admins'; Rid = 519 }
    ) {
        $sids = @($root | Where-Object { $_ -ne "S-1-5-21-1-2-3-$Rid" })

        @(Get-Gap -Sid $sids -Root) | Should -Be @($Name)
    }

    It 'requires Schema Admins and Enterprise Admins of the root domain in a child domain' {
        $own = $root
        $outside = 'S-1-5-21-7-8-9-518', 'S-1-5-21-7-8-9-519'

        @(Get-Gap -Sid $own -RootSid 'S-1-5-21-7-8-9') -join ',' |
            Should -BeExactly 'Schema Admins,Enterprise Admins'
        @(Get-Gap -Sid ($child + $outside) -RootSid 'S-1-5-21-7-8-9').Count | Should -Be 0
    }

    It 'leaves out Schema Admins and Enterprise Admins when the root domain is not known' {
        @(Get-Gap -Sid $child).Count | Should -Be 0
        @(Get-Gap -Sid $child -Root) -join ',' | Should -BeExactly 'Schema Admins,Enterprise Admins'
    }

    It 'reports every default member of an empty group, in order' {
        @(Get-Gap -Sid @() -Root) -join ',' | Should -BeExactly ('Domain Controllers,' +
            'Read-only Domain Controllers,Group Policy Creator Owners,Domain Admins,' +
            'Cert Publishers,krbtgt,Schema Admins,Enterprise Admins')
    }

    It 'treats a null member list as empty' {
        @(Get-Gap -Sid $null).Count | Should -Be 6
    }

    It 'gives the RID and the SID of a missing member' {
        $sids = @($root | Where-Object { $_ -ne 'S-1-5-21-1-2-3-502' })

        $result = InModuleScope Maester -Parameters @{ Sid = $sids } {
            param($Sid)
            Get-MtAnssiAdDeniedGroupGap -MemberSid $Sid -DomainSid 'S-1-5-21-1-2-3' `
                -ForestRootSid 'S-1-5-21-1-2-3'
        }

        $result.Name | Should -BeExactly 'krbtgt'
        $result.Rid | Should -Be 502
        $result.Sid | Should -BeExactly 'S-1-5-21-1-2-3-502'
    }

    It 'requires the groups of this domain, not of another one' {
        $other = @(516, 521, 520, 512, 517, 502 | ForEach-Object { "S-1-5-21-9-9-9-$_" })

        @(Get-Gap -Sid $other).Count | Should -Be 6
    }
}
