BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.113.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-BaseGroup {
        $list = @(Get-FixtureGroup -Also 'Domain Controllers')
        $list += Get-FixtureObject -Name 'Key Admins' -Rid '526'
        $list += Get-FixtureObject -Name 'Enterprise Key Admins' -Rid '527'
        $list += Get-FixtureObject -Name 'Read-only Domain Controllers' -Rid '521'
        $list
    }

    function Use-DomainSetup {
        param(
            [object[]] $User = @(Get-FixtureObject -Name 'alice' -Rid '1100'),
            [object[]] $Computer = @(),
            [object[]] $Group = @(Get-BaseGroup),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [hashtable] $Extra = @{},
            [switch] $Child
        )
        $dc = Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
            PrimaryGroupId = 516; UserAccountControl = 532480 }
        $rodc = Get-FixtureObject -Name 'RODC1' -Rid '1001' -Extra @{
            PrimaryGroupId = 521; UserAccountControl = 67112960 }
        $allComputers = @($dc, $rodc) + @($Computer)
        $dcEntries = @(
            [PSCustomObject]@{ ServerReference = $dc.DistinguishedName; IsReadOnly = $false }
            [PSCustomObject]@{ ServerReference = $rodc.DistinguishedName; IsReadOnly = $true }
        )
        $mergedExtra = @{ DomainControllers = $dcEntries }
        foreach ($key in $Extra.Keys) { $mergedExtra[$key] = $Extra[$key] }
        $params = @{
            User     = $User
            Computer = $allComputers
            Group    = $Group
            Member   = $Member
            Extra    = $mergedExtra
        }
        if ($Child) { Use-ChildAd -Privileged $params } else { Use-PrivilegedAd @params }
    }
}

Describe 'Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'pass scenarios' {
        It 'passes when only writable DCs and RODCs are in privileged groups' {
            Use-DomainSetup -Member @{
                'Domain Admins'                = @('alice')
                'Domain Controllers'           = @('DC1')
                'Read-only Domain Controllers' = @('RODC1')
                'Administrators'               = @('Domain Controllers')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No non-DC computer account or broad default group'
            }
        }

        It 'passes when a DC has unreadable userAccountControl via DomainControllers' {
            $dcNoUac = Get-FixtureObject -Name 'DC2' -Rid '1002' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = $null }
            $dcEntry = [PSCustomObject]@{
                ServerReference = $dcNoUac.DistinguishedName; IsReadOnly = $false
            }
            Use-PrivilegedAd -Computer @($dcNoUac) -Group @(Get-BaseGroup) `
                -Member @{ 'Domain Admins' = @('alice'); 'Domain Controllers' = @('DC2') } `
                -Extra @{ DomainControllers = @($dcEntry) }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $true
        }

        It 'passes in a child domain with forest root Enterprise Admins in Administrators' {
            Use-DomainSetup -Child

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $true
        }

        It 'excludes gMSA, sMSA, and dMSA accounts from non-DC computer findings' {
            $gmsa = Get-FixtureObject -Name 'gMSA1$' -Rid '1206' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $dmsa = Get-FixtureObject -Name 'dMSA1$' -Rid '1207' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096
                ObjectClass    = @('top', 'computer', 'msDS-DelegatedManagedServiceAccount')
            }
            Use-DomainSetup -Computer @($gmsa, $dmsa) -Member @{
                'Domain Admins'    = @('alice')
                'Backup Operators' = @('gMSA1$', 'dMSA1$')
            } -Extra @{ ServiceAccounts = @($gmsa) }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $true
        }
    }

    Context 'non-DC computer accounts' {
        It 'fails when a non-DC workstation is directly in Domain Admins' {
            $ws = Get-FixtureObject -Name 'WS01$' -Rid '1201' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws) -Member @{
                'Domain Admins' = @('alice', 'WS01$')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 non-DC computer account\(s\)' -and
                $Result -match '\| WS01\$ \| Computer \| True \| Domain Admins \|'
            }
        }

        It 'fails when an RODC is placed in Domain Admins' {
            Use-DomainSetup -Member @{
                'Domain Admins'                = @('alice', 'RODC1')
                'Read-only Domain Controllers' = @('RODC1')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| RODC1 \| Computer \| True \| Domain Admins \|'
            }
        }

        It 'fails when a workstation has primaryGroupID 516 without SERVER_TRUST_ACCOUNT' {
            $ws = Get-FixtureObject -Name 'WS516$' -Rid '1205' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws)

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| WS516\$ \| Computer \| True \| Domain Controllers \|'
            }
        }

        It 'fails for a disabled non-DC computer nested via a custom group' {
            $ws = Get-FixtureObject -Name 'WS02$' -Rid '1202' -Extra @{
                Enabled = $false; PrimaryGroupId = 515; UserAccountControl = 4098 }
            $nested = Get-FixtureObject -Name 'ServerAdmins' -Rid '1300'
            Use-DomainSetup -Computer @($ws) -Group (@(Get-BaseGroup) + @($nested)) `
                -Member @{
                'Domain Admins'    = @('alice')
                'Backup Operators' = @('ServerAdmins')
                'ServerAdmins'     = @('WS02$')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| WS02\$ \| Computer \| False \| Backup Operators \|'
            }
        }

        It 'fails when a non-DC computer is in Domain Admins via primaryGroupID' {
            $ws = Get-FixtureObject -Name 'WS03$' -Rid '1203' -Extra @{
                PrimaryGroupId = 512; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws)

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| WS03\$ \| Computer \| True \| Domain Admins \|'
            }
        }
    }

    Context 'broad default groups and principals' {
        It 'reports Domain Computers once without duplicating member workstations' {
            $domComputers = Get-FixtureObject -Name 'Domain Computers' -Rid '515'
            $ws1 = Get-FixtureObject -Name 'WS01$' -Rid '1201' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $ws2 = Get-FixtureObject -Name 'WS02$' -Rid '1202' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws1, $ws2) `
                -Group (@(Get-BaseGroup) + @($domComputers)) -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = @('Domain Computers')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 non-DC computer account\(s\) or broad default group\(s\)' -and
                $Result -match '\| Domain Computers \| Broad group \| N/A \| Administrators \|' -and
                $Result -notmatch 'WS01\$' -and
                $Result -notmatch 'WS02\$'
            }
        }

        It 'reports direct computer alongside nested broad group without flooding' {
            $domComputers = Get-FixtureObject -Name 'Domain Computers' -Rid '515'
            $ws1 = Get-FixtureObject -Name 'WS01$' -Rid '1201' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $ws2 = Get-FixtureObject -Name 'WS02$' -Rid '1202' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws1, $ws2) `
                -Group (@(Get-BaseGroup) + @($domComputers)) -Member @{
                'Domain Admins'  = @('alice', 'WS02$')
                'Administrators' = @('Domain Computers')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '2 non-DC computer account\(s\) or broad default group\(s\)' -and
                $Result -match ('\| WS02\$ \| Computer \| True \| ' +
                    'Administrators, Domain Admins \|') -and
                $Result -match '\| Domain Computers \| Broad group \| N/A \| Administrators \|' -and
                $Result -notmatch 'WS01\$'
            }
        }

        It 'deduplicates a broad group present in two privileged groups' {
            $domComputers = Get-FixtureObject -Name 'Domain Computers' -Rid '515'
            Use-DomainSetup -Group (@(Get-BaseGroup) + @($domComputers)) -Member @{
                'Domain Admins'    = @('alice')
                'Administrators'   = @('Domain Computers')
                'Backup Operators' = @('Domain Computers')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 non-DC computer account\(s\) or broad default group\(s\)' -and
                $Result -match ('\| Domain Computers \| Broad group \| N/A \| ' +
                    'Administrators, Backup Operators \|')
            }
        }

        It 'reports broad-SID user account Guest as Broad account with Enabled state' {
            $alice = Get-FixtureObject -Name 'alice' -Rid '1100'
            $guest = Get-FixtureObject -Name 'Guest' -Rid '501' -Extra @{ Enabled = $false }
            Use-DomainSetup -User @($alice, $guest) -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = @('Guest')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Guest \| Broad account \| False \| Administrators \|'
            }
        }

        It 'flags computer without SID as Unassessed when a broad group is present' {
            $domComputers = Get-FixtureObject -Name 'Domain Computers' -Rid '515'
            $wsNoSid = Get-FixtureObject -Name 'WSNoSid$' -Rid '1208' -Extra @{
                Sid = $null; PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($wsNoSid) `
                -Group (@(Get-BaseGroup) + @($domComputers)) -Member @{
                'Domain Admins'  = @('alice', 'WSNoSid$')
                'Administrators' = @('Domain Computers')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Domain Computers \| Broad group \| N/A \| Administrators \|' -and
                $Result -match '1 non-DC computer account\(s\) in privileged groups could not'
            }
        }

        It 'fails when <Name> (<Rid>) is nested in Print Operators' -ForEach @(
            @{ Name = 'Domain Users'; Rid = '513' }
            @{ Name = 'Users'; Rid = 'S-1-5-32-545' }
            @{ Name = 'Guests'; Rid = 'S-1-5-32-546' }
            @{ Name = 'Pre-Windows 2000 Compatible Access'; Rid = 'S-1-5-32-554' }
        ) {
            $broadGroup = Get-FixtureObject -Name $Name -Rid $Rid
            Use-DomainSetup -Group (@(Get-BaseGroup) + @($broadGroup)) -Member @{
                'Domain Admins'   = @('alice')
                'Print Operators' = @($Name)
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "\| $Name \| Broad group \| N/A \| Print Operators \|"
            }
        }

        It 'resolves friendly name for FSP <Label> (<Sid>) in Account Operators' -ForEach @(
            @{ Sid = 'S-1-5-11'; Label = 'Authenticated Users' }
            @{ Sid = 'S-1-1-0'; Label = 'Everyone' }
        ) {
            $fspDn = "CN=$Sid,CN=ForeignSecurityPrincipals,DC=contoso,DC=com"
            $script:outsideSid[$fspDn] = $Sid
            Use-DomainSetup -Member @{
                'Domain Admins'     = @('alice')
                'Account Operators' = @($fspDn)
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "\| $Label \| Broad group \| N/A \| Account Operators \|" -and
                $Result -notmatch 'unresolved'
            }
        }
    }

    Context 'fail-closed skips' {
        It 'skips when DomainControllers category is missing or empty' {
            Use-DomainSetup -Extra @{ DomainControllers = @() }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when Get-MtAnssiAdPrivilegedAccount returns a Reason' {
            $groups = @(Get-BaseGroup | Where-Object { $_.Name -ne 'Domain Admins' })
            Use-DomainSetup -Group $groups -Member @{}

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when List Object mode is enabled and there are no findings' {
            Use-DomainSetup -Extra @{
                Configuration = [PSCustomObject]@{ DsHeuristics = '001' }
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'List Object'
            }
        }

        It 'skips when a computer has unreadable primaryGroupID and no findings exist' {
            $ws = Get-FixtureObject -Name 'WS04$' -Rid '1204' -Extra @{
                PrimaryGroupId = $null; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws)

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when an unresolved member exists and there are no findings' {
            $unknownDn = 'CN=ExternalUser,DC=other,DC=com'
            Use-DomainSetup -Member @{
                'Domain Admins' = @('alice', $unknownDn)
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'fails rather than skipping when a finding exists alongside an incomplete list' {
            $ws = Get-FixtureObject -Name 'WS01$' -Rid '1201' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $unknownDn = 'CN=ExternalUser,DC=other,DC=com'
            Use-DomainSetup -Computer @($ws) -Member @{
                'Domain Admins'   = @('alice', 'WS01$')
                'Print Operators' = @($unknownDn)
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| WS01\$ \| Computer \| True \| Domain Admins \|'
            }
        }
    }
}
