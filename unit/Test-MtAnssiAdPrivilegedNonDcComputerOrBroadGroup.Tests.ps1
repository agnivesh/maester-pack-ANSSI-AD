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
            [hashtable] $ObjectClass = @{},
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
        $script:classRows = @(foreach ($c in $allComputers) {
                $cls = if ($ObjectClass.ContainsKey($c.Name)) {
                    $ObjectClass[$c.Name]
                } else {
                    @('top', 'computer')
                }
                [PSCustomObject]@{
                    DistinguishedName = $c.DistinguishedName
                    Attribute         = @{ objectClass = $cls }
                }
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Attribute -contains 'objectClass' -and $Attribute.Count -eq 1
        } -MockWith {
            param($Filter)
            foreach ($row in $script:classRows) {
                if ($Filter.Contains($row.DistinguishedName)) { $row }
            }
        }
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

        It 'passes in a child domain with forest root Enterprise Admins in Administrators' {
            Use-DomainSetup -Child

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $true
        }

        It 'passes when an omitted nested group has no dangerous members via pack read' {
            $hiddenDn = 'CN=HiddenEmpty,CN=Users,DC=contoso,DC=com'
            Use-DomainSetup -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = @($hiddenDn)
            }
            Mock Add-MtAnssiAdPackReadGroup -ModuleName Maester -MockWith {
                param($Privileged)
                $dn = 'CN=HiddenEmpty,CN=Users,DC=contoso,DC=com'
                $sid = 'S-1-5-21-1-2-3-1401'
                $grp = Get-FixtureObject -Name 'HiddenEmpty' -Rid '1401'
                $entry = [PSCustomObject]@{ Kind = 'Group'; Sid = $sid; Item = $grp }
                $Privileged.Index.ByDn[$dn] = $entry
                $Privileged.Index.BySid[$sid] = $entry
                $Privileged.MemberMap[$dn] = @()
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $true
        }

        It 'excludes gMSA, sMSA, and dMSA accounts from non-DC computer findings' {
            $gmsa = Get-FixtureObject -Name 'gMSA1$' -Rid '1206' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $smsa = Get-FixtureObject -Name 'sMSA1$' -Rid '1209' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $dmsa = Get-FixtureObject -Name 'dMSA1$' -Rid '1207' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($gmsa, $smsa, $dmsa) -Member @{
                'Domain Admins'    = @('alice')
                'Backup Operators' = @('gMSA1$', 'sMSA1$', 'dMSA1$')
            } -Extra @{ ServiceAccounts = @($gmsa) } -ObjectClass @{
                'sMSA1$' = @('top', 'computer', 'msDS-ManagedServiceAccount')
                'dMSA1$' = @('top', 'computer', 'msDS-DelegatedManagedServiceAccount')
            }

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

        It 'reports direct computer without SID when Guest is the only broad entry' {
            $alice = Get-FixtureObject -Name 'alice' -Rid '1100'
            $guest = Get-FixtureObject -Name 'Guest' -Rid '501' -Extra @{ Enabled = $false }
            $wsNoSid = Get-FixtureObject -Name 'WSNoSid$' -Rid '1208' -Extra @{
                Sid = $null; PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -User @($alice, $guest) -Computer @($wsNoSid) -Member @{
                'Domain Admins'  = @('alice', 'WSNoSid$')
                'Administrators' = @('Guest')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Guest \| Broad account \| False \| Administrators \|' -and
                $Result -match '\| WSNoSid\$ \| Computer \| True \| Domain Admins \|'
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
                $Result -match '1 computer account\(s\) in privileged groups could not'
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

        It 'fails when an omitted nested group leads to Everyone via pack read' {
            $hiddenDn = 'CN=HiddenNested,CN=Users,DC=contoso,DC=com'
            $fspDn = 'CN=S-1-1-0,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
            $script:outsideSid[$fspDn] = 'S-1-1-0'
            Use-DomainSetup -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = @($hiddenDn)
            }
            Mock Add-MtAnssiAdPackReadGroup -ModuleName Maester -MockWith {
                param($Privileged)
                $dn = 'CN=HiddenNested,CN=Users,DC=contoso,DC=com'
                $fsp = 'CN=S-1-1-0,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
                $sid = 'S-1-5-21-1-2-3-1400'
                $grp = Get-FixtureObject -Name 'HiddenNested' -Rid '1400'
                $entry = [PSCustomObject]@{ Kind = 'Group'; Sid = $sid; Item = $grp }
                $Privileged.Index.ByDn[$dn] = $entry
                $Privileged.Index.BySid[$sid] = $entry
                $Privileged.MemberMap[$dn] = @($fsp)
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Everyone \| Broad group \| N/A \| Administrators \|'
            }
        }
    }

    Context 'fail-closed skips' {
        It 'skips when DomainControllers category is empty' {
            Use-DomainSetup -Extra @{ DomainControllers = @() }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when DomainControllers category is missing' {
            Use-DomainSetup
            $script:fixtureState.PSObject.Properties.Remove('DomainControllers')

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when no domain controller computer account is identified' {
            $ws = Get-FixtureObject -Name 'WS01$' -Rid '1201' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $foreignEntry = [PSCustomObject]@{
                ServerReference = 'CN=OtherDC,OU=Domain Controllers,DC=other,DC=com'
                IsReadOnly      = $false
            }
            Use-PrivilegedAd -Computer @($ws) -Group @(Get-BaseGroup) `
                -Member @{ 'Domain Admins' = @('alice') } `
                -Extra @{ DomainControllers = @($foreignEntry) }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'skips when a computer has unreadable userAccountControl and IsReadOnly false' {
            $rodcNoUac = Get-FixtureObject -Name 'RODC2' -Rid '1002' -Extra @{
                PrimaryGroupId = 521; UserAccountControl = $null }
            $dcEntry = [PSCustomObject]@{
                ServerReference = $rodcNoUac.DistinguishedName; IsReadOnly = $false
            }
            Use-PrivilegedAd -Computer @($rodcNoUac) -Group @(Get-BaseGroup) `
                -Member @{ 'Domain Admins' = @('alice', 'RODC2') } `
                -Extra @{ DomainControllers = @($dcEntry) }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when Guest has an unreadable SID and no findings exist' {
            $alice = Get-FixtureObject -Name 'alice' -Rid '1100'
            $guest = Get-FixtureObject -Name 'Guest' -Rid '501' -Extra @{
                Sid = $null; Enabled = $false }
            Use-DomainSetup -User @($alice, $guest) -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = @('Guest')
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when objectClass lookup fails for a non-DC computer and no findings exist' {
            $ws = Get-FixtureObject -Name 'WS05$' -Rid '1210' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            Use-DomainSetup -Computer @($ws) -Member @{
                'Domain Admins' = @('alice', 'WS05$')
            }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Attribute -contains 'objectClass' -and $Attribute.Count -eq 1
            } -MockWith { throw 'read failed' }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'skips when Add-MtAnssiAdPackReadGroup fails' {
            $hiddenDn = 'CN=OmittedGroup,CN=Users,DC=contoso,DC=com'
            Use-DomainSetup -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = @($hiddenDn)
            }
            Mock Add-MtAnssiAdPackReadGroup -ModuleName Maester -MockWith {
                throw 'read failed'
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'The groups that Maester did not return in full'
            }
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

        It 'fails on confirmed finding even when Add-MtAnssiAdPackReadGroup throws' {
            $ws = Get-FixtureObject -Name 'WS01$' -Rid '1201' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            $hiddenDn = 'CN=OmittedGroup,CN=Users,DC=contoso,DC=com'
            Use-DomainSetup -Computer @($ws) -Member @{
                'Domain Admins'  = @('alice', 'WS01$')
                'Administrators' = @($hiddenDn)
            }
            Mock Add-MtAnssiAdPackReadGroup -ModuleName Maester -MockWith {
                throw 'read failed'
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| WS01\$ \| Computer \| True \| Domain Admins \|' -and
                $Result -match 'The groups that Maester did not return in full'
            }
        }

        It 'skips when an unread core group is in NoMember and no findings exist' {
            Use-DomainSetup -Member @{
                'Domain Admins'  = @('alice')
                'Administrators' = $null
            }

            Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup | Should -Be $null
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
