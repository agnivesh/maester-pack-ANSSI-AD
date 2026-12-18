BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.053.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdSidHistoryDangerous {
        InModuleScope Maester { Test-MtAnssiAdSidHistoryDangerous }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:child = 'DC=child,DC=corp,DC=com'

    # The collector returns SidHistory as an array, of SID objects or of objects with a Value
    # property outside Windows, and DistinguishedName as text.
    function Get-ItemFixture {
        param(
            [string] $Name = 'alice', [object] $SidHistory = @(), [object] $LastLogon = $null,
            [string] $Domain = 'DC=corp,DC=com'
        )
        [PSCustomObject]@{
            SamAccountName    = $Name
            DistinguishedName = "CN=$Name,OU=Migrated,$Domain"
            SidHistory        = $SidHistory
            LastLogonDate     = $LastLogon
        }
    }

    function Use-Ad {
        param([object[]] $User = @(), [object[]] $Computer = @(), [object[]] $Group = @())
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Users = $User; Computers = $Computer; Groups = $Group
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }

    function Use-Privileged {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Reason',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([string[]] $Sid = @(), [string] $Reason = '', [bool] $Complete = $true)
        $byDn = @{}
        $account = foreach ($value in $Sid) {
            $byDn["CN=p$value,DC=corp,DC=com"] = [PSCustomObject]@{ Sid = $value }
            [PSCustomObject]@{ DistinguishedName = "CN=p$value,DC=corp,DC=com" }
        }
        $privileged = [PSCustomObject]@{
            Reason = $Reason; Complete = $Complete; ReadNote = 'Read by the pack as X.'
            Account = @($account); Group = @(); Index = @{ ByDn = $byDn }
            Unresolved = @(); UnknownPrimaryGroup = 0; Gap = @(); ListObjectGap = ''
        }
        Mock Get-MtAnssiAdPrivilegedAccount -ModuleName Maester -MockWith (
            { $privileged }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdSidHistoryDangerous' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Use-Privileged
    }

    Context 'verdict' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes when nothing has a SID history'; Sid = @(); Expected = $true }
            @{ Name = 'passes for an ordinary migrated SID'; Sid = @('S-1-5-21-1-2-3-1104')
                Expected = $true }
            @{ Name = 'passes for the first ordinary RID'; Sid = @('S-1-5-21-1-2-3-1000')
                Expected = $true }
            @{ Name = 'passes for an ordinary SID of a real domain'
                Sid = @('S-1-5-21-3623811015-3361044348-30300820-1104'); Expected = $true }
            @{ Name = 'fails for the last reserved RID'; Sid = @('S-1-5-21-1-2-3-999')
                Expected = $false }
            @{ Name = 'fails for Domain Admins'; Sid = @('S-1-5-21-1-2-3-512'); Expected = $false }
            @{ Name = 'fails for Domain Admins of a real domain'
                Sid = @('S-1-5-21-3623811015-3361044348-30300820-512'); Expected = $false }
            @{ Name = 'fails for Enterprise Admins'; Sid = @('S-1-5-21-1-2-3-519')
                Expected = $false }
            @{ Name = 'fails for the Administrator account'; Sid = @('S-1-5-21-1-2-3-500')
                Expected = $false }
            @{ Name = 'fails for Everyone'; Sid = @('S-1-1-0'); Expected = $false }
            @{ Name = 'fails for the built-in Administrators group'; Sid = @('S-1-5-32-544')
                Expected = $false }
            @{ Name = 'fails for a service SID'
                Sid = @('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
                Expected = $false }
            @{ Name = 'fails for a SID read as an object with a Value property'
                Sid = @([PSCustomObject]@{ Value = 'S-1-5-32-544' }); Expected = $false }
            @{ Name = 'fails when one of several values is dangerous'
                Sid = @('S-1-5-21-1-2-3-1104', 'S-1-5-21-1-2-3-519'); Expected = $false }
        ) {
            Use-Ad -User @(Get-ItemFixture -SidHistory $Sid)

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $Expected
        }

        It 'checks computers and groups as well as users' {
            Use-Ad -User @(Get-ItemFixture) -Computer @(
                Get-ItemFixture -Name 'pc$' -SidHistory @('S-1-5-21-1-2-3-1104')
            ) -Group @(Get-ItemFixture -Name 'g1' -SidHistory @('S-1-5-21-1-2-3-518'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false
        }

        It 'fails for a dangerous SID even when the SID history of another object is unknown' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'unknown' -SidHistory $null
                Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-519')
            )

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false
        }

        It 'fails for a dangerous SID even when another value cannot be assessed' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'odd' -SidHistory @('S-1-5-21-1-2-3')
                Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-519')
            )

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false
        }
    }

    Context 'result text' {
        It 'says how much could not be assessed when it fails for a dangerous SID' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'unknown' -SidHistory $null
                Get-ItemFixture -Name 'odd' -SidHistory @('S-1-5-21-1-2-3', 'garbage')
                Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-519')
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 users, computers and groups have an unexpected SID' -and
                $Result.Contains(
                    'a well-known SID, a privileged domain SID or the SID of a privileged ' +
                    'account or group of this domain.') -and
                $Result.Contains(
                    'The SID history of 1 user, computer or group object(s) was not returned ' +
                    'by the domain controller. 2 SID history value(s) could not be assessed') -and
                $Result -match 'User \| bob \| S-1-5-21-1-2-3-519 \|' -and
                $Result -notmatch '\| odd \|'
            }
        }

        It 'does not mention unassessed values when every value was assessed' {
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-519'))

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'could not be assessed' -and $Result -notmatch 'not returned'
            }
        }

        It 'counts the objects with a SID history when the test passes' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'a' -SidHistory @('S-1-5-21-1-2-3-1104')
                Get-ItemFixture -Name 'b'
            ) -Group @(Get-ItemFixture -Name 'g1' -SidHistory @('S-1-5-21-1-2-3-1105'))

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 2 users, computers and groups with a SID history'
            }
        }

        It 'lists each dangerous SID with its risk, and counts the objects once' {
            $history = @('S-1-5-21-1-2-3-519', 'S-1-5-32-544', 'S-1-5-21-1-2-3-1104')
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory $history) -Group @(
                Get-ItemFixture -Name 'grp' -SidHistory @('S-1-1-0')
                Get-ItemFixture -Name 'fine' -SidHistory @('S-1-5-21-1-2-3-1104')
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 users, computers and groups' -and
                $Result -match 'User \| bob \| S-1-5-21-1-2-3-519 \| Privileged domain SID \|' -and
                $Result -match 'User \| bob \| S-1-5-32-544 \| Well-known SID \|' -and
                $Result -match 'Group \| grp \| S-1-1-0 \| Well-known SID \|' -and
                $Result -notmatch '1104' -and $Result -notmatch 'fine'
            }
        }

        It 'counts two objects of the same name in two domains as two objects' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'bob' -SidHistory @('S-1-1-0') -Domain 'DC=corp,DC=com'
                Get-ItemFixture -Name 'bob' -SidHistory @('S-1-1-0') -Domain $child
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 users, computers and groups' -and
                $Result.Contains('| corp.com | User | bob | S-1-1-0 | Well-known SID |') -and
                $Result.Contains('| child.corp.com | User | bob | S-1-1-0 | Well-known SID |')
            }
        }

        It 'shows the domain of each object, read from its distinguished name' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'bob' -SidHistory @('S-1-1-0') -Domain $child
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result.Contains(
                    "| child.corp.com | User | bob | S-1-1-0 | Well-known SID | n/a |`n")
            }
        }

        It 'sorts privileged domain SIDs before well-known SIDs, then by type and name' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'a' -SidHistory @('S-1-1-0')
                Get-ItemFixture -Name 'z' -SidHistory @('S-1-5-21-1-2-3-512')
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match '(?s)User \| z \| .*Privileged domain SID.*User \| a \| .*Well-known'
            }
        }

        It 'sorts by type, then name, within the same risk' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'zed' -SidHistory @('S-1-1-0')
                Get-ItemFixture -Name 'abe' -SidHistory @('S-1-1-0')
            ) -Computer @(
                Get-ItemFixture -Name 'pc$' -SidHistory @('S-1-1-0')
            ) -Group @(
                Get-ItemFixture -Name 'zzz' -SidHistory @('S-1-1-0')
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match (
                    '(?s)Computer \| pc\$ \|.*Group \| zzz \|.*User \| abe \|.*User \| zed \|')
            }
        }

        It 'shows the last logon, or n/a when there is none' {
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-1-0') `
                    -LastLogon ([datetime]'2026-07-04')) -Group @(
                Get-ItemFixture -Name 'grp' -SidHistory @('S-1-1-0')
            )

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Group \| grp \| S-1-1-0 \| Well-known SID \| n/a \|' -and
                $Result -match 'User \| bob \| S-1-1-0 \| Well-known SID \| 2026-07-04 \|'
            }
        }

        It 'escapes markdown and line breaks in the object name' {
            $evil = "[click](https://evil.example)|x`r`ny"
            Use-Ad -User @(Get-ItemFixture -Name $evil -SidHistory @('S-1-1-0'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result.Contains(
                    '| corp.com | User | \[click\]\(https\://evil.example\)\|x y | S-1-1-0 | ' +
                    "Well-known SID | n/a |`n")
            }
        }
    }

    Context 'privileged accounts and groups of the domain' {
        It 'fails for the SID of a privileged account whose RID is 1000 or more' {
            Use-Privileged -Sid 'S-1-5-21-1-2-3-1104'
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'User \| bob \| S-1-5-21-1-2-3-1104 \| Privileged account or group'
            }
        }

        It 'passes for the SID of an account that is not in the list' {
            Use-Privileged -Sid 'S-1-5-21-1-2-3-1105'
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $true
        }

        It 'says in the pass that the list was compared' {
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104'))

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'were compared' -and $Result -notmatch 'incomplete'
            }
        }

        It 'passes and states the limit when the list may be incomplete' {
            Use-Privileged -Complete $false
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'fails on a reserved RID and states the limit when the list may be incomplete' {
            Use-Privileged -Complete $false
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-512'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'passes and says so when the list could not be made' {
            Use-Privileged -Reason 'Groups not returned.'
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'could not be listed' -and $Result -match 'Groups not returned'
            }
        }

        It 'still fails on a well-known SID when the list could not be made' {
            Use-Privileged -Reason 'Groups not returned.'
            Use-Ad -User @(Get-ItemFixture -Name 'bob' -SidHistory @('S-1-1-0'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match 'could not be listed' }
        }

        It 'is still skipped for an unread SID history, with the note' {
            Use-Privileged -Complete $false
            Use-Ad -User @(
                (Get-ItemFixture -Name 'bob' -SidHistory @('S-1-5-21-1-2-3-1104')),
                (Get-ItemFixture -Name 'unknown' -SidHistory $null)
            )

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match '^The SID history of 1' -and
                $SkippedCustomReason -match 'may be incomplete'
            }
        }
    }

    Context 'data requested' {
        It 'reads the Domain, Users, Computers, Groups and Configuration categories' {
            Use-Ad -User @(Get-ItemFixture)

            $null = Test-MtAnssiAdSidHistoryDangerous

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 5 -and $Categories -contains 'Users' -and
                $Categories -contains 'Computers' -and $Categories -contains 'Groups' -and
                $Categories -contains 'Domain' -and $Categories -contains 'Configuration'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when there is no data' {
            Use-Ad

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'user, computer or group'
            }
        }

        It 'runs when users and computers are collected but empty' {
            Use-Ad -Group @(Get-ItemFixture -Name 'g1' -SidHistory @('S-1-1-0'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $false
        }

        It 'is skipped, not passed, when the SID history of an object was not returned' {
            Use-Ad -User @(
                Get-ItemFixture -Name 'unknown' -SidHistory $null
                Get-ItemFixture -Name 'fine' -SidHistory @('S-1-5-21-1-2-3-1104')
            )

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^The SID history of 1 user, computer or group'
            }
        }

        It 'is skipped, not passed, when a user entry is null' {
            Use-Ad -User @($null, (Get-ItemFixture -Name 'fine'))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $null

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped, not passed, when a SID history value cannot be assessed: <Case>' -ForEach @(
            @{ Case = 'bytes the collector could not decode'; Value = [byte[]](1, 5, 0, 0) }
            @{ Case = 'text'; Value = 'garbage' }
            @{ Case = 'a domain SID without a RID'; Value = 'S-1-5-21-1-2-3' }
            @{ Case = 'S-1-5-21 alone'; Value = 'S-1-5-21' }
            @{ Case = 'five values after 21'; Value = 'S-1-5-21-1-2-3-4-1104' }
            @{ Case = 'a hex identifier authority'; Value = 'S-1-0x000000000005-32-544' }
        ) {
            Use-Ad -User @(Get-ItemFixture -Name 'odd' -SidHistory @(, $Value))

            Test-MtAnssiAdSidHistoryDangerous | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 SID history value\(s\) could not be assessed'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdSidHistoryDangerous } | Should -Throw 'LDAP bind failed'

        }
    }

    It 'is skipped when the <Collection> collection was not returned' -ForEach @(
        @{ Collection = 'Users' }
        @{ Collection = 'Computers' }
        @{ Collection = 'Groups' }
    ) {
        $props = [ordered]@{ Users = @(); Computers = @(); Groups = @() }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdSidHistoryDangerous | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
