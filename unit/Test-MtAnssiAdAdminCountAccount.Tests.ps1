BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.081.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdAdminCountAccount {
        InModuleScope Maester { Test-MtAnssiAdAdminCountAccount }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # The groups of a domain, with Replicator and Read-only Domain Controllers, which
    # AdminSDHolder protects too.
    function Get-GroupWithProtected {
        @(Get-FixtureGroup) + @(
            Get-FixtureObject -Name 'Replicator' -Rid 'S-1-5-32-552'
            Get-FixtureObject -Name 'Read-only Domain Controllers' -Rid '521')
    }

    function ConvertTo-Row {
        param([string] $Name, [AllowNull()] [object] $AdminCount, [object] $Uac = 512)
        $attribute = @{ sAMAccountName = @($Name); objectClass = @('top', 'user') }
        if ($null -ne $AdminCount) { $attribute['adminCount'] = @([string]$AdminCount) }
        if ($null -ne $Uac) { $attribute['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{ DistinguishedName = Get-FixtureDn $Name; Attribute = $attribute }
    }

    # What the pack reads: AdminCount maps an account name to its adminCount, Cleared names the
    # accounts that the groups Replicator and Read-only Domain Controllers reach. A name in Uac
    # gets that userAccountControl.
    function Use-AdminCountRead {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [hashtable] $AdminCount,
            [string[]] $Cleared = @(),
            [hashtable] $Uac = @{},
            [switch] $ClearedFails
        )
        $rows = foreach ($name in $AdminCount.Keys) {
            $value = 512
            if ($Uac.ContainsKey($name)) { $value = $Uac[$name] }
            ConvertTo-Row -Name $name -AdminCount $AdminCount[$name] -Uac $value
        }
        $clearedRows = foreach ($name in $Cleared) { ConvertTo-Row -Name $name -AdminCount 1 }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -eq '(&(objectClass=user)(adminCount=*))'
        } -MockWith ({ $rows }.GetNewClosure())
        if ($ClearedFails) {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(&(objectClass=user)(adminCount=1)(|*'
            } -MockWith { throw 'size limit exceeded' }
        } else {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(&(objectClass=user)(adminCount=1)(|*'
            } -MockWith ({ $clearedRows }.GetNewClosure())
        }
    }

    function Get-Ghost {
        param([string] $Name = 'ghost', [hashtable] $Extra = @{})
        Get-FixtureObject -Name $Name -Rid '1101' -Extra $Extra
    }
}

Describe 'Test-MtAnssiAdAdminCountAccount' {
    BeforeEach {
        Initialize-PrivilegedTest
        # A search that no mock covers must fail, not reach a domain controller.
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            throw "Unmocked LDAP search: $Filter" }
    }

    Context 'verdict' {
        It 'passes when only privileged accounts have adminCount 1' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No account has adminCount 0' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'fails for an enabled account with adminCount 1 that is in no privileged group' {
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), (Get-Ghost)) `
                -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1; ghost = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\), 1 of them with adminCount 1 that' -and
                $Result -match '\| User \| ghost \| True \| 1 \| 1 \|' -and
                $Result -notmatch 'alice' -and
                $Result -match 'ANSSI lists this as a warning'
            }
        }

        It 'fails for an account with adminCount 0, even a privileged one' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 0; repl = 1 } -Cleared @('repl')

            Test-MtAnssiAdAdminCountAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\), 0 of them with adminCount 1' -and
                $Result -match '\| User \| alice \| True \| 0 \| 3 \|'
            }
        }

        It 'does not report a disabled account with adminCount 1 outside the groups' {
            $ghost = Get-Ghost -Extra @{ Enabled = $false }
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), $ghost) `
                -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1; ghost = 1 } -Uac @{ ghost = 514 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $true
        }

        It 'does not report an account of Replicator or Read-only Domain Controllers' {
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), (Get-Ghost)) `
                -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1; ghost = 1 } -Cleared @('ghost')

            Test-MtAnssiAdAdminCountAccount | Should -Be $true
        }

        It 'does not report krbtgt' {
            $krbtgt = Get-FixtureObject -Name 'krbtgt' -Rid '502'
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), $krbtgt) `
                -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1; krbtgt = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $true
        }

        It 'reads only the accounts that have an adminCount, on the server' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1 }

            $null = Test-MtAnssiAdAdminCountAccount

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Filter -eq '(&(objectClass=user)(adminCount=*))' }
        }
    }

    Context 'List Object mode can hide an account from the search' {
        It 'is skipped when nothing is reported and the mode is <Name>' -ForEach @(
            @{ Name = 'on'; Configuration = [PSCustomObject]@{ DsHeuristics = '001' } }
            @{ Name = 'missing'; Configuration = $null }
        ) {
            Use-PrivilegedAd -Group (Get-GroupWithProtected) `
                -Extra @{ Configuration = $Configuration }
            Use-AdminCountRead @{ alice = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }

        It 'still fails on a finding, and gives the doubt' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected) -Extra @{
                Configuration = [PSCustomObject]@{ DsHeuristics = '001' } }
            Use-AdminCountRead @{ alice = 0; repl = 1 } -Cleared @('repl')

            Test-MtAnssiAdAdminCountAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 account' -and $Result -match 'List Object mode'
            }
        }
    }

    Context 'what cannot be assessed' {
        It 'is skipped when no account returned an adminCount' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{}

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'returned no account with adminCount 1'
            }
        }

        It 'fails on adminCount 0 even when no account returned adminCount 1, and says so' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 0 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match 'returned no account with adminCount 1'
            }
        }

        It 'is skipped when the search fails, and names the identity' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP down' }

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'CONTOSO\\\\scanner' -and
                $SkippedCustomReason -match 'LDAP down'
            }
        }

        It 'is skipped when the users were not returned' {
            Use-PrivilegedAd -User @()

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'does not report a candidate when the list of privileged accounts may be incomplete' {
            $foreign = 'CN=S-1-5-21-9-9-9-500,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), (Get-Ghost)) `
                -Group (Get-GroupWithProtected) `
                -Member @{ 'Domain Admins' = @('alice', $foreign) }
            Use-AdminCountRead @{ alice = 1; ghost = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 account\(s\) could not be assessed' -and
                $SkippedCustomReason -match 'may be incomplete'
            }
        }

        It 'fails on adminCount 0 and counts the candidates it could not assess' {
            $foreign = 'CN=S-1-5-21-9-9-9-500,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), (Get-Ghost)) `
                -Group (Get-GroupWithProtected) `
                -Member @{ 'Domain Admins' = @('alice', $foreign) }
            Use-AdminCountRead @{ alice = 0; ghost = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 account\(s\) could not be assessed' -and
                $Result -notmatch 'ghost'
            }
        }

        It 'does not report a candidate when Replicator and the RODC group were not read' {
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), (Get-Ghost)) `
                -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1; ghost = 1 } -ClearedFails

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Replicator' -and
                $SkippedCustomReason -match 'size limit exceeded'
            }
        }

        It 'does not report a candidate when the collected groups lack Replicator' {
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), (Get-Ghost))
            Use-AdminCountRead @{ alice = 1; ghost = 1 }

            Test-MtAnssiAdAdminCountAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Replicator and Read-only .* were not among' -and
                $SkippedCustomReason -match '1 account\(s\) could not be assessed'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(&(objectClass=user)(adminCount=1)(|(primaryGroupID=521)))' }
        }

        It 'still passes when the other protected groups were not read but nothing needs them' {
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1 } -ClearedFails

            Test-MtAnssiAdAdminCountAccount | Should -Be $true
        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            Use-PrivilegedAd -Group (Get-GroupWithProtected)
            Use-AdminCountRead @{ alice = 1; $evil = 0 }

            $null = Test-MtAnssiAdAdminCountAccount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }
}
