BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.019.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcStalePassword {
        InModuleScope Maester { Test-MtAnssiAdDcStalePassword }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'DC1',
            [int] $PrimaryGroupId = 516,
            [AllowNull()] [Nullable[double]] $PasswordDaysAgo = 10,
            [AllowNull()] [Nullable[bool]] $Enabled = $true,
            [AllowNull()] [object] $Flags = $null,
            [string] $Sid = 'S-1-5-21-1-2-3-1000'
        )
        $passwordLastSet = $null
        if ($null -ne $PasswordDaysAgo) {
            $passwordLastSet = (Get-Date).ToUniversalTime().AddDays(-$PasswordDaysAgo)
        }
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            PrimaryGroupId     = $PrimaryGroupId
            Enabled            = $Enabled
            PasswordLastSet    = $passwordLastSet
            UserAccountControl = $Flags
            Sid                = $Sid
        }
    }

    function Use-Ad {
        param([object[]] $Computer, [object[]] $DomainController = @())
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Domain            = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3'
        }
            Computers         = $Computer
            DomainControllers = $DomainController
            ProtocolEvidence  = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDcStalePassword' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'age of the password' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes with the default change of 30 days'; DaysAgo = 30; Expected = $true }
            @{ Name = 'passes just under 45 days'; DaysAgo = 44; Expected = $true }
            @{ Name = 'fails just over 45 days'; DaysAgo = 46; Expected = $false }
            @{ Name = 'fails after a year'; DaysAgo = 365; Expected = $false }
            @{ Name = 'fails when the password was never set'; DaysAgo = $null; Expected = $false }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -PasswordDaysAgo $DaysAgo)

            Test-MtAnssiAdDcStalePassword | Should -Be $Expected
        }

        It 'fails when one of several controllers is stale' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'A'
                Get-ComputerFixture -Name 'B' -PasswordDaysAgo 90
                Get-ComputerFixture -Name 'C'
            )

            Test-MtAnssiAdDcStalePassword | Should -Be $false
        }

        It 'evaluates read-only domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'RO1' -PrimaryGroupId 521 -PasswordDaysAgo 90
            )

            Test-MtAnssiAdDcStalePassword | Should -Be $false
        }

        It 'ignores computers that are not domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'DC1'
                Get-ComputerFixture -Name 'PC1' -PrimaryGroupId 515 -PasswordDaysAgo 400
            )

            Test-MtAnssiAdDcStalePassword | Should -BeTrue
        }

        It 'fails for a disabled domain controller account with a stale password' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'DC1'
                Get-ComputerFixture -Name 'OLD' -PasswordDaysAgo 400 -Enabled $false
            )

            Test-MtAnssiAdDcStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 2 domain controller computer accounts' -and
                $Result -match 'OLD \| Writable \| False \|' -and $Result -notmatch 'DC1 \|'
            }
        }

        It 'passes when a disabled domain controller account changed its password' {
            Use-Ad -Computer @(Get-ComputerFixture -Enabled $false)

            Test-MtAnssiAdDcStalePassword | Should -Be $true
        }

        It 'judges a controller whose enabled state is unknown by its password: <Name>' -ForEach @(
            @{ Name = 'a stale one fails'; DaysAgo = 90; Expected = $false }
            @{ Name = 'a recent one passes'; DaysAgo = 10; Expected = $true }
        ) {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'UNKNOWN' -Enabled $null -PasswordDaysAgo $DaysAgo
            )

            Test-MtAnssiAdDcStalePassword | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'could not be assessed' }
        }

        It 'shows Unknown for a stale controller whose enabled state was not read' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'UNKNOWN' -Enabled $null -PasswordDaysAgo 90
            )

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'UNKNOWN \| Writable \| Unknown \| \d{4}-\d{2}-\d{2} \|'
            }
        }
    }

    Context 'result text' {
        It 'counts the controllers when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'A'; Get-ComputerFixture -Name 'B')

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^All 2 domain controller computer accounts changed their ' +
                'password within the last 45 days\.$'
            }
        }

        It 'lists stale controllers with type, date and age, oldest first' {
            $oldest = Get-ComputerFixture -Name 'OLDEST' -PasswordDaysAgo 120
            $logonDate = [datetime]::new(2026, 1, 15, 0, 0, 0, [System.DateTimeKind]::Utc)
            $oldest | Add-Member -NotePropertyName LastLogonDate -NotePropertyValue $logonDate
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'NEWER' -PrimaryGroupId 521 -PasswordDaysAgo 60
                $oldest
            )

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match '2 of 3 domain controller computer accounts' -and
                $Result -match '\| contoso\.com \|' -and
                $Result -match '\| Password last set \| Last logon \| Age in days \|' -and
                $Result -match '(?s)OLDEST \| Writable \| True \| \d{4}-\d{2}-\d{2} \| 2026-01-15 \| ' +
                '12[01] \|.*' +
                'NEWER \| ReadOnly \| True \| \d{4}-\d{2}-\d{2} \| Unknown \| (59|60) \|' -and
                $Result -notmatch 'FINE'
            }
        }

        It 'shows the age in whole days elapsed, rounded down' {
            $dc1 = Get-ComputerFixture -PasswordDaysAgo 60.7
            $logonDate = [datetime]::new(2026, 1, 15, 0, 0, 0, [System.DateTimeKind]::Utc)
            $dc1 | Add-Member -NotePropertyName LastLogonDate -NotePropertyValue $logonDate
            Use-Ad -Computer @($dc1)

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'DC1 \| Writable \| True \| \d{4}-\d{2}-\d{2} \| 2026-01-15 \| 60 \|'
            }
        }

        It 'shows the domain of each controller, read from its distinguished name' {
            $child = Get-ComputerFixture -Name 'CHILDDC' -PasswordDaysAgo 90
            $child.DistinguishedName = 'CN=CHILDDC,OU=Domain Controllers,DC=child,DC=contoso,DC=com'
            Use-Ad -Computer @($child)

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| child\.contoso\.com \| CHILDDC \|'
            }
        }

        It 'shows Never and n/a when the password was never set' {
            Use-Ad -Computer @(Get-ComputerFixture -PasswordDaysAgo $null)

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'DC1 \| Writable \| True \| Never \| Unknown \| n/a \|'
            }
        }

        It 'escapes markdown in the controller name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(Get-ComputerFixture -Name $evil -PasswordDaysAgo 90)

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Domain, Computers and DomainControllers categories' {
            Use-Ad -Computer @(Get-ComputerFixture)

            $null = Test-MtAnssiAdDcStalePassword

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 4 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Domain' -and
                $Categories -contains 'Computers' -and $Categories -contains 'DomainControllers'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when no domain controller computer account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -PrimaryGroupId 515)

            Test-MtAnssiAdDcStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^No domain controller computer account was found'
            }
        }

        It 'is skipped when the <Missing> collection was not returned' -ForEach @(
            @{ Missing = 'Computers' }
            @{ Missing = 'DomainControllers' }
        ) {
            $computers = @(Get-ComputerFixture -Name 'OLD' -PasswordDaysAgo 400)
            if ($Missing -eq 'Computers') {
                Use-Ad -Computer $null
            } else {
                Use-Ad -Computer $computers -DomainController $null
            }
            # The filter runs in the module, so the expected value is written into it as a literal.
            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Missing not'")

            Test-MtAnssiAdDcStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdDcStalePassword } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'Microsoft Entra Kerberos server object' {
        BeforeEach {
            $script:pointDn = 'CN=900274c4-b7d2-43c8-90ee-00a9f650e335,' +
                'CN=AzureAD,CN=System,DC=contoso,DC=com'
            $script:entraSid = 'S-1-5-21-1-2-3-1105'
            $script:pointRow = [PSCustomObject]@{
                DistinguishedName = $script:pointDn
                Attribute         = @{
                    keywords = @('{"ComputerAccountSid":"S-1-5-21-1-2-3-1105"}')
                }
            }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @($script:pointRow) }
        }

        It 'leaves out the recognized Entra object beside a writable DC and real RODC' {
            $rodc = Get-ComputerFixture -Name 'RO1' -PrimaryGroupId 521 -Flags 83890176 `
                -Sid 'S-1-5-21-1-2-3-1001'
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521 `
                -PasswordDaysAgo 400 -Flags 83890176 -Sid $script:entraSid
            $entries = @(
                [PSCustomObject]@{ ServerReference = (Get-ComputerFixture).DistinguishedName
                    IsReadOnly = $false }
                [PSCustomObject]@{ ServerReference = $rodc.DistinguishedName; IsReadOnly = $true }
            )
            Use-Ad -Computer @((Get-ComputerFixture), $rodc, $entra) -DomainController $entries

            Test-MtAnssiAdDcStalePassword | Should -Be $true
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'All 2 domain controller' -and
                $Result -match 'AzureADKerberos.*Microsoft Entra Kerberos server object'
            }
        }

        It 'still judges a rogue controller named AzureADKerberos with another SID' {
            $rogue = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521 `
                -PasswordDaysAgo 400 -Flags 83890176 -Sid 'S-1-5-21-1-2-3-9999'
            Use-Ad -Computer @((Get-ComputerFixture), $rogue)

            Test-MtAnssiAdDcStalePassword | Should -Be $false
            Should -Invoke @detail -ParameterFilter { $Result -match '\| AzureADKerberos \|' }
        }

        It 'judges the candidate and notes the failure when the connection point search fails' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP unavailable' }
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521 `
                -PasswordDaysAgo 400 -Flags 83890176 -Sid $script:entraSid
            Use-Ad -Computer @((Get-ComputerFixture), $entra)

            Test-MtAnssiAdDcStalePassword | Should -Be $false
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'could not be told.*AzureADKerberos.*LDAP unavailable'
            }
        }
    }
}
