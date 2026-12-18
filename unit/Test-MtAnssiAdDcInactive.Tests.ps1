BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.020.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcInactive {
        InModuleScope Maester { Test-MtAnssiAdDcInactive }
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
            [AllowNull()] [Nullable[double]] $LogonDaysAgo = 1,
            [AllowNull()] [Nullable[bool]] $Enabled = $true,
            [int] $PasswordDaysAgo = 10,
            [AllowNull()] [object] $Flags = $null,
            [string] $Sid = 'S-1-5-21-1-2-3-1000'
        )
        $now = (Get-Date).ToUniversalTime()
        $lastLogon = $null
        if ($null -ne $LogonDaysAgo) { $lastLogon = $now.AddDays(-$LogonDaysAgo) }
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            PrimaryGroupId     = $PrimaryGroupId
            Enabled            = $Enabled
            LastLogonDate      = $lastLogon
            PasswordLastSet    = $now.AddDays(-$PasswordDaysAgo)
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

Describe 'Test-MtAnssiAdDcInactive' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'last authentication' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes when it authenticated today'; DaysAgo = 0; Expected = $true }
            @{ Name = 'passes after 30 days'; DaysAgo = 30; Expected = $true }
            @{ Name = 'passes just under 45 days'; DaysAgo = 44; Expected = $true }
            @{ Name = 'fails just over 45 days'; DaysAgo = 46; Expected = $false }
            @{ Name = 'fails after a year'; DaysAgo = 365; Expected = $false }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -LogonDaysAgo $DaysAgo)

            Test-MtAnssiAdDcInactive | Should -Be $Expected
        }

        It 'does not use the age of the password: <Name>' -ForEach @(
            @{ Name = 'an old password with a recent logon passes'
                LogonDaysAgo = 1; PasswordDaysAgo = 400; Expected = $true }
            @{ Name = 'a recent password with an old logon fails'
                LogonDaysAgo = 90; PasswordDaysAgo = 1; Expected = $false }
        ) {
            Use-Ad -Computer @(
                Get-ComputerFixture -LogonDaysAgo $LogonDaysAgo -PasswordDaysAgo $PasswordDaysAgo
            )

            Test-MtAnssiAdDcInactive | Should -Be $Expected
        }

        It 'does not pass when a controller has no recorded logon' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'NOLOGON' -LogonDaysAgo $null
            )

            Test-MtAnssiAdDcInactive | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 domain controller account\(s\) could not be ' +
                'assessed: the directory returned no lastLogonTimestamp for them\.$'
            }
        }

        It 'does not pass when a disabled controller has no recorded logon' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'NOLOGON' -Enabled $false -LogonDaysAgo $null
            )

            Test-MtAnssiAdDcInactive | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '1 domain controller account\(s\) could not be assessed'
            }
        }

        It 'judges a controller whose enabled state is unknown by its logon: <Name>' -ForEach @(
            @{ Name = 'an old one fails'; DaysAgo = 400; Expected = $false }
            @{ Name = 'a recent one passes'; DaysAgo = 1; Expected = $true }
        ) {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'UNKNOWN' -Enabled $null -LogonDaysAgo $DaysAgo
            )

            Test-MtAnssiAdDcInactive | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'could not be assessed' }
        }

        It 'fails and counts the controllers that could not be assessed' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'OLD' -LogonDaysAgo 90
                Get-ComputerFixture -Name 'NOLOGON' -LogonDaysAgo $null
                Get-ComputerFixture -Name 'UNKNOWN' -Enabled $null
            )

            Test-MtAnssiAdDcInactive | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 domain controller account\(s\) could not be assessed' -and
                $Result -match 'OLD \|' -and $Result -notmatch 'NOLOGON \|'
            }
        }

        It 'fails when one of several controllers is inactive' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'A'
                Get-ComputerFixture -Name 'B' -LogonDaysAgo 90
                Get-ComputerFixture -Name 'C'
            )

            Test-MtAnssiAdDcInactive | Should -Be $false
        }

        It 'evaluates read-only domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'RO1' -PrimaryGroupId 521 -LogonDaysAgo 90
            )

            Test-MtAnssiAdDcInactive | Should -Be $false
        }

        It 'ignores computers that are not domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'DC1'
                Get-ComputerFixture -Name 'PC1' -PrimaryGroupId 515 -LogonDaysAgo 400
            )

            Test-MtAnssiAdDcInactive | Should -BeTrue
        }

        It 'fails for a disabled domain controller account that is inactive' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'DC1'
                Get-ComputerFixture -Name 'OLD' -LogonDaysAgo 400 -Enabled $false
            )

            Test-MtAnssiAdDcInactive | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 2 domain controller computer accounts' -and
                $Result -match 'OLD \| Writable \| False \|' -and $Result -notmatch 'DC1 \|'
            }
        }

        It 'passes when a disabled domain controller account authenticated recently' {
            Use-Ad -Computer @(Get-ComputerFixture -Enabled $false)

            Test-MtAnssiAdDcInactive | Should -Be $true
        }

        It 'shows Unknown for an inactive controller whose enabled state was not read' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'UNKNOWN' -Enabled $null -LogonDaysAgo 90
            )

            $null = Test-MtAnssiAdDcInactive

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'UNKNOWN \| Writable \| Unknown \| \d{4}-\d{2}-\d{2} \|'
            }
        }
    }

    Context 'result text' {
        It 'counts the controllers when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'A'; Get-ComputerFixture -Name 'B')

            $null = Test-MtAnssiAdDcInactive

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^All 2 domain controller computer accounts authenticated within ' +
                'the last 45 days\.$'
            }
        }

        It 'lists inactive controllers with type, date and age, oldest first' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'NEWER' -PrimaryGroupId 521 -LogonDaysAgo 60
                Get-ComputerFixture -Name 'OLDEST' -LogonDaysAgo 120
            )

            $null = Test-MtAnssiAdDcInactive

            Should -Invoke @detail -ParameterFilter {
                $Result -match '2 of 3 domain controller computer accounts' -and
                $Result -match '\| contoso\.com \|' -and
                $Result -match '(?s)OLDEST \| Writable \| True \| \d{4}-\d{2}-\d{2} \| \d{4}-\d{2}-\d{2} \| ' +
                '12[01] \|.*NEWER \| ReadOnly \| True \| \d{4}-\d{2}-\d{2} \| \d{4}-\d{2}-\d{2} \| (59|60) \|' -and
                $Result -notmatch 'FINE'
            }
        }

        It 'shows the age in whole days elapsed, rounded down' {
            Use-Ad -Computer @(Get-ComputerFixture -LogonDaysAgo 60.7)

            $null = Test-MtAnssiAdDcInactive

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'DC1 \| Writable \| True \| \d{4}-\d{2}-\d{2} \| \d{4}-\d{2}-\d{2} \| 60 \|'
            }
        }

        It 'escapes markdown in the controller name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(Get-ComputerFixture -Name $evil -LogonDaysAgo 90)

            $null = Test-MtAnssiAdDcInactive

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Domain, Computers and DomainControllers categories' {
            Use-Ad -Computer @(Get-ComputerFixture)

            $null = Test-MtAnssiAdDcInactive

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

            Test-MtAnssiAdDcInactive | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^No domain controller computer account was found'
            }
        }

        It 'is skipped when the <Missing> collection was not returned' -ForEach @(
            @{ Missing = 'Computers' }
            @{ Missing = 'DomainControllers' }
        ) {
            $computers = @(Get-ComputerFixture -Name 'OLD' -LogonDaysAgo 400)
            if ($Missing -eq 'Computers') {
                Use-Ad -Computer $null
            } else {
                Use-Ad -Computer $computers -DomainController $null
            }
            # The filter runs in the module, so the expected value is written into it as a literal.
            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Missing not'")

            Test-MtAnssiAdDcInactive | Should -Be $null

            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdDcInactive } | Should -Throw 'LDAP bind failed'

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
                -LogonDaysAgo $null -Flags 83890176 -Sid $script:entraSid
            $entries = @(
                [PSCustomObject]@{ ServerReference = (Get-ComputerFixture).DistinguishedName
                    IsReadOnly = $false }
                [PSCustomObject]@{ ServerReference = $rodc.DistinguishedName; IsReadOnly = $true }
            )
            Use-Ad -Computer @((Get-ComputerFixture), $rodc, $entra) -DomainController $entries

            Test-MtAnssiAdDcInactive | Should -Be $true
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'All 2 domain controller' -and
                $Result -match 'AzureADKerberos.*Microsoft Entra Kerberos server object'
            }
        }

        It 'still judges a rogue controller named AzureADKerberos with another SID' {
            $rogue = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521 `
                -LogonDaysAgo 90 -Flags 83890176 -Sid 'S-1-5-21-1-2-3-9999'
            Use-Ad -Computer @((Get-ComputerFixture), $rogue)

            Test-MtAnssiAdDcInactive | Should -Be $false
            Should -Invoke @detail -ParameterFilter { $Result -match '\| AzureADKerberos \|' }
        }

        It 'keeps the candidate and notes the failure when the connection point search fails' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP unavailable' }
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521 `
                -LogonDaysAgo $null -Flags 83890176 -Sid $script:entraSid
            Use-Ad -Computer @((Get-ComputerFixture), $entra)

            Test-MtAnssiAdDcInactive | Should -Be $null
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be told.*AzureADKerberos.*LDAP unavailable'
            }
        }
    }
}
