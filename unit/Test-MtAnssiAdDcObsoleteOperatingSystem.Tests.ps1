BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.007.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcObsoleteOperatingSystem {
        InModuleScope Maester { Test-MtAnssiAdDcObsoleteOperatingSystem }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-ControllerFixture {
        param(
            [string] $Name = 'DC1',
            [AllowEmptyString()] [string] $OperatingSystem = 'Windows Server 2022 Standard',
            [int] $PrimaryGroupId = 516,
            [string] $Version = '10.0 (20348)',
            [AllowNull()] [object] $Flags = $null,
            [string] $Sid = 'S-1-5-21-1-2-3-1000'
        )
        [PSCustomObject]@{
            DistinguishedName      = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name                   = $Name
            OperatingSystem        = $OperatingSystem
            OperatingSystemVersion = $Version
            PrimaryGroupId         = $PrimaryGroupId
            UserAccountControl     = $Flags
            Sid                    = $Sid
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

Describe 'Test-MtAnssiAdDcObsoleteOperatingSystem' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for Windows Server 2012 R2'
                OperatingSystem = 'Windows Server 2012 R2 Standard'; Expected = $false }
            @{ Name = 'fails for Windows Server 2008 with the trademark sign'
                OperatingSystem = 'Windows Server(R) 2008 Enterprise'; Expected = $false }
            @{ Name = 'fails for Windows Server 2003'
                OperatingSystem = 'Windows Server 2003'; Expected = $false }
            @{ Name = 'passes for Windows Server 2022'
                OperatingSystem = 'Windows Server 2022 Datacenter'; Expected = $true }
            @{ Name = 'passes for Windows Server 2025'
                OperatingSystem = 'Windows Server 2025 Standard'; Expected = $true }
            @{ Name = 'fails for a Semi-Annual Channel release'
                OperatingSystem = 'Windows Server Datacenter'; Expected = $false }
            @{ Name = 'does not pass for an unknown operating system'
                OperatingSystem = 'Windows Server Essentials'; Expected = $null }
            @{ Name = 'does not pass for an empty operating system'
                OperatingSystem = ''; Expected = $null }
        ) {
            Use-Ad -Computer @(Get-ControllerFixture -OperatingSystem $OperatingSystem)

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $Expected
        }

        It 'fails for Annual Channel 23H2, which reports the name of Windows Server 2022' {
            Use-Ad -Computer @(
                Get-ControllerFixture -OperatingSystem 'Windows Server 2022 Datacenter' `
                    -Version '10.0 (25398)'
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'DC1 \| Writable \| Windows Server 2022 Datacenter \| 2025-10-24 \|'
            }
        }

        It 'fails when one of several controllers is obsolete' {
            Use-Ad -Computer @(
                Get-ControllerFixture -Name 'NEW1'
                Get-ControllerFixture -Name 'OLD1' -OperatingSystem 'Windows Server 2012'
                Get-ControllerFixture -Name 'NEW2'
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false
        }

        It 'ignores computers that are not domain controllers' {
            Use-Ad -Computer @(
                Get-ControllerFixture -Name 'DC1'
                Get-ControllerFixture -Name 'OLDFILE' -OperatingSystem 'Windows Server 2008' `
                    -PrimaryGroupId 515
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $true
        }

        It 'evaluates a domain controller found only through its configuration entry' {
            $dc = Get-ControllerFixture -Name 'OLD' -OperatingSystem 'Windows Server 2008' `
                -PrimaryGroupId 515
            Use-Ad -Computer @($dc) -DomainController @(
                [PSCustomObject]@{ ServerReference = $dc.DistinguishedName }
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false
        }

        It 'evaluates read-only domain controllers' {
            Use-Ad -Computer @(
                Get-ControllerFixture -Name 'RO1' -OperatingSystem 'Windows Server 2012 R2' `
                    -PrimaryGroupId 521
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false
        }
    }

    # The instants are given in UTC: an unspecified kind would be read as the local time of the
    # machine that runs the tests, and the result would depend on its time zone.
    Context 'the end of support is compared with today' {
        It 'passes Windows Server 2016 on its last day of support' {
            Mock Get-Date -ModuleName Maester {
                [datetime]::new(2027, 1, 12, 15, 0, 0, [System.DateTimeKind]::Utc)
            }
            Use-Ad -Computer @(Get-ControllerFixture -OperatingSystem 'Windows Server 2016')

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $true
        }

        It 'fails Windows Server 2016 the day after' {
            Mock Get-Date -ModuleName Maester {
                [datetime]::new(2027, 1, 13, 1, 0, 0, [System.DateTimeKind]::Utc)
            }
            Use-Ad -Computer @(Get-ControllerFixture -OperatingSystem 'Windows Server 2016')

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false
        }
    }

    Context 'result text' {
        It 'counts the controllers when the test passes' {
            Use-Ad -Computer @(Get-ControllerFixture -Name 'A'; Get-ControllerFixture -Name 'B')

            $null = Test-MtAnssiAdDcObsoleteOperatingSystem

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 2 domain controllers runs an obsolete operating'
            }
        }

        It 'lists the obsolete controllers with type, system and end date, oldest first' {
            Use-Ad -Computer @(
                Get-ControllerFixture -Name 'MID' -OperatingSystem 'Windows Server 2012 R2'
                Get-ControllerFixture -Name 'OLDEST' -OperatingSystem 'Windows Server 2003'
                Get-ControllerFixture -Name 'RO1' -OperatingSystem 'Windows Server 2008 R2' `
                    -PrimaryGroupId 521
                Get-ControllerFixture -Name 'FINE'
            )

            $null = Test-MtAnssiAdDcObsoleteOperatingSystem

            Should -Invoke @detail -ParameterFilter {
                $Result -match '3 of 4 domain controllers' -and
                $Result -match '(?s)OLDEST \| Writable \| Windows Server 2003 \| 2015-07-14 \|.*' +
                'RO1 \| ReadOnly \| Windows Server 2008 R2 \| 2020-01-14 \|.*' +
                'MID \| Writable \| Windows Server 2012 R2 \| 2023-10-10 \|' -and
                $Result -notmatch 'FINE'
            }
        }

        It 'fails and counts the unknown operating systems when one is obsolete' {
            Use-Ad -Computer @(
                Get-ControllerFixture -Name 'OLD' -OperatingSystem 'Windows Server 2008'
                Get-ControllerFixture -Name 'MYSTERY' -OperatingSystem ''
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 of 2 domain controller\(s\) have an empty or unrecognized' -and
                $Result -match 'OLD \|' -and $Result -notmatch 'MYSTERY \|'
            }
        }

        It 'is skipped and counts the unknown operating systems when none is obsolete' {
            Use-Ad -Computer @(
                Get-ControllerFixture -Name 'FINE'
                Get-ControllerFixture -Name 'ODD' -OperatingSystem 'Windows Server Essentials'
                Get-ControllerFixture -Name 'EMPTY' -OperatingSystem ''
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '2 of 3 domain controller\(s\) have an empty or'
            }
        }

        It 'shows the domain of each controller, read from its distinguished name' {
            $child = Get-ControllerFixture -Name 'CHILDDC' -OperatingSystem 'Windows Server 2012'
            $child.DistinguishedName = 'CN=CHILDDC,OU=Domain Controllers,DC=child,DC=contoso,DC=com'
            Use-Ad -Computer @($child)

            $null = Test-MtAnssiAdDcObsoleteOperatingSystem

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| child\.contoso\.com \| CHILDDC \|'
            }
        }

        It 'does not mention unknown operating systems when all are known' {
            Use-Ad -Computer @(Get-ControllerFixture)

            $null = Test-MtAnssiAdDcObsoleteOperatingSystem

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'unrecognized' }
        }

        It 'escapes markdown in the controller name and operating system' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(
                Get-ControllerFixture -Name $evil -OperatingSystem 'Windows Server 2008 [a](b)|y'
            )

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match [regex]::Escape('\[click\]\(https\://evil.example\)\|x') -and
                $Result -match [regex]::Escape('Windows Server 2008 \[a\]\(b\)\|y') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('[a](b)')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Domain, Computers and DomainControllers categories' {
            Use-Ad -Computer @(Get-ControllerFixture)

            $null = Test-MtAnssiAdDcObsoleteOperatingSystem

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
            Use-Ad -Computer @(Get-ControllerFixture -PrimaryGroupId 515)

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped when the <Missing> collection was not returned' -ForEach @(
            @{ Missing = 'Computers' }
            @{ Missing = 'DomainControllers' }
        ) {
            $computers = @(Get-ControllerFixture -OperatingSystem 'Windows Server 2003')
            if ($Missing -eq 'Computers') {
                Use-Ad -Computer $null
            } else {
                Use-Ad -Computer $computers -DomainController $null
            }
            # The filter runs in the module, so the expected value is written into it as a literal.
            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Missing not'")

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $null

            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdDcObsoleteOperatingSystem } | Should -Throw 'LDAP bind failed'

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
            $rodc = Get-ControllerFixture -Name 'RO1' -PrimaryGroupId 521 -Flags 83890176 `
                -Sid 'S-1-5-21-1-2-3-1001'
            $entra = Get-ControllerFixture -Name 'AzureADKerberos' -OperatingSystem '' `
                -PrimaryGroupId 521 -Flags 83890176 -Sid $script:entraSid
            $entries = @(
                [PSCustomObject]@{ ServerReference = (Get-ControllerFixture).DistinguishedName
                    IsReadOnly = $false }
                [PSCustomObject]@{ ServerReference = $rodc.DistinguishedName; IsReadOnly = $true }
            )
            Use-Ad -Computer @((Get-ControllerFixture), $rodc, $entra) -DomainController $entries

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $true
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'None of the 2 domain controllers' -and
                $Result -match 'AzureADKerberos.*Microsoft Entra Kerberos server object'
            }
        }

        It 'still judges a rogue controller named AzureADKerberos with another SID' {
            $rogue = Get-ControllerFixture -Name 'AzureADKerberos' -OperatingSystem '' `
                -PrimaryGroupId 521 -Flags 83890176 -Sid 'S-1-5-21-1-2-3-9999'
            Use-Ad -Computer @((Get-ControllerFixture), $rogue)

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $null
        }

        It 'keeps the candidate and notes the failure when the connection point search fails' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP unavailable' }
            $entra = Get-ControllerFixture -Name 'AzureADKerberos' -OperatingSystem '' `
                -PrimaryGroupId 521 -Flags 83890176 -Sid $script:entraSid
            Use-Ad -Computer @((Get-ControllerFixture), $entra)

            Test-MtAnssiAdDcObsoleteOperatingSystem | Should -Be $null
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be told.*AzureADKerberos.*LDAP unavailable'
            }
        }
    }
}
