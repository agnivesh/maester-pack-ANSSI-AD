BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.006.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcInconsistentAttribute {
        InModuleScope Maester { Test-MtAnssiAdDcInconsistentAttribute }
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
            [AllowNull()] [object] $Flags = 532480,
            [int] $PrimaryGroupId = 516,
            [string] $Domain = 'DC=contoso,DC=com',
            [string] $Sid = 'S-1-5-21-1-2-3-1000'
        )
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,$Domain"
            Name               = $Name
            UserAccountControl = $Flags
            PrimaryGroupId     = $PrimaryGroupId
            Sid                = $Sid
        }
    }

    function Get-EntryFixture {
        param(
            [string] $Name = 'DC1',
            [string] $Domain = 'DC=contoso,DC=com',
            [bool] $IsReadOnly = $false
        )
        [PSCustomObject]@{
            Name            = $Name
            ServerReference = "CN=$Name,OU=Domain Controllers,$Domain"
            IsReadOnly      = $IsReadOnly
        }
    }

    # A forest always has domain controller entries: by default the state holds one of another
    # domain, which points to none of the computers of the test.
    function Use-Ad {
        param(
            [AllowNull()] [object[]] $Computer,
            [AllowNull()] [object[]] $Entry = @(
                Get-EntryFixture -Name 'DC9' -Domain 'DC=other,DC=contoso,DC=com')
        )
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Domain            = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3'
        }
            Computers         = $Computer
            DomainControllers = $Entry
            ProtocolEvidence  = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDcInconsistentAttribute' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict' {
        It 'passes for a consistent writable controller' {
            Use-Ad -Computer @(Get-ComputerFixture) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $true
        }

        It 'passes for a consistent read-only controller' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'RO1' -Flags 83890176 -PrimaryGroupId 521)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $true
        }

        It 'fails when a writable controller lacks a flag' {
            Use-Ad -Computer @(Get-ComputerFixture -Flags (0x2000)) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false
        }

        It 'fails when a writable controller has no controller entry' {
            Use-Ad -Computer @(Get-ComputerFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false
        }

        It 'fails when a read-only controller lacks a flag' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'RO1' -Flags (0x1000) -PrimaryGroupId 521)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false
        }

        It 'fails for an ordinary computer that has a controller entry' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Flags 4096 -PrimaryGroupId 515) `
                -Entry @(Get-EntryFixture -Name 'PC1')

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false
        }

        It 'ignores computers that are not domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'PC1' -Flags 4096 -PrimaryGroupId 515
            ) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the controllers when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'A'; Get-ComputerFixture -Name 'B') `
                -Entry @(Get-EntryFixture -Name 'A'; Get-EntryFixture -Name 'B')

            $null = Test-MtAnssiAdDcInconsistentAttribute

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^All 2 domain controller computer accounts have the expected'
            }
        }

        It 'lists each problem with its controller and type, and counts affected controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'GOOD'
                Get-ComputerFixture -Name 'BAD' -Flags 512
                Get-ComputerFixture -Name 'RO1' -Flags (0x1000) -PrimaryGroupId 521
            ) -Entry @(Get-EntryFixture -Name 'GOOD'; Get-EntryFixture -Name 'BAD')

            $null = Test-MtAnssiAdDcInconsistentAttribute

            Should -Invoke @detail -ParameterFilter {
                $plain = $Result -replace '\\', ''
                $plain -match '2 of 3 domain controller computer accounts' -and
                $plain -match 'BAD \| Writable \| The userAccountControl attribute lacks the S' -and
                $plain -match 'lacks the SERVER_TRUST_ACCOUNT flag' -and
                $plain -match 'lacks the TRUSTED_FOR_DELEGATION flag' -and
                $plain -match 'RO1 \| ReadOnly \| The userAccountControl attribute lacks the P' -and
                $plain -match 'lacks the PARTIAL_SECRETS_ACCOUNT flag' -and
                $plain -notmatch 'GOOD'
            }
        }

        It 'lists the controllers in name order' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'ZED' -Flags 512
                Get-ComputerFixture -Name 'ABC' -Flags 512
            )

            $null = Test-MtAnssiAdDcInconsistentAttribute

            Should -Invoke @detail -ParameterFilter { $Result -match '(?s)ABC \|.*ZED \|' }
        }

        It 'escapes markdown in the controller name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(Get-ComputerFixture -Name $evil -Flags 512)

            $null = Test-MtAnssiAdDcInconsistentAttribute

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Domain, Computers and DomainControllers categories' {
            Use-Ad -Computer @(Get-ComputerFixture) -Entry @(Get-EntryFixture)

            $null = Test-MtAnssiAdDcInconsistentAttribute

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
        It 'is skipped, not thrown, when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Computers, DomainControllers not returned'
            }
        }

        It 'is skipped when no domain controller computer account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -Flags 4096 -PrimaryGroupId 515)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'domain controller'
            }
        }

        It 'is skipped when the computers were not returned' {
            Use-Ad -Computer $null -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Computers' -and
                $SkippedCustomReason -notmatch 'DomainControllers'
            }
        }

        It 'is skipped when the domain controller entries were not returned' {
            Use-Ad -Computer @(Get-ComputerFixture) -Entry $null

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'DomainControllers'
            }
        }

        It 'is skipped when no computer account was returned' {
            Use-Ad -Computer @() -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^No Computers returned'
            }
        }

        It 'is skipped when no domain controller entry was returned' {
            Use-Ad -Computer @(Get-ComputerFixture) -Entry @()

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^No DomainControllers returned'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdDcInconsistentAttribute } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'userAccountControl not read' {
        It 'is skipped, with the count, when no problem is found but <Label>' -ForEach @(
            @{ Label = 'a computer has a value of zero'; Flags = 0 }
            @{ Label = 'a computer has no value'; Flags = $null }
        ) {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'PC1' -Flags $Flags -PrimaryGroupId 515
            ) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 computer accounts could not be assessed'
            }
        }

        It 'is skipped when the value of a domain controller was not read' {
            Use-Ad -Computer @(Get-ComputerFixture -Flags 0) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 1 computer accounts could not be assessed'
            }
        }

        It 'fails, with the count, when a problem is found anyway' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Flags (0x2000)
                Get-ComputerFixture -Name 'PC1' -Flags 0 -PrimaryGroupId 515
            ) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 of 2 computer accounts could not be assessed'
            }
        }
    }

    Context 'domain column' {
        It 'shows the domain of the controller, read from its distinguished name' {
            $child = 'DC=child,DC=contoso,DC=com'
            Use-Ad -Computer @(Get-ComputerFixture -Name 'CDC1' -Flags 512 -Domain $child)

            $null = Test-MtAnssiAdDcInconsistentAttribute

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '\| child\.contoso\.com \| CDC1 \|'
            }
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
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -Flags (0x04001000) `
                -PrimaryGroupId 521 -Sid $script:entraSid
            $rodc = Get-ComputerFixture -Name 'RO1' -Flags 83890176 -PrimaryGroupId 521 `
                -Sid 'S-1-5-21-1-2-3-1001'
            Use-Ad -Computer @((Get-ComputerFixture), $rodc, $entra) -Entry @(
                (Get-EntryFixture), (Get-EntryFixture -Name 'RO1' -IsReadOnly $true))

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $true
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'All 2 domain controller' -and
                $Result -match 'AzureADKerberos.*Microsoft Entra Kerberos server object'
            }
        }

        It 'still judges a rogue controller named AzureADKerberos with another SID' {
            $rogue = Get-ComputerFixture -Name 'AzureADKerberos' -Flags (0x04001000) `
                -PrimaryGroupId 521 -Sid 'S-1-5-21-1-2-3-9999'
            Use-Ad -Computer @((Get-ComputerFixture), $rogue) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false
            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| AzureADKerberos \|'
            }
        }

        It 'judges the candidate and notes the failure when the connection point search fails' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP unavailable' }
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -Flags (0x04001000) `
                -PrimaryGroupId 521 -Sid $script:entraSid
            Use-Ad -Computer @((Get-ComputerFixture), $entra) -Entry @(Get-EntryFixture)

            Test-MtAnssiAdDcInconsistentAttribute | Should -Be $false
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'could not be told.*AzureADKerberos.*LDAP unavailable'
            }
        }
    }
}
