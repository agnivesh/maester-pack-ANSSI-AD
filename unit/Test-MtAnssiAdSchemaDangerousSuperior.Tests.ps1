BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.089.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdSchemaDangerousSuperior {
        InModuleScope Maester { Test-MtAnssiAdSchemaDangerousSuperior }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:schemaDn = 'CN=Schema,CN=Configuration,DC=x'

    # A classSchema object as the pack's search returns it.
    function Get-ClassRow {
        param([string] $Name, [string] $Sub = 'top', [string[]] $Poss = @(),
            [string[]] $System = @(), [int] $Category = 1,
            [string[]] $Class = @('top', 'classSchema'))
        $attribute = @{
            lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = $Poss
            systemPossSuperiors = $System; objectClassCategory = @("$Category")
        }
        if ($Class) { $attribute['objectClass'] = $Class }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,$script:schemaDn"; Attribute = $attribute
        }
    }

    # The classes of a clean schema that matter here, as Microsoft documents them.
    function Get-CleanSchema {
        @(
            Get-ClassRow -Name 'top' -Sub 'top' -Category 2
            Get-ClassRow -Name 'person' -Category 0 -System 'container', 'organizationalUnit'
            Get-ClassRow -Name 'organizationalPerson' -Sub 'person' -Category 0 `
                -System 'organizationalUnit', 'container'
            Get-ClassRow -Name 'user' -Sub 'organizationalPerson' `
                -System 'organizationalUnit', 'domainDNS', 'builtinDomain', 'container'
            Get-ClassRow -Name 'computer' -Sub 'user'
            Get-ClassRow -Name 'groupPolicyContainer' -Sub 'container' -System 'container'
            Get-ClassRow -Name 'container' -System 'organizationalUnit', 'container', 'domainDNS'
            Get-ClassRow -Name 'organizationalUnit' -System 'domainDNS', 'organizationalUnit'
            Get-ClassRow -Name 'domainDNS' -System 'domainDNS'
            Get-ClassRow -Name 'builtinDomain' -System 'domainDNS'
            Get-ClassRow -Name 'serviceConnectionPoint' -System 'computer', 'container'
            Get-ClassRow -Name 'msDFSR-LocalSettings' -System 'computer'
            # The classes derived from computer or user that Windows Server ships, with the
            # possible superiors of Microsoft's schema reference (Windows Server 2012).
            Get-ClassRow -Name 'msDS-ManagedServiceAccount' -Sub 'computer' `
                -System 'container', 'organizationalUnit', 'domainDNS'
            Get-ClassRow -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' `
                -System 'domainDNS', 'organizationalUnit', 'container', 'computer'
            Get-ClassRow -Name 'inetOrgPerson' -Sub 'user' `
                -System 'container', 'organizationalUnit', 'domainDNS'
        )
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Add',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([object[]] $Add = @(), [string] $DsHeuristics = '0', [switch] $NoConfiguration,
            [switch] $NoComputer, [switch] $NoGroupManagedServiceAccount)
        $state = [PSCustomObject]@{
            Configuration    = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            RootDSE          = [PSCustomObject]@{ SchemaNamingContext = $script:schemaDn }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $rows = @(Get-CleanSchema | Where-Object {
                $name = $_.Attribute['lDAPDisplayName'][0]
                (-not $NoComputer -or $name -ne 'computer') -and
                (-not $NoGroupManagedServiceAccount -or $name -notlike 'msDS-Group*') }) + $Add
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdSchemaDangerousSuperior' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes for the classes of a clean schema' {
            Use-Ad

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 15 classes' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader' -and
                $Result -match ('group managed service account class of Windows, which may be ' +
                    'created below a computer object by default, was seen and left out') -and
                $Result -notmatch 'Not assessed'
            }
        }

        It 'passes for a class that a third party derived from computer' {
            Use-Ad -Add (Get-ClassRow -Name 'vendorAccount' -Sub 'computer' `
                    -System 'container')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 16 classes' -and $Result -match 'left out'
            }
        }

        It 'does not mention the default class when the schema lacks it' {
            Use-Ad -NoGroupManagedServiceAccount

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 14 classes' -and $Result -notmatch 'left out'
            }
        }

        It 'passes without the note when computer is no superior of the class' {
            Use-Ad -NoGroupManagedServiceAccount -Add (Get-ClassRow `
                    -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' `
                    -System 'container', 'organizationalUnit')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'left out' }
        }

        It 'fails for a class that can hold a user and is allowed below the default class' {
            Use-Ad -Add (Get-ClassRow -Name 'x' -Sub 'container' `
                    -Poss 'msDS-GroupManagedServiceAccount')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^1 schema classes allow' -and
                $text -match 'msDS-GroupManagedServiceAccount > x > computer' -and
                $text -match 'was seen and left out'
            }
        }

        It 'says on a failure that the default class was left out' {
            Use-Ad -Add (Get-ClassRow -Name 'ms-Exch-Storage-Group' -Sub 'container' `
                    -Poss 'computer')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 schema classes allow' -and
                $Result -match 'group managed service account class of Windows.*left out'
            }
        }

        It 'fails for a class derived from container that is allowed below computer' {
            Use-Ad -Add (Get-ClassRow -Name 'ms-Exch-Storage-Group' -Sub 'container' `
                    -Poss 'computer')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^1 schema classes allow' -and
                $text -match ('\| ms-Exch-Storage-Group \| computer, groupPolicyContainer, ' +
                    'inetOrgPerson, msDS-GroupManagedServiceAccount, ' +
                    'msDS-ManagedServiceAccount, user \|') -and
                $text -match 'computer > ms-Exch-Storage-Group > computer' -and
                $text -match 'ms-Exch-Protocol-Cfg-Shared-Server'
            }
        }

        It 'fails, and counts the classes that were not assessed' {
            Use-Ad -Add (Get-ClassRow -Name 'bad' -Sub 'container' -Poss 'computer'),
            (Get-ClassRow -Name 'orphan' -Sub 'missing' -Poss 'computer')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 schema classes' -and
                $Result -match 'Not assessed: 1 schema classes whose superclasses'
            }
        }

        It 'is skipped when a class has an unknown superclass and nothing else is found' {
            Use-Ad -Add (Get-ClassRow -Name 'orphan' -Sub 'missing' -Poss 'computer')

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Not assessed: 1 schema classes whose superclasses'
            }
        }

        It 'escapes markdown in a class name' {
            Use-Ad -Add (Get-ClassRow -Name 'x[evil](https://e.example)|y' -Sub 'container' `
                    -Poss 'computer')

            $null = Test-MtAnssiAdSchemaDangerousSuperior

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[evil](https://e.example)|y')
            }
        }
    }

    Context 'objects that may have been missed' {
        It '<Verb> when an object hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; Bad = $false; Expected = $null }
            @{ Verb = 'fails'; Bad = $true; Expected = $false }
        ) {
            $hidden = Get-ClassRow -Name 'h' -Class @()
            $extra = @($hidden)
            if ($Bad) { $extra += Get-ClassRow -Name 'bad' -Sub 'container' -Poss 'computer' }
            Use-Ad -Add $extra

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Not assessed: 1 objects that hide their ' +
                    'class from the identity and may be classes of the schema\.')
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Bad = $false; Expected = $null }
            @{ Verb = 'fails'; Bad = $true; Expected = $false }
        ) {
            $extra = @()
            if ($Bad) { $extra += Get-ClassRow -Name 'bad' -Sub 'container' -Poss 'computer' }
            Use-Ad -Add $extra -DsHeuristics '001'

            Test-MtAnssiAdSchemaDangerousSuperior | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }
    }

    Context 'data read' {
        It 'reads the classSchema objects of the schema partition' {
            Use-Ad

            $null = Test-MtAnssiAdSchemaDangerousSuperior

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq $script:schemaDn -and $Filter -eq '(objectClass=*)' -and
                $Attribute -contains 'lDAPDisplayName' -and $Attribute -contains 'subClassOf' -and
                $Attribute -contains 'possSuperiors' -and
                $Attribute -contains 'systemPossSuperiors' -and
                $Attribute -contains 'objectClassCategory' -and $Attribute -contains 'isDefunct'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the computer class was not returned' {
            Use-Ad -NoComputer

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'computer class'
            }
        }

        It 'is skipped with the error when the schema cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'LDAP search failed'
            }
        }

        It 'is skipped when no class is returned' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'found no classes'
            }
        }

        It 'is skipped when the RootDSE names no schema partition' {
            Use-Ad
            $state = [PSCustomObject]@{
                RootDSE          = [PSCustomObject]@{ SchemaNamingContext = '' }
                ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'does not name the naming context'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdSchemaDangerousSuperior | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'not returned'
            }
        }
    }
}
