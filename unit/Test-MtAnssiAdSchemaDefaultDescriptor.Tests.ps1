BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.088.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdSchemaDefaultDescriptor {
        InModuleScope Maester { Test-MtAnssiAdSchemaDefaultDescriptor }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:schemaDn = 'CN=Schema,CN=Configuration,DC=x'

    function Get-Documented {
        param([int] $Version = 56)
        InModuleScope Maester -Parameters @{ Version = $Version } {
            param($Version)
            Get-MtAnssiAdSchemaDefaultDescriptor -SchemaVersion $Version
        }
    }

    # The four classes as the pack's search returns them; Replace changes the value of a class,
    # Without leaves one out (with its name), Raw gives the rows as they are.
    function Get-ClassRow {
        param([hashtable] $Replace = @{}, [string[]] $Without = @())
        $default = Get-Documented -Version 56
        $names = @{ user = 'User'; group = 'Group'; computer = 'Computer'
            groupPolicyContainer = 'Group-Policy-Container' }
        foreach ($class in $default.Keys | Where-Object { $_ -notin $Without }) {
            $value = $default[$class]
            if ($Replace.ContainsKey($class)) { $value = $Replace[$class] }
            $attribute = @{ lDAPDisplayName = @($class); objectClass = @('top', 'classSchema') }
            if ($null -ne $value) { $attribute['defaultSecurityDescriptor'] = @($value) }
            [PSCustomObject]@{
                DistinguishedName = "CN=$($names[$class]),$script:schemaDn"
                Attribute         = $attribute
            }
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mock uses the parameters through GetNewClosure.')]
        param([AllowNull()] [string] $Version = '56', [object[]] $Class = @(Get-ClassRow),
            [switch] $NoVersion)
        $state = [PSCustomObject]@{
            RootDSE          = [PSCustomObject]@{ SchemaNamingContext = $script:schemaDn }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $head = @()
        if (-not $NoVersion) {
            $attribute = @{ objectClass = @('top', 'dMD') }
            if ($null -ne $Version) { $attribute['objectVersion'] = @($Version) }
            $head = @([PSCustomObject]@{
                    DistinguishedName = $script:schemaDn; Attribute = $attribute })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*dMD*' } -MockWith ({ $head }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*lDAPDisplayName*' } -MockWith ({ $Class }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdSchemaDefaultDescriptor' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when the four classes hold the defaults, at version <Version>' -ForEach @(
            @{ Version = '13' }, @{ Version = '31' }, @{ Version = '56' }
        ) {
            $default = Get-Documented -Version ([int]$Version)
            $rows = Get-ClassRow -Replace $default

            Use-Ad -Version $Version -Class $rows
            $script:want = "schema version $Version"

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match $script:want -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader' -and
                $Result -notmatch 'Not assessed'
            }
        }

        It 'passes when the entries are in another order, with aliases and in lower case' {
            $default = (Get-Documented)['group']
            $other = 'D:' + (([regex]::Matches($default, '\([^)]*\)').Value |
                    Sort-Object -Descending) -join '').Replace(';;;AU)', ';;;s-1-5-11)')
            Use-Ad -Class (Get-ClassRow -Replace @{ group = $other })

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $true
        }

        It 'fails for an entry added to <Class>, and shows it' -ForEach @(
            @{ Class = 'user' }, @{ Class = 'group' }, @{ Class = 'computer' }
            @{ Class = 'groupPolicyContainer' }
        ) {
            $value = (Get-Documented)[$Class] + '(A;;GA;;;WD)'
            Use-Ad -Class (Get-ClassRow -Replace @{ $Class = $value })

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^1 of the 4 classes' -and $text -match "\| $Class \|" -and
                $text -match 'Added: \(A;;GA;;;WD\)'
            }
        }

        It 'fails for an entry that was removed, and shows it' {
            $value = (Get-Documented)['user'] -replace '\(A;;RC;;;AU\)', ''
            Use-Ad -Class (Get-ClassRow -Replace @{ user = $value })

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match 'Missing: \(A;;RC;;;AU\)'
            }
        }

        It 'fails when the group policy container is no longer protected' {
            $value = (Get-Documented)['groupPolicyContainer'] -replace '^D:P', 'D:'
            Use-Ad -Class (Get-ClassRow -Replace @{ groupPolicyContainer = $value })

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match 'protection flags' }
        }

        It 'fails for two classes, and counts both' {
            $default = Get-Documented
            Use-Ad -Class (Get-ClassRow -Replace @{ user = "$($default['user'])(A;;GA;;;WD)"
                    computer = "$($default['computer'])(A;;GA;;;WD)" })

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match '^2 of the 4 classes' }
        }

        It 'escapes markdown in an entry' {
            $value = (Get-Documented)['group'] + '(A;;GA;;;WD)'
            Use-Ad -Class (Get-ClassRow -Replace @{ group = $value })

            $null = Test-MtAnssiAdSchemaDefaultDescriptor

            Should -Invoke @detail -ParameterFilter { $Result -match '\\\(A' }
        }
    }

    Context 'data that cannot be judged' {
        It 'is skipped for schema version <Version>, which Microsoft does not document' -ForEach @(
            @{ Version = '69' }, @{ Version = '87' }, @{ Version = '88' }, @{ Version = '91' }
        ) {
            Use-Ad -Version $Version
            $script:want = "schema version is $Version"

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match $script:want -and
                $SkippedCustomReason -match 'does not document'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -like '*lDAPDisplayName*' }
        }

        It 'is skipped when the schema version is <Name>' -ForEach @(
            @{ Name = 'missing'; Version = $null }, @{ Name = 'not a number'; Version = 'x56' }
        ) {
            Use-Ad -Version $Version

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'schema version'
            }
        }

        It 'is skipped when the schema object is not found' {
            Use-Ad -NoVersion

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It '<Verb> when <Name>, and counts the class' -ForEach @(
            @{ Verb = 'is skipped'; Bad = $false; Expected = $null; Name = 'a class is not found'
                Replace = @{}; Without = @('group') }
            @{ Verb = 'fails'; Bad = $true; Expected = $false; Name = 'a class is not found'
                Replace = @{}; Without = @('group') }
            @{ Verb = 'is skipped'; Bad = $false; Expected = $null; Name = 'a value is missing'
                Replace = @{ group = $null }; Without = @() }
            @{ Verb = 'is skipped'; Bad = $false; Expected = $null; Name = 'a value is garbage'
                Replace = @{ group = 'not sddl' }; Without = @() }
            @{ Verb = 'fails'; Bad = $true; Expected = $false; Name = 'a value is garbage'
                Replace = @{ group = 'D:(A;;ZZ;;;DA)' }; Without = @() }
        ) {
            $default = Get-Documented
            if ($Bad) { $Replace['user'] = "$($default['user'])(A;;GA;;;WD)" }
            Use-Ad -Class (Get-ClassRow -Replace $Replace -Without $Without)

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'Not assessed: 1 of the 4 classes'
            }
        }

        It 'is skipped when no class is returned' {
            Use-Ad -Class @()

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped with the error when the schema cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter { $true } `
                -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'LDAP search failed'
            }
        }

        It 'is skipped when the RootDSE names no schema partition' {
            Use-Ad
            $state = [PSCustomObject]@{
                RootDSE          = [PSCustomObject]@{ SchemaNamingContext = '' }
                ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'does not name the naming context'
            }
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdSchemaDefaultDescriptor | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'not returned'
            }
        }
    }

    Context 'data read' {
        It 'reads the version of the schema and the four classes by name' {
            Use-Ad

            $null = Test-MtAnssiAdSchemaDefaultDescriptor

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq $script:schemaDn -and $Filter -eq '(objectClass=dMD)' -and
                $Attribute -contains 'objectVersion'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq $script:schemaDn -and
                $Attribute -contains 'defaultSecurityDescriptor' -and
                $Filter -match 'lDAPDisplayName=user\)' -and
                $Filter -match 'lDAPDisplayName=group\)' -and
                $Filter -match 'lDAPDisplayName=computer\)' -and
                $Filter -match 'lDAPDisplayName=groupPolicyContainer\)'
            }
        }
    }
}
