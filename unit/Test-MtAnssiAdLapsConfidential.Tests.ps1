BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.109.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdLapsConfidential {
        InModuleScope Maester { Test-MtAnssiAdLapsConfidential }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:schema = 'CN=Schema,CN=Configuration,DC=contoso,DC=com'

    # 904 is what Microsoft documents for the LAPS password attributes: it includes 0x80.
    function New-AttributeRow {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param(
            [string] $Name,
            [AllowNull()] [object] $SearchFlags = 904,
            [AllowNull()] [object] $SystemFlags = 0
        )
        $attribute = @{ lDAPDisplayName = @($Name) }
        if ($null -ne $SearchFlags) { $attribute['searchFlags'] = @([string]$SearchFlags) }
        if ($null -ne $SystemFlags) { $attribute['systemFlags'] = @([string]$SystemFlags) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,$($script:schema)"
            Attribute         = $attribute
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $Rows = @(),
            [switch] $SearchFails,
            [switch] $NoRootDse,
            [string] $SchemaContext = $script:schema,
            [string] $ListObjectGap = ''
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
            RootDSE          = if ($NoRootDse) { $null } else {
                [PSCustomObject]@{ SchemaNamingContext = $SchemaContext }
            }
            Configuration    = [PSCustomObject]@{ DsHeuristics = '0' }
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
        }
        $listObject = [PSCustomObject]@{ Gap = $ListObjectGap; Note = '' }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Get-MtAnssiAdListObjectGap -ModuleName Maester -MockWith (
            { $listObject }.GetNewClosure())
        $script:schemaRows = $Rows
        if ($SearchFails) {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'busy' }
        } else {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { $script:schemaRows }
        }
    }
}

Describe 'Test-MtAnssiAdLapsConfidential' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
        # A search that no test covers must fail loudly.
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'unexpected search' }
    }

    Context 'searches' {
        It 'asks the schema partition for the LAPS attributes by name' {
            Use-Ad

            $null = Test-MtAnssiAdLapsConfidential

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq $script:schema -and
                $Filter -match 'objectClass=attributeSchema' -and
                $Filter -match 'lDAPDisplayName=msLAPS-Password\)' -and
                $Filter -match 'lDAPDisplayName=msLAPS-EncryptedPassword\)' -and
                $Filter -match 'lDAPDisplayName=msLAPS-EncryptedPasswordHistory\)' -and
                $Filter -match 'lDAPDisplayName=msLAPS-EncryptedDSRMPassword\)' -and
                $Filter -match 'lDAPDisplayName=msLAPS-EncryptedDSRMPasswordHistory\)' -and
                $Filter -match 'lDAPDisplayName=ms-Mcs-AdmPwd\)' -and
                $Attribute -contains 'searchFlags' -and $Attribute -contains 'systemFlags'
            }
        }
    }

    Context 'verdict' {
        It 'passes with the reason when the schema has no LAPS attribute' {
            Use-Ad

            Test-MtAnssiAdLapsConfidential | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'schema has no LAPS password attribute' -and
                $Result -match 'CONTOSO\\\\reader'
            }
        }

        It 'passes when every present attribute has the confidential bit' {
            Use-Ad -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 904)
                (New-AttributeRow -Name 'ms-Mcs-AdmPwd' -SearchFlags 128)
            )

            Test-MtAnssiAdLapsConfidential | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'msLAPS-Password' -and $Result -match 'ms-Mcs-AdmPwd' -and
                $Result -match 'confidential'
            }
        }

        It 'fails for a clear-text password attribute without the bit, and says what it exposes' {
            Use-Ad -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 776)
                (New-AttributeRow -Name 'msLAPS-EncryptedPassword' -SearchFlags 904)
            )

            Test-MtAnssiAdLapsConfidential | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 LAPS password attribute' -and
                $Result -match '\| msLAPS-Password \| 776 \|' -and
                $Result -match 'clear text' -and
                $Result -notmatch '\| msLAPS-EncryptedPassword \|'
            }
        }

        It 'fails for an encrypted attribute without the bit, and says it exposes encrypted data' {
            Use-Ad -Rows @((New-AttributeRow -Name 'msLAPS-EncryptedPassword' -SearchFlags 0))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| msLAPS-EncryptedPassword \| 0 \|' -and
                $Result -match 'encrypted'
            }
        }

        It 'reports High when a clear-text attribute lacks the bit' {
            Use-Ad -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 0)
                (New-AttributeRow -Name 'msLAPS-EncryptedPassword' -SearchFlags 0)
            )

            $null = Test-MtAnssiAdLapsConfidential

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'reports High for the legacy clear-text attribute' {
            Use-Ad -Rows @((New-AttributeRow -Name 'ms-Mcs-AdmPwd' -SearchFlags 0))

            $null = Test-MtAnssiAdLapsConfidential

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'reports Medium when only encrypted attributes lack the bit' {
            Use-Ad -Rows @(
                (New-AttributeRow -Name 'msLAPS-EncryptedPassword' -SearchFlags 0)
                (New-AttributeRow -Name 'msLAPS-EncryptedDSRMPasswordHistory' -SearchFlags 0)
            )

            $null = Test-MtAnssiAdLapsConfidential

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'Medium' }
        }

        It 'fails for the legacy attribute without the bit' {
            Use-Ad -Rows @((New-AttributeRow -Name 'ms-Mcs-AdmPwd' -SearchFlags 0))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
        }

        It 'fails when the bit is 0x40 or other bits only (bit 7 is what counts)' {
            Use-Ad -Rows @((New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 127))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
        }
    }

    Context 'what cannot be assessed' {
        It 'is skipped when Maester returned no root DSE' {
            Use-Ad -NoRootDse

            Test-MtAnssiAdLapsConfidential | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when the root DSE gives no schema partition' {
            Use-Ad -SchemaContext ''

            Test-MtAnssiAdLapsConfidential | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'was not returned'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the schema cannot be read' {
            Use-Ad -SearchFails

            Test-MtAnssiAdLapsConfidential | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'busy' -and $SkippedCustomReason -match 'schema'
            }
        }

        It 'is skipped when List Object mode may hide an attribute and none is exposed' {
            Use-Ad -ListObjectGap 'List Object mode may be on.' -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password'))

            Test-MtAnssiAdLapsConfidential | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }

        It 'fails and gives the doubt when an exposed attribute is found and List Object is on' {
            Use-Ad -ListObjectGap 'List Object mode may be on.' -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 0))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'List Object mode' }
        }

        It 'is a finding for a base schema attribute without the bit, with the note' {
            Use-Ad -Rows @((New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 0 `
                        -SystemFlags 16))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Severity -eq 'High' -and $Result -match 'base schema attribute' -and
                $Result -match 'administrator cannot set the bit'
            }
        }

        It 'is not assessed for a base schema attribute with the bit: it may be ignored' {
            Use-Ad -Rows @((New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 128 `
                        -SystemFlags 16))

            Test-MtAnssiAdLapsConfidential | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'msLAPS-Password' -and
                $SkippedCustomReason -match 'base schema attribute'
            }
        }

        It 'fails for a base schema attribute without the bit even when another is not assessed' {
            Use-Ad -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 0 -SystemFlags 16)
                (New-AttributeRow -Name 'ms-Mcs-AdmPwd' -SearchFlags 128 -SystemFlags 16))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
        }

        It 'treats a systemFlags that was not returned as 0, so the attribute is judged' {
            Use-Ad -Rows @((New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 0 `
                        -SystemFlags $null))

            Test-MtAnssiAdLapsConfidential | Should -Be $false
        }

        It 'is skipped when searchFlags was not returned' -ForEach @(
            @{ Flags = $null }
            @{ Flags = 'abc' }
        ) {
            Use-Ad -Rows @((New-AttributeRow -Name 'msLAPS-Password' -SearchFlags $Flags))

            Test-MtAnssiAdLapsConfidential | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'searchFlags'
            }
        }

        It 'fails for an exposed attribute and counts one that could not be assessed' {
            Use-Ad -Rows @(
                (New-AttributeRow -Name 'msLAPS-Password' -SearchFlags 0)
                (New-AttributeRow -Name 'ms-Mcs-AdmPwd' -SearchFlags $null)
            )

            Test-MtAnssiAdLapsConfidential | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 LAPS attribute\(s\) could not be assessed' -and
                $Result -match 'ms-Mcs-AdmPwd'
            }
        }

        It 'ignores a row for an attribute that is not a LAPS attribute' {
            Use-Ad -Rows @((New-AttributeRow -Name 'description' -SearchFlags 0))

            Test-MtAnssiAdLapsConfidential | Should -Be $true
        }
    }
}
