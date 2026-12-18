BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.040.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcEncryptionType {
        InModuleScope Maester { Test-MtAnssiAdDcEncryptionType }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:writableUac = 532480
    $script:readOnlyUac = 83890176

    function Get-DcDn {
        param([string] $Name)
        "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
    }

    # A domain controller computer account as Maester collects it.
    function Get-ComputerFixture {
        param(
            [string] $Name = 'DC1',
            [int] $Uac = $script:writableUac,
            [int] $Group = 516,
            [string] $Sid = 'S-1-5-21-1-2-3-1000'
        )
        [PSCustomObject]@{
            DistinguishedName  = Get-DcDn $Name
            Name               = $Name
            Enabled            = $true
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
            Sid                = $Sid
        }
    }

    # The row the pack's own search returns; a value of $null leaves the attribute out.
    function Get-Row {
        param([string] $Name = 'DC1', [object] $Types = '24', [object] $Uac = $script:writableUac)
        $values = @{}
        if ($null -ne $Types) { $values['msDS-SupportedEncryptionTypes'] = @([string]$Types) }
        if ($null -ne $Uac) { $values['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{ DistinguishedName = Get-DcDn $Name; Attribute = $values }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(Get-ComputerFixture),
            [AllowNull()] [object[]] $Row = @(Get-Row),
            [AllowNull()] [object[]] $DomainController = @([PSCustomObject]@{
                    ServerReference = (Get-DcDn 'DC1'); IsReadOnly = $false })
        )
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Domain            = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3'
        }
            Computers         = $Computer
            DomainControllers = $DomainController
            ProtocolEvidence  = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDcEncryptionType' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes for AES only (<Types>)' -ForEach @(
            @{ Types = 8 }, @{ Types = 16 }, @{ Types = 24 }, @{ Types = 56 }
        ) {
            Use-Ad -Row @(Get-Row -Types $Types)

            Test-MtAnssiAdDcEncryptionType | Should -Be $true
        }

        It 'fails with severity <Expected> for <Label>' -ForEach @(
            @{ Label = 'RC4 with AES'; Types = 28; Expected = 'Low' }
            @{ Label = 'RC4 only'; Types = 4; Expected = 'Medium' }
            @{ Label = 'no value'; Types = $null; Expected = 'Medium' }
            @{ Label = 'zero'; Types = 0; Expected = 'Medium' }
            @{ Label = 'DES-CBC-CRC'; Types = 25; Expected = 'High' }
            @{ Label = 'DES-CBC-MD5'; Types = 26; Expected = 'High' }
        ) {
            Use-Ad -Row @(Get-Row -Types $Types)

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Severity -eq $Expected }
        }

        It 'fails with High for a controller set to use DES keys only' {
            Use-Ad -Row @(Get-Row -Uac ($script:writableUac + 0x200000))

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'fails for a read-only domain controller' {
            $readOnly = Get-ComputerFixture -Name 'RO1' -Uac $script:readOnlyUac -Group 521
            Use-Ad -Computer @($readOnly) `
                -Row @(Get-Row -Name 'RO1' -Types 28 -Uac $script:readOnlyUac) `
                -DomainController @([PSCustomObject]@{
                    ServerReference = (Get-DcDn 'RO1'); IsReadOnly = $true })

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
        }

        It 'carries the most severe level of several controllers' {
            Use-Ad -Computer @((Get-ComputerFixture), (Get-ComputerFixture -Name 'DC2')) `
                -Row @((Get-Row -Types 28), (Get-Row -Name 'DC2' -Types 3))

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'joins the rows by distinguished name without regard to case' {
            $row = Get-Row
            $row.DistinguishedName = $row.DistinguishedName.ToUpperInvariant()
            Use-Ad -Row @($row)

            Test-MtAnssiAdDcEncryptionType | Should -Be $true
        }

        It 'reports a finding beside a controller that was not read' {
            Use-Ad -Computer @((Get-ComputerFixture), (Get-ComputerFixture -Name 'DC2')) `
                -Row @(Get-Row -Types 28)

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 domain controllers could not be fully assessed'
            }
        }

        It 'reports DES found in the value and counts the flags that were not read' {
            Use-Ad -Row @(Get-Row -Types 1 -Uac $null)

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 domain controllers could not be fully assessed'
            }
        }

        It 'reports RC4 and counts a controller whose DES-only flag was not read' {
            Use-Ad -Row @(Get-Row -Types 28 -Uac $null)

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'RC4 enabled' -and
                $Result -match '1 of 1 domain controllers could not be fully assessed'
            }
        }
    }

    Context 'result text' {
        It 'names every finding, the value and the identity that read it' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC_1') `
                -Row @(Get-Row -Name 'DC_1' -Types 7)

            Test-MtAnssiAdDcEncryptionType

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 domain controllers support a weak' -and
                $Result -match '\| contoso\.com \| DC\\_1 \|' -and
                $Result -match 'DES-CBC-CRC, DES-CBC-MD5, RC4 \\\(0x7\\\)' -and
                $Result -match 'DES enabled, No AES128 or AES256, RC4 enabled' -and
                $Result -match '\| High \|' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'counts the controllers when it passes' {
            Use-Ad

            Test-MtAnssiAdDcEncryptionType

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 domain controllers support only AES' -and $Severity -eq 'High'
            }
        }
    }

    Context 'data requested' {
        It 'reads only the domain controller accounts, with two attributes' {
            Use-Ad

            Test-MtAnssiAdDcEncryptionType

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -match '1\.2\.840\.113556\.1\.4\.803:=8192' -and
                $Filter -match '1\.2\.840\.113556\.1\.4\.803:=67108864' -and
                $Filter -match '\(primaryGroupID=516\)' -and
                $Filter -match '\(primaryGroupID=521\)' -and
                ($Attribute -join ',') -eq 'msDS-SupportedEncryptionTypes,userAccountControl'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when <Label>' -ForEach @(
            @{ Label = 'the computers were not returned'; Name = 'Computers' }
            @{ Label = 'the controller entries were not returned'; Name = 'DomainController' }
        ) {
            if ($Name -eq 'Computers') {
                Use-Ad -Computer $null
            } else {
                Use-Ad -DomainController $null
            }

            Test-MtAnssiAdDcEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when no domain controller account is found' {
            Use-Ad -Computer @([PSCustomObject]@{
                    DistinguishedName = 'CN=PC1,DC=contoso,DC=com'; Name = 'PC1'
                    UserAccountControl = 4096; PrimaryGroupId = 515
                }) -DomainController @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false })

            Test-MtAnssiAdDcEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Busy.' }

            Test-MtAnssiAdDcEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Busy\.' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when no finding is made but <Label>' -ForEach @(
            @{ Label = 'a controller was not returned'; Types = $null; Uac = $null; None = $true }
            @{ Label = 'the flags were not read'; Types = '24'; Uac = $null; None = $false }
            @{ Label = 'the value is not a number'; Types = 'x'; Uac = 532480; None = $false }
        ) {
            $rows = if ($None) { @() } else { @(Get-Row -Types $Types -Uac $Uac) }
            Use-Ad -Row $rows

            Test-MtAnssiAdDcEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 domain controllers could not be fully assessed'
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
        }

        It 'leaves out the recognized Entra object beside a writable DC and real RODC' {
            $rodc = Get-ComputerFixture -Name 'RO1' -Uac $script:readOnlyUac -Group 521 `
                -Sid 'S-1-5-21-1-2-3-1001'
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -Uac $script:readOnlyUac `
                -Group 521 -Sid $script:entraSid
            $entries = @(
                [PSCustomObject]@{ ServerReference = (Get-DcDn 'DC1'); IsReadOnly = $false }
                [PSCustomObject]@{ ServerReference = (Get-DcDn 'RO1'); IsReadOnly = $true }
            )
            Use-Ad -Computer @((Get-ComputerFixture), $rodc, $entra) -DomainController $entries
            $rows = @(
                (Get-Row -Name 'DC1' -Types '24')
                (Get-Row -Name 'RO1' -Types '24' -Uac $script:readOnlyUac)
                (Get-Row -Name 'AzureADKerberos' -Types '28' -Uac $script:readOnlyUac)
            )
            $point = $script:pointRow
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({
                    param($Filter)
                    if ($Filter -like '*serviceConnectionPoint*') { @($point) } else { $rows }
                }.GetNewClosure())

            Test-MtAnssiAdDcEncryptionType | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 2 domain controllers support only AES' -and
                $Result -match 'AzureADKerberos.*Microsoft Entra Kerberos server object'
            }
        }

        It 'still judges a rogue controller named AzureADKerberos with another SID' {
            $rogue = Get-ComputerFixture -Name 'AzureADKerberos' -Uac $script:readOnlyUac `
                -Group 521 -Sid 'S-1-5-21-1-2-3-9999'
            Use-Ad -Computer @((Get-ComputerFixture), $rogue)
            $rows = @(
                (Get-Row -Name 'DC1' -Types '24')
                (Get-Row -Name 'AzureADKerberos' -Types '28' -Uac $script:readOnlyUac)
            )
            $point = $script:pointRow
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({
                    param($Filter)
                    if ($Filter -like '*serviceConnectionPoint*') { @($point) } else { $rows }
                }.GetNewClosure())

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| AzureADKerberos \|'
            }
        }

        It 'judges the candidate and notes the failure when the connection point search fails' {
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -Uac $script:readOnlyUac `
                -Group 521 -Sid $script:entraSid
            Use-Ad -Computer @((Get-ComputerFixture), $entra)
            $rows = @(
                (Get-Row -Name 'DC1' -Types '24')
                (Get-Row -Name 'AzureADKerberos' -Types '28' -Uac $script:readOnlyUac)
            )
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({
                    param($Filter)
                    if ($Filter -like '*serviceConnectionPoint*') { throw 'LDAP unavailable' }
                    else { $rows }
                }.GetNewClosure())

            Test-MtAnssiAdDcEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'could not be told.*AzureADKerberos.*LDAP unavailable'
            }
        }

        It 'keeps the Entra Kerberos note when the encryption-types read fails' {
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -Uac $script:readOnlyUac `
                -Group 521 -Sid $script:entraSid
            Use-Ad -Computer @((Get-ComputerFixture), $entra)
            $point = $script:pointRow
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({
                    param($Filter)
                    if ($Filter -like '*serviceConnectionPoint*') { @($point) }
                    else { throw 'Busy.' }
                }.GetNewClosure())

            Test-MtAnssiAdDcEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Busy\.' -and
                $SkippedCustomReason -match 'AzureADKerberos.*Microsoft Entra Kerberos server object'
            }
        }
    }
}
