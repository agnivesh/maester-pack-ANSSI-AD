BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/KeyCredentialFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.108.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdKeyCredentialLink {
        InModuleScope Maester { Test-MtAnssiAdKeyCredentialLink }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:adminDn = 'CN=admin,CN=Users,DC=contoso,DC=com'
    $script:dcDn = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
    $script:dcGuid = [guid]'aaaaaaaa-0000-0000-0000-000000000001'
    $script:pcGuid = [guid]'bbbbbbbb-0000-0000-0000-000000000002'
    $script:evilGuid = [guid]'cccccccc-0000-0000-0000-000000000003'

    # One row of the search for objects that hold a key credential.
    function New-HolderRow {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Dn, [string] $Name, [guid] $Guid, [string[]] $Value)
        [PSCustomObject]@{
            DistinguishedName = $Dn
            Attribute         = @{
                sAMAccountName           = @($Name)
                objectGUID               = @(, $Guid.ToByteArray())
                'msDS-KeyCredentialLink' = $Value
            }
        }
    }

    function New-Account {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Dn, [string] $Kind, [string] $Name)
        [PSCustomObject]@{
            DistinguishedName = $Dn
            Kind              = $Kind
            Group             = @('Domain Admins')
            Item              = [PSCustomObject]@{ SamAccountName = $Name; DistinguishedName = $Dn }
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $Rows = @(),
            [object[]] $DeviceRows = @(),
            [string] $PrivilegedReason = '',
            [switch] $Incomplete,
            [switch] $HolderSearchFails,
            [switch] $DeviceSearchFails,
            [string] $ListObjectGap = ''
        )
        $dc = [PSCustomObject]@{
            DistinguishedName = $script:dcDn; SamAccountName = 'DC1$'
            UserAccountControl = 532480
        }
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
            RootDSE          = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            Computers        = @($dc)
            DomainControllers = @()
            Configuration    = [PSCustomObject]@{ DsHeuristics = '0' }
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
        }
        $privileged = [PSCustomObject]@{
            Reason = $PrivilegedReason; Complete = (-not $Incomplete)
            Account = @(New-Account -Dn $script:adminDn -Kind 'User' -Name 'admin')
            Unresolved = @(); UnknownPrimaryGroup = 0
            Gap = @(if ($Incomplete) { 'a group was not read' }); ListObjectGap = ''
            ReadNote = 'The pack read the groups as CONTOSO\\reader.'; SearchNote = ''
        }
        $listObject = [PSCustomObject]@{ Gap = $ListObjectGap; Note = '' }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Get-MtAnssiAdPrivilegedAccount -ModuleName Maester -MockWith (
            { $privileged }.GetNewClosure())
        Mock Get-MtAnssiAdListObjectGap -ModuleName Maester -MockWith (
            { $listObject }.GetNewClosure())
        $script:holderRows = $Rows
        $script:deviceRows = $DeviceRows
        $script:holderFails = [bool]$HolderSearchFails
        $script:deviceFails = [bool]$DeviceSearchFails
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            if ($Filter -eq '(msDS-KeyCredentialLink=*)') {
                if ($script:holderFails) { throw 'busy' }
                return $script:holderRows
            }
            if ($Filter -match 'objectGUID') {
                if ($script:deviceFails) { throw 'device busy' }
                return $script:deviceRows
            }
            throw "unexpected search $Filter"
        }
    }

    function New-DeviceRow {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([guid] $Guid)
        [PSCustomObject]@{
            DistinguishedName = 'CN=PC1,CN=Computers,DC=contoso,DC=com'
            Attribute         = @{ objectGUID = @(, $Guid.ToByteArray()) }
        }
    }
}

Describe 'Test-MtAnssiAdKeyCredentialLink' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'unexpected search' }
    }

    Context 'nothing is found' {
        It 'passes, searches the domain for the attribute, and states the limit of the read' {
            Use-Ad

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(msDS-KeyCredentialLink=*)' -and
                $SearchBase -eq 'DC=contoso,DC=com' -and
                $BinaryAttribute -contains 'objectGUID'
            }
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'CONTOSO\\\\reader' -and
                $Result -match 'cannot show that the identity may read'
            }
        }
    }

    Context 'domain controllers' {
        It 'passes for a key that the domain controller made for itself, and lists it' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn -Device $script:dcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'DC1\$' -and $Result -match 'its own device key' -and
                $Result -match 'Windows Server 2016'
            }
        }

        It 'fails for a key of another device on a domain controller' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn -Device $script:evilGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 key credential' -and
                $Result -match 'DC1\$' -and $Result -match 'not the device key of the account'
            }
        }

        It 'fails for a key without a device on a domain controller' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
        }
    }

    Context 'privileged users' {
        It 'passes for an AD key whose device is a computer of the domain, and says so' {
            Use-Ad -DeviceRows @(New-DeviceRow -Guid $script:pcGuid) -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'admin' -and $Result -match 'computer of this domain' -and
                $Result -match '2026-03-01'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Filter -match 'objectClass=computer' -and
                $Filter -match [regex]::Escape('\bb\bb\bb\bb') }
        }

        It 'fails for an AD key whose device is no computer of the domain' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'admin' -and $Result -match 'no computer of this domain'
            }
        }

        It 'fails for an AD key without a device' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
        }

        It 'lists but does not fail a key from another source than AD' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Source 1))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'source 1' -and $Result -match 'cannot be checked'
            }
        }

        It 'lists but does not fail a FIDO key' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Usage 7))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
        }

        It 'fails for a key usage that the specification does not list' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Usage 9))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
        }

        It 'fails for a value that does not follow the specification' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value 'garbage')

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'not a DN-Binary value'
            }
        }
    }

    Context 'accounts that are not judged' {
        It 'counts the objects of other accounts and does not judge them' {
            Use-Ad -Rows @(New-HolderRow -Dn 'CN=bob,CN=Users,DC=contoso,DC=com' -Name 'bob' `
                    -Guid $script:evilGuid -Value (
                    New-KeyCredentialValue -Device $script:evilGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 other object\(s\) hold a key credential' -and
                $Result -notmatch '\| bob \|'
            }
        }
    }

    Context 'what cannot be assessed' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-Ad -PrivilegedReason 'No user was returned.'

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No user was returned'
            }
        }

        It 'is skipped when the privileged list may be incomplete and nothing is found' {
            Use-Ad -Incomplete

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be incomplete' -and
                $SkippedCustomReason -match 'were not assessed\. The pack read the groups'
            }
        }

        It 'fails for a finding when the list is incomplete, and gives the doubt' {
            Use-Ad -Incomplete -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'is skipped when the search for key credentials fails' {
            Use-Ad -HolderSearchFails

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'busy' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when the devices cannot be looked up and no other finding exists' {
            Use-Ad -DeviceSearchFails -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'device busy' -and
                $SkippedCustomReason -match 'admin'
            }
        }

        It 'is skipped when List Object mode may hide an object and nothing is found' {
            Use-Ad -ListObjectGap 'List Object mode may be on.'

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }
    }

    Context 'names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name $evil `
                    -Guid $script:evilGuid -Value (
                    New-KeyCredentialValue -OwnerDn $script:adminDn))

            $null = Test-MtAnssiAdKeyCredentialLink

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)')
            }
        }
    }
}
