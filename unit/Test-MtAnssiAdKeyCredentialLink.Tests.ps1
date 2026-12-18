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
            [string] $ListObjectGap = '',
            [string[]] $Token = @('S-1-5-11', 'S-1-5-32-544'),
            [switch] $TokenFails,
            [switch] $MoreDomains,
            [string] $ForestReason = ''
        )
        $dc = [PSCustomObject]@{
            DistinguishedName = $script:dcDn; SamAccountName = 'DC1$'
            UserAccountControl = 532480
        }
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{
                DnsRoot = 'contoso.com'; DomainSID = 'S-1-5-21-1-2-3' }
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
        $forest = [PSCustomObject]@{
            Sid    = @('S-1-5-21-1-2-3') + @(if ($MoreDomains) { 'S-1-5-21-4-5-6' })
            Reason = $ForestReason
        }
        Mock Get-MtAnssiAdForestDomainSid -ModuleName Maester -MockWith (
            { $forest }.GetNewClosure())
        $script:tokenSid = $Token
        if ($TokenFails) {
            Mock Read-MtAnssiAdTokenGroup -ModuleName Maester -MockWith { throw 'token busy' }
        } else {
            Mock Read-MtAnssiAdTokenGroup -ModuleName Maester -MockWith {
                [PSCustomObject]@{ Sid = $script:tokenSid; Server = 'dc1.contoso.com' } }
        }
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
        It 'passes for a privileged identity, and searches the domain for the attribute' {
            Use-Ad

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(msDS-KeyCredentialLink=*)' -and
                $SearchBase -eq 'DC=contoso,DC=com' -and
                $BinaryAttribute -contains 'objectGUID'
            }
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'CONTOSO\\\\reader' }
        }

        It 'passes when the token holds <Name>' -ForEach @(
            @{ Name = 'Domain Admins'; Sid = 'S-1-5-21-1-2-3-512' }
            @{ Name = 'SYSTEM'; Sid = 'S-1-5-18' }
            @{ Name = 'Administrators'; Sid = 'S-1-5-32-544' }
        ) {
            Use-Ad -Token @('S-1-5-11', $Sid)

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
        }

        It 'does not take the Domain Admins of another domain for proof' {
            Use-Ad -Token @('S-1-5-11', 'S-1-5-21-9-9-9-512')

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
        }

        It 'is skipped for an ordinary reader, and says that an administrator is needed' {
            Use-Ad -Token @('S-1-5-11', 'S-1-5-21-1-2-3-513')

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'needs an administrator of the domain' -and
                $SkippedCustomReason -match 'is not shown by its token'
            }
        }
    }

    Context 'domain controllers' {
        It 'lists a key that the domain controller made for itself, and does not fail' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn -Device $script:dcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'DC1\$' -and $Result -match 'objectGUID of the account itself' -and
                $Result -match 'Windows Server 2016' -and
                $Result -match '1 of 1 key credential\(s\) are only listed'
            }
        }

        It 'says in the result that the token does not prove the read' {
            Use-Ad

            $null = Test-MtAnssiAdKeyCredentialLink

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'explicit deny' -and
                $Result -match 'descriptors of the objects are not read'
            }
        }

        It 'lists, and does not fail, a key of another device on a domain controller' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn -Device $script:evilGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'is not the objectGUID of the account' -and
                $Result -match 'cannot tell whether'
            }
        }
    }

    Context 'privileged users' {
        It 'lists an AD key whose device is a computer of the domain' {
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

        It 'fails for an AD key whose device is no computer of the only domain of the forest' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 key credential' -and
                $Result -match 'device is not known here' -and
                $Result -match 'left over, or the key was planted'
            }
        }

        It 'lists the same key when the forest has other domains' {
            Use-Ad -MoreDomains -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'another domain of the forest'
            }
        }

        It 'lists the same key when the domains of the forest could not be read' {
            Use-Ad -ForestReason 'cross-references unreadable' -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
        }

        It 'lists <Name> and does not fail' -ForEach @(
            @{ Name = 'a key from Entra ID'; Source = 1; Usage = 1; Device = 'pc' }
            @{ Name = 'a FIDO key'; Source = 0; Usage = 7; Device = 'pc' }
            @{ Name = 'a file encryption key'; Source = 0; Usage = 8; Device = 'pc' }
            @{ Name = 'a key with an unknown usage'; Source = 0; Usage = 9; Device = 'pc' }
            @{ Name = 'an AD key with no device'; Source = 0; Usage = 1; Device = 'none' }
        ) {
            $device = if ($Device -eq 'pc') { $script:pcGuid } else { [guid]::Empty }
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Usage $Usage `
                        -Source $Source -Device $device))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'only listed' }
        }
    }

    Context 'values that cannot be read' {
        It 'is skipped for a value that repeats the device id, so that it cannot be listed' {
            $value = New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid `
                -ExtraEntry ([byte[]](@(16, 0, 6) + @(9) * 16))
            Use-Ad -DeviceRows @(New-DeviceRow -Guid $script:pcGuid) -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value $value)

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'repeats'
            }
        }

        It 'is skipped, never a pass, for a value that does not follow the specification' {
            Use-Ad -Rows @(New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value 'garbage')

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'not a DN-Binary value' -and
                $SkippedCustomReason -match 'could not be assessed'
            }
        }

        It 'fails for a finding and counts the value it could not assess' {
            Use-Ad -DeviceRows @() -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid -Value @(
                    (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid)
                    'garbage'))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 key credential\(s\) could not be assessed'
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

        It 'does not take values of ordinary accounts as proof that the identity can read' {
            $bob = 'CN=bob,CN=Users,DC=contoso,DC=com'
            Use-Ad -Token @('S-1-5-11') -Rows @(New-HolderRow -Dn $bob -Name 'bob' `
                    -Guid $script:evilGuid -Value (
                    New-KeyCredentialValue -Device $script:evilGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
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
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'fails for a finding when the reader is ordinary, and gives the doubt' {
            Use-Ad -Token @('S-1-5-11') -Rows @(
                New-HolderRow -Dn $script:adminDn -Name 'admin' -Guid $script:evilGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1' -and $Result -match 'needs an administrator of the domain'
            }
        }

        It 'shows the listed values in the reason of a skip, with their table' {
            Use-Ad -Token @('S-1-5-11') -Rows @(
                New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn -Device $script:dcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match "(?s)Listed values:\r?\n\r?\n\| Domain \|" -and
                $SkippedCustomReason -match 'DC1\$' -and
                $SkippedCustomReason -match '1 of 1 key credential'
            }
        }

        It 'does not take values of privileged accounts as proof either' {
            Use-Ad -Token @('S-1-5-11') -Rows @(
                New-HolderRow -Dn $script:dcDn -Name 'DC1$' -Guid $script:dcGuid `
                    -Value (New-KeyCredentialValue -OwnerDn $script:dcDn -Device $script:dcGuid))

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
        }

        It 'is skipped when the groups of the reading identity cannot be read' {
            Use-Ad -TokenFails

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'token busy' -and
                $SkippedCustomReason -match 'needs an administrator of the domain'
            }
        }

        It 'is skipped when the root DSE returned no tokenGroups' {
            Use-Ad -Token @()

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'no value for tokenGroups'
            }
        }

        It 'is skipped when the search for key credentials fails' {
            Use-Ad -HolderSearchFails

            Test-MtAnssiAdKeyCredentialLink | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'busy' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when the devices cannot be looked up and no finding exists' {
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
                    New-KeyCredentialValue -OwnerDn $script:adminDn -Device $script:pcGuid))

            $null = Test-MtAnssiAdKeyCredentialLink

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)')
            }
        }
    }
}
