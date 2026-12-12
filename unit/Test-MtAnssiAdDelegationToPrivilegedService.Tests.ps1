BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.008.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDelegationToPrivilegedService {
        InModuleScope Maester { Test-MtAnssiAdDelegationToPrivilegedService }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:guidSpn = 'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com'
    $script:drsSpn = 'E3514235-4B06-11D1-AB04-00C04FC2DCD2/' +
    '7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b/contoso.com'
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    function Get-ComputerFixture {
        param([string] $Name = 'DC1', [int] $Uac = 532480, [int] $Group = 516)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            DnsHostName        = "$($Name.ToLowerInvariant()).contoso.com"
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
            ServicePrincipalName = [string[]]@(
                "ldap/$($Name.ToLowerInvariant()).contoso.com", $script:guidSpn, $script:drsSpn,
                'HOST/alt.contoso.com', 'HOST/ALT')
        }
    }

    function Get-Row {
        param(
            [string] $Name = 'svc_app',
            [AllowNull()] [string[]] $Target = @('cifs/dc1.contoso.com'),
            [AllowNull()] [object] $Uac = '512'
        )
        $values = @{
            sAMAccountName             = @($Name)
            objectClass                = @('top', 'person', 'organizationalPerson', 'user')
        }
        if ($null -ne $Target) { $values['msDS-AllowedToDelegateTo'] = $Target }
        if ($null -ne $Uac) { $values['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Apps,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(Get-ComputerFixture),
            [AllowNull()] [object[]] $Row = @(Get-Row -Target @('cifs/app1.contoso.com'))
        )
        $state = [PSCustomObject]@{
            Computers         = $Computer
            DomainControllers = @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false })
            ProtocolEvidence  = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDelegationToPrivilegedService' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes when no account delegates to a domain controller or to krbtgt' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'passes when no account has constrained delegation' {
            Use-Ad -Row @()

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'is skipped when an account is returned without its delegation targets' {
            Use-Ad -Row @(Get-Row -Target $null)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 accounts returned by the search for ' +
                'constrained delegation could not be assessed' -and
                $SkippedCustomReason -match 'read by the pack'
            }
        }

        It 'fails and counts an account returned without its delegation targets' {
            Use-Ad -Row @((Get-Row), (Get-Row -Name 'svc_x' -Target $null))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 accounts returned by the search for constrained ' +
                'delegation could not be assessed'
            }
        }

        It 'fails for delegation to <Label>' -ForEach @(
            @{ Label = 'a domain controller service'; Spn = 'ldap/dc1.contoso.com' }
            @{ Label = 'the short name of a domain controller'; Spn = 'cifs/DC1' }
            @{ Label = 'the krbtgt service'; Spn = 'krbtgt/CONTOSO.COM' }
        ) {
            Use-Ad -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'fails for delegation to a read-only domain controller' {
            Use-Ad -Computer @((Get-ComputerFixture), (Get-ComputerFixture -Name 'RO1' `
                        -Uac 83890176 -Group 521)) -Row @(Get-Row -Target @('cifs/ro1.contoso.com'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'fails for <Label> too' -ForEach @(
            @{ Label = 'an account with protocol transition'; Uac = [string](512 + 0x1000000) }
            @{ Label = 'a disabled account'; Uac = '514' }
            @{ Label = 'an account whose flags were not read'; Uac = $null }
        ) {
            Use-Ad -Row @(Get-Row -Uac $Uac)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }
    }

    Context 'domain controller named by the GUID of its directory service object' {
        It 'fails for a target that is a service principal name of a domain controller: <Kind>' `
            -ForEach @(@{ Kind = 'ldap' }, @{ Kind = 'replication' }) {
            $spn = if ($Kind -eq 'ldap') { $script:guidSpn } else { $script:drsSpn }
            Use-Ad -Row @(Get-Row -Target @($spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }
    }

    Context 'domain controller named by an alternate name of its account' {
        It 'fails for <Spn>, a service on a host named by a SPN of a domain controller' `
            -ForEach @(
            @{ Spn = 'cifs/alt.contoso.com' }
            @{ Spn = 'ldap/alt.contoso.com' }
            @{ Spn = 'cifs/ALT' }
            @{ Spn = 'http/Alt.Contoso.Com:8080' }
            @{ Spn = 'cifs/alt.contoso.com.' }
        ) {
            Use-Ad -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'passes for a service on an unrelated host' {
            Use-Ad -Row @(Get-Row -Target @('cifs/alt2.contoso.com', 'cifs/ALTX'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }
    }

    Context 'result text' {
        It 'names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No account has constrained delegation to a domain controller' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their state, protocol transition and targets, escaped' {
            Use-Ad -Row @(
                Get-Row -Name 'svc_*a' -Target @('cifs/app1', 'ldap/DC1', 'krbtgt/X') -Uac '514'
                Get-Row -Name 'svc_b' -Uac ([string](512 + 0x1000000))
            )

            Test-MtAnssiAdDelegationToPrivilegedService

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '2 accounts have constrained delegation' -and
                $Result -match 'svc\\_\\\*a \| User \| False \| False \| ldap/DC1, krbtgt/X \|' -and
                $Result -match 'svc\\_b \| User \| True \| True \| cifs/dc1\.contoso\.com \|'
            }
        }
    }

    Context 'data requested' {
        It 'reads only the accounts with constrained delegation' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(msDS-AllowedToDelegateTo=*)' -and ($Attribute -join ',') -eq
                'sAMAccountName,objectClass,userAccountControl,msDS-AllowedToDelegateTo'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped with the reason when Maester returned no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Computers, DomainControllers not returned'
            }
        }

        It 'is skipped when the computers were not returned' {
            Use-Ad -Computer $null

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when no domain controller account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Uac 4096 -Group 515)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Unwilling.' }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Unwilling\.' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }
    }
}
