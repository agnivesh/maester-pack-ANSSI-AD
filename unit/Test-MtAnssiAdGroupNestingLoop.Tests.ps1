BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.072.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdGroupNestingLoop {
        InModuleScope Maester { Test-MtAnssiAdGroupNestingLoop }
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

    function Get-Group {
        param([string] $Name, [string[]] $Member = @())
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Groups,DC=contoso,DC=com"
            Attribute         = @{
                name   = @($Name)
                member = [string[]]@(
                    $Member | ForEach-Object { "CN=$_,OU=Groups,DC=contoso,DC=com" })
            }
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Row = @(
                (Get-Group -Name 'A' -Member 'B'), (Get-Group -Name 'B' -Member 'alice')),
            [AllowNull()] [object] $Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
        )
        $state = [PSCustomObject]@{ Domain = $Domain; ProtocolEvidence = $script:evidence }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdGroupNestingLoop' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes when group nesting has no loop' {
            Use-Ad

            Test-MtAnssiAdGroupNestingLoop | Should -Be $true
        }

        It 'fails when groups are members of each other' {
            Use-Ad -Row @((Get-Group -Name 'A' -Member 'B'), (Get-Group -Name 'B' -Member 'A'))

            Test-MtAnssiAdGroupNestingLoop | Should -Be $false
        }

        It 'fails when a group is a member of itself' {
            Use-Ad -Row @(Get-Group -Name 'A' -Member 'A')

            Test-MtAnssiAdGroupNestingLoop | Should -Be $false
        }
    }

    Context 'result text' {
        It 'counts the groups and names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdGroupNestingLoop

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'no loop among the 2 groups' -and
                $Result -match 'An identity that cannot read the memberships of a group sees ' +
                'it as empty, which can hide a loop' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists each loop with its groups and size, escaped' {
            Use-Ad -Row @(
                Get-Group -Name 'Ops_1' -Member 'Admins'
                Get-Group -Name 'Admins' -Member 'Ops_1'
                Get-Group -Name 'Self' -Member 'Self'
            )

            Test-MtAnssiAdGroupNestingLoop

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Group nesting has 2 loops' -and
                $Result -match '\| contoso\.com \| Admins, Ops\\_1 \| 2 \|' -and
                $Result -match '\| Self \| 1 \|'
            }
        }
    }

    Context 'data requested' {
        It 'reads the name, members and memberships of every group with one search' {
            Use-Ad

            Test-MtAnssiAdGroupNestingLoop

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(objectClass=group)' -and
                ($Attribute -join ',') -eq 'name,member,memberOf'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when Maester returned no domain' {
            Use-Ad -Domain $null

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the read returns no group' {
            Use-Ad -Row @()

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'received none'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Range failed.' }

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Range failed\.' -and
                $SkippedCustomReason -match 'CONTOSO'
            }
        }
    }
}
