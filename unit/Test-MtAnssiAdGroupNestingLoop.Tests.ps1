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
        param([string] $Name, [string[]] $Member = @(), [string[]] $MemberOf = @(),
            [string[]] $Class = @('top', 'group'))
        $attribute = @{
            name     = @($Name)
            member   = [string[]]@(
                $Member | ForEach-Object { "CN=$_,OU=Groups,DC=contoso,DC=com" })
            memberOf = $MemberOf
        }
        if ($Class) { $attribute['objectClass'] = $Class }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Groups,DC=contoso,DC=com"
            Attribute         = $attribute
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Row = @(
                (Get-Group -Name 'A' -Member 'B'), (Get-Group -Name 'B' -Member 'alice')),
            [AllowNull()] [object] $Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' },
            [string] $DsHeuristics = '0',
            [switch] $NoConfiguration,
            [string] $ConfigurationDn = 'CN=Configuration,DC=contoso,DC=com'
        )
        $state = [PSCustomObject]@{
            Domain        = $Domain; ProtocolEvidence = $script:evidence
            Configuration = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            RootDSE       = [PSCustomObject]@{ ConfigurationNamingContext = $ConfigurationDn }
        }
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

    Context 'objects that may have been missed' {
        It '<Verb> when an object with members hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; Member = @(); Expected = $null }
            @{ Verb = 'fails on another loop'; Member = @('A'); Expected = $false }
        ) {
            Use-Ad -Row @((Get-Group -Name 'A' -Member $Member),
                (Get-Group -Name 'H' -Member 'H' -Class @()))

            Test-MtAnssiAdGroupNestingLoop | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Not assessed: 1 objects that may be ' +
                    'groups: .* were not returned\. Objects in .* The 1 groups were read')
            }
        }

        It 'is skipped when a group is a member of a group that was not returned' {
            $holder = 'CN=H,OU=Groups,DC=contoso,DC=com'
            Use-Ad -Row @((Get-Group -Name 'A' -MemberOf $holder),
                (Get-Group -Name 'B' -MemberOf $holder))

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Not assessed: 1 objects that may be groups'
            }
        }

        It 'is skipped when the holder not returned is <Dn>' -ForEach @(
            @{ Dn = 'CN=H,DC=contoso,DC=com' }
            @{ Dn = 'CN=H,CN=Configuration,OU=x,DC=contoso,DC=com' }
            @{ Dn = 'CN=a\,DC=b,DC=contoso,DC=com' }
        ) {
            Use-Ad -Row @(Get-Group -Name 'A' -MemberOf $Dn)

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
        }

        It 'is skipped when the holder is in a container named Configuration and <Name>' -ForEach @(
            @{ Name = 'the domain is a child'; Dn = 'CN=Configuration,DC=root,DC=com' }
            @{ Name = 'the RootDSE does not name the configuration partition'; Dn = '' }
        ) {
            $holder = 'CN=H,CN=Configuration,DC=contoso,DC=com'
            Use-Ad -Row @(Get-Group -Name 'A' -MemberOf $holder) -ConfigurationDn $Dn

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Not assessed: 1 objects that may be groups'
            }
        }

        It 'counts the objects that hide their class when no group was returned' {
            Use-Ad -Row @((Get-Group -Name 'H' -Member 'H' -Class @()))

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match ('^Not assessed: 1 objects that may be groups: .*' +
                    'received none whose class is group\.')
            }
        }

        It 'counts an object that hides its class and holds a group once' {
            Use-Ad -Row @((Get-Group -Name 'H' -Class @()),
                (Get-Group -Name 'A' -MemberOf 'cn=h,OU=Groups,DC=contoso,DC=com'))

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Not assessed: 1 objects that may be groups'
            }
        }

        It 'passes when <Name>' -ForEach @(
            @{ Name = 'the holder is a group that was read'
                Holder = 'cn=b,OU=Groups,DC=contoso,DC=com' }
            @{ Name = 'the holder is a group of a child domain'
                Holder = 'CN=H,OU=Groups,DC=child,DC=contoso,DC=com' }
            @{ Name = 'the holder is a group of the parent domain'; Holder = 'CN=H,DC=com' }
            @{ Name = 'the holder is in the configuration partition'
                Holder = 'CN=H,CN=Services,CN=Configuration,DC=contoso,DC=com' }
            @{ Name = 'the holder is in the schema partition'
                Holder = 'CN=H,CN=Schema,CN=Configuration,DC=contoso,DC=com' }
            @{ Name = 'the holder is in DomainDnsZones'
                Holder = 'CN=H,DC=DomainDnsZones,DC=contoso,DC=com' }
            @{ Name = 'the holder is in ForestDnsZones'
                Holder = 'CN=H,cn=x,dc=ForestDnsZones,DC=contoso,DC=com' }
            @{ Name = 'the holder has another class'
                Holder = 'CN=N,OU=Groups,DC=contoso,DC=com' }
        ) {
            Use-Ad -Row @((Get-Group -Name 'A' -MemberOf $Holder), (Get-Group -Name 'B'),
                (Get-Group -Name 'N' -Member 'N' -Class 'top', 'groupOfNames'))

            Test-MtAnssiAdGroupNestingLoop | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'no loop among the 2 groups' -and
                $Result -match 'hides its class and its memberships can be missed' -and
                $Result -match 'contents the identity may not list go unnoticed' -and
                $Result -notmatch 'Not assessed|dSHeuristics'
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Member = @(); Expected = $null }
            @{ Verb = 'fails'; Member = @('A'); Expected = $false }
        ) {
            Use-Ad -Row @(Get-Group -Name 'A' -Member $Member) -DsHeuristics '001'

            Test-MtAnssiAdGroupNestingLoop | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdGroupNestingLoop | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''

            Test-MtAnssiAdGroupNestingLoop | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'List Object mode'
            }
        }
    }

    Context 'data requested' {
        It 'reads the name, members and memberships of every group with one search' {
            Use-Ad

            Test-MtAnssiAdGroupNestingLoop

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(|(objectClass=group)(member=*))' -and
                ($Attribute -join ',') -eq 'name,objectClass,member,memberOf'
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
