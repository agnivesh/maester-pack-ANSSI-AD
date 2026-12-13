BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.068.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdRodcDeniedGroupMember {
        InModuleScope Maester { Test-MtAnssiAdRodcDeniedGroupMember }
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
        DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:groupDn = 'CN=Denied RODC Password Replication Group,CN=Users,DC=contoso,DC=com'
    $script:domainSid = 'S-1-5-21-1-2-3'
    $script:rootSid = 'S-1-5-21-7-8-9'
    $script:rid = @(516, 521, 520, 512, 517, 502, 518, 519)
    $script:fsp = 'CN={0},CN=ForeignSecurityPrincipals,DC=contoso,DC=com'

    # A member: its DN and the SID the memberOf search returns, or no SID when that search does
    # not return it. An unlisted one is missing from the member attribute of the group.
    function Get-MemberFixture {
        param([string] $Sid, [string] $Dn = ($script:fsp -f $Sid), [switch] $Unread,
            [switch] $Unlisted)
        [PSCustomObject]@{
            Dn = $Dn; Sid = $Sid; Unread = [bool]$Unread; Unlisted = [bool]$Unlisted
        }
    }

    function Get-SidByte {
        param([string] $Sid)
        $hex = InModuleScope Maester -Parameters @{ Sid = $Sid } {
            param($Sid)
            ConvertTo-MtAnssiAdSidFilter -Sid $Sid
        }
        , [byte[]]@(($hex -split '\\' | Where-Object { $_ }) |
                ForEach-Object { [Convert]::ToByte($_, 16) })
    }

    # The default members ANSSI requires, as members of the domain, but for the RIDs left out.
    function Get-DefaultMember {
        param([int[]] $Without = @(), [int[]] $Rid = $script:rid)
        foreach ($value in $Rid | Where-Object { $Without -notcontains $_ }) {
            Get-MemberFixture "$script:domainSid-$value" -Dn "CN=R$value,CN=Users,DC=contoso,DC=com"
        }
    }

    # The directory as the pack's searches see it: the group found by its SID, then its members.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'NoGroup',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [object[]] $Member = @(Get-DefaultMember),
            [switch] $NoGroup,
            [object] $DomainSid = [PSCustomObject]@{ Value = $script:domainSid },
            [string] $Root = 'DC=contoso,DC=com',
            [AllowNull()] [object[]] $Trust = @([PSCustomObject]@{
                    TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:rootSid })
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{
                DomainSID = $DomainSid; DnsRoot = 'contoso.com'
                Forest    = $Root -replace '^DC=' -replace ',DC=', '.'
            }
            Trusts           = $Trust
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=contoso,DC=com'
                RootDomainNamingContext    = $Root
                ConfigurationNamingContext = "CN=Configuration,$Root"
            }
            ProtocolEvidence = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        $group = @([PSCustomObject]@{
                DistinguishedName = $script:groupDn
                Attribute         = @{ member = @($Member |
                            Where-Object { -not $_.Unlisted } | ForEach-Object Dn) }
            })
        if ($NoGroup) { $group = @() }
        $rows = @(foreach ($item in $Member | Where-Object { -not $_.Unread }) {
                [PSCustomObject]@{
                    DistinguishedName = $item.Dn
                    Attribute         = @{ objectSid = @(, (Get-SidByte $item.Sid)) }
                }
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(&(objectClass=group)*'
        } -MockWith ({ $group }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=*'
        } -MockWith ({ $rows }.GetNewClosure())
    }

    # Schema Admins and Enterprise Admins of root.com as members of the group. The search with
    # extended names gives Sid for them, by RID, and no SID for one that is not there.
    function Use-ChildAd {
        param([hashtable] $Sid = @{ 518 = "$script:rootSid-518"; 519 = "$script:rootSid-519" },
            [object[]] $Member = @(Get-DefaultMember -Without 518, 519), [hashtable] $Set = @{})
        $script:outside = @(foreach ($value in $Sid.Keys) {
                [PSCustomObject]@{ DistinguishedName = "CN=R$value,CN=Users,DC=root,DC=com"
                    Sid = $Sid[$value] } })
        Use-Ad -Root 'DC=root,DC=com' @Set -Member ($Member + @(foreach ($item in $script:outside) {
                    Get-MemberFixture -Dn $item.DistinguishedName -Unread }))
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
            $Attribute -eq 'member' -and $SearchBase -eq $script:groupDn -and $Scope -eq 'Base'
        } -MockWith {
            [PSCustomObject]@{ DistinguishedName = $script:groupDn; Reference = $script:outside }
        }
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
            $Attribute -eq 'nCName'
        } -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=ROOT'; Reference = @([PSCustomObject]@{
                        DistinguishedName = 'DC=root,DC=com'; Sid = $script:rootSid }) }
        }
    }

    # The built-in Users group, read only when the group of the test shows no member.
    function Use-UsersGroup {
        param([ValidateSet('readable', 'empty', 'not found', 'failing')] [string] $Case)
        $dn = 'CN=Users,CN=Builtin,DC=contoso,DC=com'
        $member = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
        $attribute = if ($Case -eq 'readable') { @{ member = @($member) } } else { @{} }
        $group = @([PSCustomObject]@{ DistinguishedName = $dn; Attribute = $attribute })
        if ($Case -eq 'not found') { $group = @() }
        $answer = { $group }.GetNewClosure()
        if ($Case -eq 'failing') { $answer = { throw 'Users cannot be read.' } }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\21\02\00\00))'
        } -MockWith $answer
    }
}

Describe 'Test-MtAnssiAdRodcDeniedGroupMember' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when the group holds every default member in the forest root domain' {
            Use-Ad

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $true
        }

        It 'passes with additional members' {
            Use-Ad -Member (@(Get-DefaultMember) + @(Get-MemberFixture 'S-1-5-21-1-2-3-1105'))

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $true
        }

        It 'fails when <Name> (RID <Rid>) is missing' -ForEach @(
            @{ Name = 'Domain Controllers'; Rid = 516 }
            @{ Name = 'Read-only Domain Controllers'; Rid = 521 }
            @{ Name = 'Group Policy Creator Owners'; Rid = 520 }
            @{ Name = 'Domain Admins'; Rid = 512 }
            @{ Name = 'Cert Publishers'; Rid = 517 }
            @{ Name = 'krbtgt'; Rid = 502 }
            @{ Name = 'Schema Admins'; Rid = 518 }
            @{ Name = 'Enterprise Admins'; Rid = 519 }
        ) {
            Use-Ad -Member @(Get-DefaultMember -Without $Rid)

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match "(?s)missing 1 default.*$Name"
            }
        }

        It 'fails on every default member when the group is empty and Users shows a member' {
            Use-Ad -Member @()
            Use-UsersGroup -Case 'readable'

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'is missing 8 default members' -and
                $Result -match 'accepted as empty because the built-in Users group' -and
                $Result -match 'restriction on this group alone would not be noticed'
            }
        }

        It 'is skipped when the group is empty and Users, read to verify it, is <Case>' -ForEach @(
            @{ Case = 'empty' }, @{ Case = 'not found' }, @{ Case = 'failing' }
        ) {
            Use-Ad -Member @()
            Use-UsersGroup -Case $Case

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'as CONTOSO\\\\reader, found no member of' -and
                $SkippedCustomReason -match 'S-1-5-32-545'
            }
        }

        It 'does not read Users when the group shows a member' {
            Use-Ad
            Use-UsersGroup -Case 'failing'

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -like '*\21\02\00\00))' }
        }

        It 'does not take a group of another domain for a default member' {
            $other = @(Get-DefaultMember -Without 512) +
            @(Get-MemberFixture 'S-1-5-21-9-9-9-512' -Dn 'CN=DA,CN=Users,DC=contoso,DC=com')
            Use-Ad -Member $other

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $false
        }

        It 'passes in a child domain with the two groups of the forest root, <Name>' -ForEach @(
            @{ Name = 'known by the trust'; Set = @{} }
            @{ Name = 'known by the cross-reference, deeper in the forest'; Set = @{ Trust = @() } }
        ) {
            Use-ChildAd -Set $Set

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'not checked' }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Trusts' }
        }

        It 'fails in a child domain when Enterprise Admins of the root is <Name>' -ForEach @(
            @{ Name = 'missing'; Sid = @{ 518 = 'S-1-5-21-7-8-9-518' } }
            @{ Name = 'replaced by that of another domain'; Sid = @{
                    518 = 'S-1-5-21-7-8-9-518'; 519 = 'S-1-5-21-4-5-6-519' } }
        ) {
            Use-ChildAd -Sid $Sid

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\') -match
                '(?s)missing 1 default.*\| Enterprise Admins \| S-1-5-21-7-8-9-519 \|'
            }
        }

        It 'is skipped in a child domain when <Name>' -ForEach @(
            @{ Name = 'the SID of a member of the root did not come back'; Unread = $true
                Like = 'members of other domains.*1 .*not read' }
            @{ Name = 'the search for these SIDs fails'; Down = $true; Like = 'Down' }
            @{ Name = 'the SID of the root is not known'; NoRoot = $true
                Like = 'forest root domain.*not found among the trusts' }
        ) {
            $sid = @{ 518 = 'S-1-5-21-7-8-9-518'; 519 = 'S-1-5-21-7-8-9-519' }
            if ($Unread) { $sid[519] = '' }
            Use-ChildAd -Sid $sid -Set $(if ($NoRoot) { @{ Trust = @() } } else { @{} })
            if ($Down) {
                Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                    $Attribute -eq 'member' } -MockWith { throw 'Down.' }
            }
            if ($NoRoot) {
                Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                    $Attribute -eq 'nCName' } -MockWith { }
            }

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match $Like }
        }

        It 'fails in a child domain for a missing group of the domain although <Name>' -ForEach @(
            @{ Name = 'the members of the root have no SID'; Set = @{}
                Sid = @{ 518 = ''; 519 = '' }; Like = 'at least 1;' }
            @{ Name = 'the root is not known'; Set = @{ Trust = @() }; Sid = @{}
                Like = 'not found among the trusts' }
        ) {
            Use-ChildAd -Sid $Sid -Set $Set -Member @(Get-DefaultMember -Without 512, 518, 519)
            if ($Set.Count) {
                Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                    $Attribute -eq 'nCName' } -MockWith { }
            }

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| Domain Admins \|' -and $Result -match $Like }
        }

        It 'does not read the SIDs of members of other domains in the forest root' {
            Use-Ad -Member (@(Get-DefaultMember) +
                @(Get-MemberFixture -Dn 'CN=x,DC=other,DC=com' -Unread))
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -MockWith { throw 'Not needed.' }

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $true
        }

        It 'fails when more default members are missing than members could not be read' {
            Use-Ad -Member (@(Get-DefaultMember -Without 512, 517) +
                @(Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'is missing default members, at least 1;' -and
                $Result -match 'listed may include members whose SID could not be read' -and
                $Result -match 'could not be read were not assessed: 1 '
            }
        }

        It 'gives the exact number of missing members when every member was read' {
            Use-Ad -Member @(Get-DefaultMember -Without 512, 517)

            $null = Test-MtAnssiAdRodcDeniedGroupMember

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'is missing 2 default members\.' -and $Result -notmatch 'at least'
            }
        }

        It 'searches the group by the domain SID followed by 572' {
            Use-Ad

            $null = Test-MtAnssiAdRodcDeniedGroupMember

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq ('(&(objectClass=group)(objectSid=\01\05\00\00\00\00\00\05\15\00' +
                    '\00\00\01\00\00\00\02\00\00\00\03\00\00\00\3c\02\00\00))')
            }
        }
    }

    Context 'result text' {
        It 'says the group holds its default members and names the identity that read it' {
            Use-Ad

            $null = Test-MtAnssiAdRodcDeniedGroupMember

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'holds all the default members' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader' -and
                $Result -notmatch 'not checked'
            }
        }

        It 'names each missing member with its SID' {
            Use-Ad -Member @(Get-DefaultMember -Without 512, 502)

            $null = Test-MtAnssiAdRodcDeniedGroupMember

            Should -Invoke @detail -ParameterFilter {
                $plain = $Result -replace '\\', ''
                $plain -match 'missing 2 default members' -and
                $plain -match '\| Domain Admins \| S-1-5-21-1-2-3-512 \|' -and
                $plain -match '\| krbtgt \| S-1-5-21-1-2-3-502 \|'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when a default member is missing but a member could not be read' {
            Use-Ad -Member (@(Get-DefaultMember -Without 512) +
                @(Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Domain Admins' -and
                $SkippedCustomReason -match 'could not be read were not assessed: 1 '
            }
        }

        It 'is skipped when default members are missing from a list known to be incomplete' {
            Use-Ad -Member (@(Get-DefaultMember -Without 512, 517, 502) +
                @(Get-MemberFixture 'S-1-5-21-1-2-3-502' -Dn 'CN=K,DC=contoso,DC=com' -Unlisted))

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'not found among the members read: Domain Admins' -and
                $SkippedCustomReason -match 'found only by their memberOf attribute: 1\.' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'passes on an incomplete list that holds every default member' {
            Use-Ad -Member (@(Get-DefaultMember -Without 502) +
                @(Get-MemberFixture 'S-1-5-21-1-2-3-502' -Dn 'CN=K,DC=contoso,DC=com' -Unlisted))

            Test-MtAnssiAdRodcDeniedGroupMember | Should -Be $true
        }

        It 'is skipped when the root of the forest was not read' {
            Use-Ad -Root ''

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'forest root'
            }
        }

        It 'is skipped when the domain was not read' {
            Use-Ad
            $state = [PSCustomObject]@{ Domain = $null; ProtocolEvidence = $script:evidence }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Domain'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the SID of the domain is not a domain SID' {
            Use-Ad -DomainSid 'S-1-5-32'

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'SID of the domain'
            }
        }

        It 'is skipped when no group has the SID' {
            Use-Ad -NoGroup

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'RID 572'
            }
        }

        It 'is skipped with the error when the pack cannot read the members' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(memberOf=*'
            } -MockWith { throw 'The LDAP server is unavailable.' }

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'The LDAP server is unavailable'
            }
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdRodcDeniedGroupMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
