BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:domainSid = 'S-1-5-21-1-2-3'
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    function Get-Dn {
        param([string] $Name)
        "CN=$Name,CN=Users,DC=contoso,DC=com"
    }

    function Get-Object {
        param([string] $Name, [string] $Rid, [object] $PrimaryGroupId = $null)
        $sid = if ($Rid -like 'S-*') { $Rid } else { "$script:domainSid-$Rid" }
        [PSCustomObject]@{
            DistinguishedName = Get-Dn $Name
            Name              = $Name
            SamAccountName    = $Name
            Enabled           = $true
            Sid               = [PSCustomObject]@{ Value = $sid }
            PrimaryGroupId    = $PrimaryGroupId
        }
    }

    function Get-BaseGroup {
        @(
            Get-Object -Name 'Administrators' -Rid 'S-1-5-32-544'
            Get-Object -Name 'Domain Admins' -Rid '512'
            Get-Object -Name 'Account Operators' -Rid 'S-1-5-32-548'
            Get-Object -Name 'Server Operators' -Rid 'S-1-5-32-549'
            Get-Object -Name 'Print Operators' -Rid 'S-1-5-32-550'
            Get-Object -Name 'Backup Operators' -Rid 'S-1-5-32-551'
            Get-Object -Name 'Domain Controllers' -Rid '516'
            Get-Object -Name 'Schema Admins' -Rid '518'
            Get-Object -Name 'Enterprise Admins' -Rid '519'
        )
    }

    # Mocks Maester's state and the pack's reads. Member maps group names to member names.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'PrimaryGroup',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [object[]] $User = @(Get-Object -Name 'alice' -Rid '1100'),
            [object[]] $Computer = @(Get-Object -Name 'PC1' -Rid '1200' -PrimaryGroupId 515),
            [AllowNull()] [object[]] $Group = @(Get-BaseGroup),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [hashtable] $PrimaryGroup = @{ alice = 513 },
            [AllowNull()] [object] $DomainSid = [PSCustomObject]@{ Value = $script:domainSid },
            [AllowNull()] [string] $Forest = 'contoso.com'
        )
        # A group named in Member with the value $null is returned without its member attribute.
        $rows = foreach ($item in $Group) {
            $attribute = @{}
            if (-not ($Member.ContainsKey($item.Name) -and $null -eq $Member[$item.Name])) {
                $attribute['member'] = @(foreach ($name in $Member[$item.Name]) {
                        if ($name -like 'CN=*') { $name } else { Get-Dn $name } })
            }
            [PSCustomObject]@{ DistinguishedName = $item.DistinguishedName; Attribute = $attribute }
        }
        $userRows = foreach ($name in $PrimaryGroup.Keys) {
            [PSCustomObject]@{
                DistinguishedName = Get-Dn $name; Name = $name; UserAccountControl = 512
                PrimaryGroupId = $PrimaryGroup[$name]
            }
        }
        $script:state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{
                DomainSID = $DomainSid; DnsRoot = 'contoso.com'; Forest = $Forest }
            Users            = $User
            Computers        = $Computer
            Groups           = $Group
            Configuration    = [PSCustomObject]@{ DsHeuristics = '000' }
            ProtocolEvidence = $script:evidence
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())
        Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith ({ $userRows }.GetNewClosure())
    }

    function Get-Privileged {
        InModuleScope Maester -Parameters @{ State = $script:state } {
            param($State)
            Get-MtAnssiAdPrivilegedAccount -State $State
        }
    }

    function Format-Note {
        param([object] $Privileged)
        InModuleScope Maester -Parameters @{ Privileged = $Privileged } {
            param($Privileged)
            Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
        }
    }

    function Get-Name {
        param([object] $Privileged)
        @($Privileged.Account | ForEach-Object { $_.Item.Name })
    }
}

Describe 'Get-MtAnssiAdPrivilegedAccount' {
    BeforeEach {
        InModuleScope Maester {
            $script:MtAnssiAdMemberCache = $null
            $script:MtAnssiAdPrivilegedCache = $null
            $script:MtAnssiAdPermissionCache = $null
        }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'the privileged groups of ANSSI' {
        It 'finds a member of <Name> (<Rid>)' -ForEach @(
            @{ Name = 'Administrators'; Rid = 'S-1-5-32-544' }
            @{ Name = 'Account Operators'; Rid = 'S-1-5-32-548' }
            @{ Name = 'Server Operators'; Rid = 'S-1-5-32-549' }
            @{ Name = 'Print Operators'; Rid = 'S-1-5-32-550' }
            @{ Name = 'Backup Operators'; Rid = 'S-1-5-32-551' }
            @{ Name = 'Domain Admins'; Rid = '512' }
            @{ Name = 'Domain Controllers'; Rid = '516' }
            @{ Name = 'Schema Admins'; Rid = '518' }
            @{ Name = 'Enterprise Admins'; Rid = '519' }
            @{ Name = 'Key Admins'; Rid = '526' }
            @{ Name = 'Enterprise Key Admins'; Rid = '527' }
        ) {
            $groups = @(Get-BaseGroup) + @(Get-Object -Name "X $Name" -Rid $Rid)
            Use-Ad -Group $groups -Member @{ "X $Name" = @('alice') }

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Be @('alice')
            $privileged.Account[0].Group | Should -Contain "X $Name"
        }

        It 'does not treat <Name> (<Rid>) as privileged' -ForEach @(
            @{ Name = 'Replicator'; Rid = 'S-1-5-32-552' }
            @{ Name = 'Read-only Domain Controllers'; Rid = '521' }
            @{ Name = 'Domain Users'; Rid = '513' }
            @{ Name = 'Protected Users'; Rid = '525' }
            @{ Name = 'Remote Desktop Users'; Rid = 'S-1-5-32-555' }
        ) {
            $groups = @(Get-BaseGroup) + @(Get-Object -Name $Name -Rid $Rid)
            Use-Ad -Group $groups -Member @{ $Name = @('alice') }

            (Get-Privileged).Account.Count | Should -Be 0
        }

        It 'finds a group by its SID, whatever its name' {
            $groups = @(
                Get-Object -Name 'Administrateurs' -Rid 'S-1-5-32-544'
                Get-Object -Name 'Admins du domaine' -Rid '512'
            )
            Use-Ad -Group $groups -Member @{ 'Admins du domaine' = @('alice') }

            (Get-Privileged).Account[0].Group | Should -Be @('Admins du domaine')
        }

        It 'finds a user privileged through the primary group the pack read' {
            Use-Ad -Member @{} -PrimaryGroup @{ alice = 512 }

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Be @('alice')
            $privileged.Account[0].Link | Should -Be @('PrimaryGroup')
        }

        It 'finds a domain controller through its primary group' {
            $groups = @(Get-BaseGroup) + @(Get-Object -Name 'Domain Controllers' -Rid '516')
            Use-Ad -Group $groups -Member @{} `
                -Computer @(Get-Object -Name 'DC1' -Rid '1000' -PrimaryGroupId 516)

            (Get-Privileged).Account[0].Kind | Should -Be 'Computer'
        }
    }

    Context 'complete or not' {
        It 'is complete when every member was resolved and every primary group read' {
            Use-Ad

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeTrue
            Format-Note $privileged | Should -Be ''
        }

        It 'is not complete with a member outside the collected domain, and says so' {
            $other = 'CN=Enterprise Admins,CN=Users,DC=root,DC=com'
            Use-Ad -Member @{ 'Domain Admins' = @('alice'); Administrators = @($other) }

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            $privileged.Unresolved.Count | Should -Be 1
            Format-Note $privileged | Should -Match '1 members of the privileged groups'
            Format-Note $privileged | Should -Match 'CN=Enterprise Admins,CN=Users,DC=root,DC=com'
        }

        It 'is not complete when the primary group of a user was not read' {
            Use-Ad -PrimaryGroup @{ alice = $null }

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            $privileged.UnknownPrimaryGroup | Should -Be 1
            Format-Note $privileged | Should -Match '1 users or computers'
        }

        It 'is not complete when <Name> is returned without its members' -ForEach @(
            @{ Name = 'Administrators' }, @{ Name = 'Domain Admins' }
        ) {
            $member = @{ 'Domain Admins' = @('alice'); Administrators = @('Domain Admins') }
            $member[$Name] = $null
            Use-Ad -Member $member

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            Format-Note $privileged | Should -Match ([regex]::Escape("CN=$Name,CN=Users"))
        }

        It 'is complete when an operator group is returned without its members' {
            Use-Ad -Member @{ 'Domain Admins' = @('alice'); 'Account Operators' = $null }

            (Get-Privileged).Complete | Should -BeTrue
        }

        It 'takes <Name> without members as empty, and states the limit' -ForEach @(
            @{ Name = 'Schema Admins' }, @{ Name = 'Enterprise Admins' }
        ) {
            Use-Ad -Member @{ 'Domain Admins' = @('alice'); $Name = $null }

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeTrue
            $privileged.ReadNote | Should -Match "$Name returned no member and was taken as empty"
            $privileged.ReadNote | Should -Match 'would go unnoticed'
        }

        It 'says nothing about empty forest groups when they show members' {
            Use-Ad

            (Get-Privileged).ReadNote | Should -Not -Match 'taken as empty'
        }

        It 'does not take Schema Admins as empty when Domain Admins shows no member' {
            Use-Ad -Member @{
                Administrators = @('alice'); 'Domain Admins' = $null; 'Schema Admins' = $null }

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            $privileged.ReadNote | Should -Not -Match 'taken as empty'
        }

        It 'is not complete when <Sid>, which the domain always holds, is missing' -ForEach @(
            @{ Sid = 'S-1-5-32-548' }, @{ Sid = 'S-1-5-32-549' }, @{ Sid = 'S-1-5-32-550' }
            @{ Sid = 'S-1-5-32-551' }, @{ Sid = 'S-1-5-21-1-2-3-516' }
            @{ Sid = 'S-1-5-21-1-2-3-518' }, @{ Sid = 'S-1-5-21-1-2-3-519' }
        ) {
            Use-Ad -Group @(Get-BaseGroup | Where-Object { $_.Sid.Value -ne $Sid })

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Be @('alice')
            $privileged.Complete | Should -BeFalse
            Format-Note $privileged | Should -Match ([regex]::Escape($Sid))
        }

        It 'is <Expected> without Schema and Enterprise Admins when the forest is <Forest>' `
            -ForEach @(
            @{ Forest = 'root.com'; Expected = 'complete'; Complete = $true }
            @{ Forest = ''; Expected = 'not complete'; Complete = $false }
        ) {
            Use-Ad -Forest $Forest -Group @(
                Get-BaseGroup | Where-Object { $_.Sid.Value -notmatch '-51[89]$' })

            (Get-Privileged).Complete | Should -Be $Complete
        }

        It 'is <Expected> when only the pack sees a user of group <Id>' -ForEach @(
            @{ Expected = 'not complete'; Id = 512; Complete = $false }
            @{ Expected = 'complete'; Id = 513; Complete = $true }
        ) {
            Use-Ad -PrimaryGroup @{ alice = 513; ghost = $Id }

            $privileged = Get-Privileged

            $privileged.Complete | Should -Be $Complete
            (Format-Note $privileged) -match 'CN=ghost' | Should -Be (-not $Complete)
        }

        It 'counts once a user only the pack sees whose primary group was not read' {
            Use-Ad -PrimaryGroup @{ alice = 513; ghost = $null }

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            $privileged.UnknownPrimaryGroup | Should -Be 1
            $privileged.Unresolved.Count | Should -Be 0
            Format-Note $privileged | Should -Match '1 users or computers have a primary group'
        }

        It 'reports once a user only the pack sees, member of a group, primary group <Label>' `
            -ForEach @(
            @{ Label = 'not read'; Id = $null }, @{ Label = 'privileged'; Id = 512 }
        ) {
            Use-Ad -PrimaryGroup @{ alice = 513; ghost = $Id } -Member @{
                'Domain Admins' = @('alice'); Administrators = @('ghost') }

            $privileged = Get-Privileged

            $privileged.Unresolved.Count | Should -Be 1
            $privileged.UnknownPrimaryGroup | Should -Be 0
        }

        It 'is not complete when the SID of a group was not read' {
            $group = Get-Object -Name 'Mystery' -Rid '1300'
            $group.Sid = $null
            Use-Ad -Group (@(Get-BaseGroup) + $group)

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            Format-Note $privileged | Should -Match '1 groups were returned without their SID'
        }

        It 'is not complete when no privileged user account is found' {
            Use-Ad -Member @{}

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeFalse
            Format-Note $privileged | Should -Match 'no privileged user account was found'
        }

        It 'escapes the names in the note' {
            Use-Ad -Member @{ Administrators = @('CN=x_y*,DC=other,DC=com') }

            Format-Note (Get-Privileged) | Should -Match 'CN=x\\_y\\\*,DC=other,DC=com'
        }
    }

    Context 'what was read and by whom' {
        It 'names the identity that read the members' {
            Use-Ad

            (Get-Privileged).ReadNote | Should -Match 'read by the pack as CONTOSO\\\\scanner'
        }

        It 'returns no reason when it could list the accounts' {
            Use-Ad

            (Get-Privileged).Reason | Should -BeNullOrEmpty
        }
    }

    Context 'cannot list the privileged accounts' {
        It 'gives a reason when <Label>' -ForEach @(
            @{ Label = 'the groups were not returned'; Kind = 'NoGroups'; Text = 'Groups' }
            @{ Label = 'the domain SID was not read'; Kind = 'NoSid'; Text = 'SID of the domain' }
            @{ Label = 'there is no Administrators group'; Kind = 'NoAdm'; Text = 'S-1-5-32-544' }
            @{ Label = 'there is no Domain Admins group'; Kind = 'NoDa'; Text = '1-2-3-512' }
        ) {
            switch ($Kind) {
                'NoGroups' { Use-Ad -Group $null }
                'NoSid' { Use-Ad -DomainSid $null }
                'NoAdm' { Use-Ad -Group @(Get-Object -Name 'Domain Admins' -Rid '512') }
                'NoDa' { Use-Ad -Group @(Get-Object -Name 'Administrators' -Rid 'S-1-5-32-544') }
            }

            $privileged = Get-Privileged

            $privileged.Reason | Should -Match ([regex]::Escape($Text))
            $privileged.Account.Count | Should -Be 0
        }

        It 'gives the error and the identity when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Busy.' }

            (Get-Privileged).Reason | Should -Match 'CONTOSO\\\\scanner.*Busy\.'
        }

        It 'gives a reason when Maester returned no state' {
            $script:state = $null

            (Get-Privileged).Reason | Should -Match 'not returned'
        }
    }

    Context 'cache for one run' {
        It 'reads once for the same connection evidence' {
            Use-Ad

            $null = Get-Privileged
            # Clear only the older member-map cache: without the privileged cache the second
            # call would search again, so the count below isolates this cache.
            InModuleScope Maester { $script:MtAnssiAdMemberCache = $null }
            $null = Get-Privileged

            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 1 -Exactly
        }

        It 'reads again for another evidence object, even with the same values' {
            Use-Ad
            $null = Get-Privileged
            $script:state.ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer       = 'dc1.contoso.com'
                TlsMode              = 'Ldaps'
                SkipCertificateCheck = $false
                DefaultNamingContext = 'DC=contoso,DC=com'
            }

            $null = Get-Privileged

            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 2 -Exactly
        }

        It 'does not keep a result with a reason: the next call reads again' {
            Use-Ad -User @()

            $null = Get-Privileged
            Use-Ad

            (Get-Privileged).Account.Count | Should -Be 1
            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 1 -Exactly
        }

        It 'does not cache without an evidence object' {
            Use-Ad
            $script:state.ProtocolEvidence = $null

            $null = Get-Privileged
            $null = Get-Privileged

            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 2 -Exactly
        }

        It 'copies index entries once, so filling a SID on a copy leaves the kept result consistent' {
            $entry = [PSCustomObject]@{
                Kind = 'Group'; Sid = ''; PrimaryGroupId = $null
                Item = [PSCustomObject]@{ DistinguishedName = 'CN=G,DC=x' }
            }
            $privileged = [PSCustomObject]@{
                Account = @(); MemberMap = @{}; PrimaryGroup = @{}; HiddenCount = @{}
                NoMember = $null; Group = @(); Gap = @(); Unresolved = @(); KeyAdmin = @()
                Index = @{
                    ByDn = @{ 'CN=G,DC=x' = $entry }; BySid = @{}
                    ByPrimaryGroup = @{
                        'S-1-5-21-1-2-3-513' = [System.Collections.Generic.List[object]]::new(@($entry))
                    }
                    UnknownPrimaryGroup = [System.Collections.Generic.List[object]]::new()
                    NoSidGroup = [System.Collections.Generic.List[object]]::new(@($entry))
                }
            }
            $copyOf = {
                InModuleScope Maester -Parameters @{ Privileged = $privileged } {
                    param($Privileged)
                    Copy-MtAnssiAdPrivilegedAccount -Privileged $Privileged
                }
            }
            $first = & $copyOf
            $first.Index.ByDn['CN=G,DC=x'].Sid = 'S-1-5-21-1-2-3-1600'
            $first.Index.BySid['S-1-5-21-1-2-3-1600'] = $first.Index.ByDn['CN=G,DC=x']

            $second = & $copyOf
            $second.Index.ByDn['CN=G,DC=x'].Sid | Should -BeExactly ''
            $second.Index.BySid.ContainsKey('S-1-5-21-1-2-3-1600') | Should -BeFalse
            $second.Index.NoSidGroup.Count | Should -Be 1
            [object]::ReferenceEquals($second.Index.ByDn['CN=G,DC=x'],
                $second.Index.NoSidGroup[0]) | Should -BeTrue
            $entry.Sid | Should -BeExactly ''
            $second.Index.ByPrimaryGroup['S-1-5-21-1-2-3-513'].GetType() |
                Should -Be ([System.Collections.Generic.List[object]])
            $second.Index.ByPrimaryGroup['S-1-5-21-1-2-3-513'].Add($second.Index.ByDn['CN=G,DC=x'])
            @($second.Index.ByPrimaryGroup['S-1-5-21-1-2-3-513']).Count | Should -Be 2
        }

        It 'keeps the cached result when a caller changes the copy it got' {
            Use-Ad
            $first = Get-Privileged
            $first.Complete = $false
            $first.Gap = @('changed')
            $first.Account = @()
            $first.MemberMap.Clear()
            $first.Index.ByDn['CN=added,CN=Users,DC=contoso,DC=com'] = @{}

            $second = Get-Privileged

            [object]::ReferenceEquals($first, $second) | Should -BeFalse
            $second.Complete | Should -BeTrue
            $second.Gap.Count | Should -Be 0
            $second.Account.Count | Should -Be 1
            $second.MemberMap.ContainsKey('CN=Domain Admins,CN=Users,DC=contoso,DC=com') |
                Should -BeTrue
            $second.Index.ByDn.ContainsKey('CN=added,CN=Users,DC=contoso,DC=com') |
                Should -BeFalse
        }

        It 'copies blank-DN entries without caching and passes null through' {
            $blankEntry = [pscustomobject]@{
                Item = [pscustomobject]@{ DistinguishedName = '' }
                Sid  = 'S-1-5-21-1-2-3-1601'
            }
            $result = InModuleScope Maester -Parameters @{ Entry = $blankEntry } {
                param($Entry)
                $cache = @{}
                $nullCopy = Get-MtAnssiAdIndexEntryCopy -Entry $null -Cache $cache
                $firstCopy = Get-MtAnssiAdIndexEntryCopy -Entry $Entry -Cache $cache
                $secondCopy = Get-MtAnssiAdIndexEntryCopy -Entry $Entry -Cache $cache
                [pscustomobject]@{
                    NullCopy   = $nullCopy
                    FirstCopy  = $firstCopy
                    SecondCopy = $secondCopy
                    CacheCount = $cache.Count
                }
            }

            $result.NullCopy | Should -BeNullOrEmpty
            $result.CacheCount | Should -Be 0
            $result.FirstCopy | Should -Not -BeNullOrEmpty
            $result.FirstCopy.Sid | Should -BeExactly 'S-1-5-21-1-2-3-1601'
            [object]::ReferenceEquals($result.FirstCopy, $blankEntry) | Should -BeFalse
            [object]::ReferenceEquals($result.FirstCopy, $result.SecondCopy) | Should -BeFalse
            [object]::ReferenceEquals($result.FirstCopy.Item, $blankEntry.Item) | Should -BeTrue
        }
    }
}

