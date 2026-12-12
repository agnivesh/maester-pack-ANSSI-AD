BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:groupDn = 'CN=Pre-Windows 2000 Compatible Access,CN=Builtin,DC=contoso,DC=com'
    $script:fspDn = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
    $script:userDn = 'CN=Doe\, John (Ops),OU=Staff,DC=contoso,DC=com'
    $script:otherDomainDn = 'CN=Bob,CN=Users,DC=child,DC=contoso,DC=com'

    function Get-SidByte {
        param([string] $Sid)
        $hex = InModuleScope Maester -Parameters @{ Sid = $Sid } {
            param($Sid)
            ConvertTo-MtAnssiAdSidFilter -Sid $Sid
        }
        , [byte[]]@(($hex -split '\\' | Where-Object { $_ }) |
                ForEach-Object { [Convert]::ToByte($_, 16) })
    }

    function Get-Row {
        param([string] $Dn, [hashtable] $Attribute)
        [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = $Attribute }
    }

    # The group search answers with the group; the memberOf search with the members it finds.
    function Use-Directory {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Group',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Member',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([AllowNull()] [object[]] $Group, [AllowNull()] [object[]] $Member = @())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(&(objectClass=group)(objectSid=*'
        } -MockWith ({ $Group }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=*'
        } -MockWith ({ $Member }.GetNewClosure())
    }

    function Get-GroupMember {
        param([string] $Sid = 'S-1-5-32-554')
        InModuleScope Maester -Parameters @{ Sid = $Sid; Evidence = $script:evidence } {
            param($Sid, $Evidence)
            Get-MtAnssiAdGroupMember -Evidence $Evidence -Sid $Sid
        }
    }
}

Describe 'Get-MtAnssiAdGroupMember' {
    It 'finds the group by its SID and reads the SID of each member' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:fspDn, $script:userDn) }) -Member @(
            Get-Row -Dn $script:fspDn -Attribute @{ objectSid = @(, (Get-SidByte 'S-1-5-11')) }
            Get-Row -Dn $script:userDn -Attribute @{
                objectSid = @(, (Get-SidByte 'S-1-5-21-1-2-3-1105')) }
        )

        $result = Get-GroupMember

        $result.DistinguishedName | Should -BeExactly $script:groupDn
        @($result.Member).Count | Should -Be 2
        $result.Member[0].Sid | Should -BeExactly 'S-1-5-11'
        $result.Member[1].Sid | Should -BeExactly 'S-1-5-21-1-2-3-1105'
        $result.Member[1].DistinguishedName | Should -BeExactly $script:userDn
        @($result.Member.IsInDomain) | Should -Be @($true, $true)
        $result.HiddenCount | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq ('(&(objectClass=group)(objectSid=\01\02\00\00\00\00\00\05\20\00\00\00' +
                '\2a\02\00\00))') -and $Attribute -contains 'member' -and
            $BinaryAttribute -contains 'objectSid'
        }
    }

    It 'escapes the group name in the memberOf filter' {
        $dn = 'CN=Ops (EU)*,CN=Users,DC=contoso,DC=com'
        Use-Directory -Group @(Get-Row -Dn $dn -Attribute @{ member = @($script:fspDn) })

        $null = Get-GroupMember -Sid 'S-1-5-21-1-2-3-571'

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(memberOf=CN=Ops \28EU\29\2a,CN=Users,DC=contoso,DC=com)' -and
            $BinaryAttribute -contains 'objectSid' -and $null -eq $SearchBase
        }
    }

    It 'matches the members to their DN without regard to case' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:fspDn) }) -Member @(
            Get-Row -Dn $script:fspDn.ToUpperInvariant() -Attribute @{
                objectSid = @(, (Get-SidByte 'S-1-5-11')) }
        )

        (Get-GroupMember).Member[0].Sid | Should -BeExactly 'S-1-5-11'
    }

    It 'keeps a member the memberOf search did not return, without a SID' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:otherDomainDn, $script:userDn) })

        $result = Get-GroupMember

        @($result.Member).Count | Should -Be 2
        $result.Member[0].Sid | Should -BeNullOrEmpty
        $result.Member[0].IsInDomain | Should -Be $false
        $result.Member[1].Sid | Should -BeNullOrEmpty
        $result.Member[1].IsInDomain | Should -Be $true
    }

    It 'gives no SID for a member whose objectSid is <Name>' -ForEach @(
        @{ Name = 'missing'; Attribute = @{} }
        @{ Name = 'not a SID'; Attribute = @{ objectSid = @(, [byte[]]@(9, 9)) } }
    ) {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:fspDn) }) -Member @(
            Get-Row -Dn $script:fspDn -Attribute $Attribute)

        (Get-GroupMember).Member[0].Sid | Should -BeNullOrEmpty
    }

    It 'counts in its verbose message only the members read with a SID' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:fspDn, $script:userDn) }) -Member @(
            Get-Row -Dn $script:fspDn -Attribute @{ objectSid = @(, (Get-SidByte 'S-1-5-11')) }
            Get-Row -Dn $script:userDn -Attribute @{ objectSid = @(, [byte[]](9, 9)) }
        )

        $verbose = InModuleScope Maester -Parameters @{ Evidence = $script:evidence } {
            param($Evidence)
            Get-MtAnssiAdGroupMember -Evidence $Evidence -Sid 'S-1-5-32-554' -Verbose 4>&1 |
                Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }
        }

        @($verbose.Message) -match 'has 2 members, 1 read with a SID' | Should -Not -BeNullOrEmpty
    }

    It 'returns an empty member list when neither the group nor the memberOf search finds one' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{})

        $result = Get-GroupMember

        $result.DistinguishedName | Should -BeExactly $script:groupDn
        @($result.Member).Count | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -like '(memberOf=*'
        }
    }

    # Active Directory returns an attribute the reader cannot read as if it did not exist
    # (MS-ADTS 3.1.1.4.3): a group whose member attribute is hidden looks empty.
    It 'finds the members of a group returned without its member attribute' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{}) -Member @(
            Get-Row -Dn $script:userDn -Attribute @{
                objectSid = @(, (Get-SidByte 'S-1-5-21-1-2-3-1105')) }
        )

        $result = Get-GroupMember

        @($result.Member).Count | Should -Be 1
        $result.Member[0].DistinguishedName | Should -BeExactly $script:userDn
        $result.Member[0].Sid | Should -BeExactly 'S-1-5-21-1-2-3-1105'
        $result.Member[0].IsInDomain | Should -Be $true
    }

    It 'adds the members found only by the memberOf search to those the group lists' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:otherDomainDn, $script:fspDn) }) -Member @(
            Get-Row -Dn $script:fspDn.ToUpperInvariant() -Attribute @{
                objectSid = @(, (Get-SidByte 'S-1-5-11')) }
            Get-Row -Dn $script:userDn -Attribute @{
                objectSid = @(, (Get-SidByte 'S-1-5-21-1-2-3-1105')) }
        )

        $result = Get-GroupMember

        @($result.Member.DistinguishedName) |
            Should -Be @($script:otherDomainDn, $script:fspDn, $script:userDn)
        @($result.Member.Sid) | Should -Be @($null, 'S-1-5-11', 'S-1-5-21-1-2-3-1105')
        $result.HiddenCount | Should -Be 1
    }

    It 'throws when the memberOf search fails for a group returned without members' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{})
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=*'
        } -MockWith { throw 'Size limit exceeded.' }

        { Get-GroupMember } | Should -Throw 'Size limit exceeded.'
    }

    It 'returns null when no group has the SID' {
        Use-Directory -Group @()

        Get-GroupMember | Should -BeNullOrEmpty
    }

    It 'throws when the group search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            throw 'The LDAP server is unavailable.'
        }

        { Get-GroupMember } | Should -Throw 'The LDAP server is unavailable.'
    }

    It 'throws when the memberOf search fails' {
        Use-Directory -Group @(Get-Row -Dn $script:groupDn -Attribute @{
                member = @($script:fspDn) })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=*'
        } -MockWith { throw 'Size limit exceeded.' }

        { Get-GroupMember } | Should -Throw 'Size limit exceeded.'
    }
}
