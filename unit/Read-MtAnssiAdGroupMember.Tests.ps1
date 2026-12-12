BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:state = [PSCustomObject]@{
        ProtocolEvidence = [PSCustomObject]@{
            ResolvedServer       = 'dc1.contoso.com'
            TlsMode              = 'Ldaps'
            DefaultNamingContext = 'DC=contoso,DC=com'
        }
    }

    function Read-Group {
        param([AllowNull()] [object] $State = $script:state, [switch] $NeverEmpty)
        InModuleScope Maester -Parameters @{ State = $State; NeverEmpty = [bool]$NeverEmpty } {
            param($State, $NeverEmpty)
            Read-MtAnssiAdGroupMember -State $State -Sid 'S-1-5-21-1-2-3-571' `
                -Name 'the Allowed RODC Password Replication Group (RID 571)' `
                -NeverEmpty:$NeverEmpty
        }
    }
}

Describe 'Read-MtAnssiAdGroupMember' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    It 'returns the group and how it was read, with no reason' {
        $group = [PSCustomObject]@{ DistinguishedName = 'CN=G,DC=contoso,DC=com'; Member = @(
                [PSCustomObject]@{ DistinguishedName = 'CN=A'; Sid = 'S-1-5-7'; IsInDomain = $true }
                [PSCustomObject]@{ DistinguishedName = 'CN=B'; Sid = $null; IsInDomain = $false }
            )
        }
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { $group }

        $result = Read-Group

        $result.Reason | Should -BeNullOrEmpty
        $result.Group.DistinguishedName | Should -BeExactly 'CN=G,DC=contoso,DC=com'
        @($result.Unread).Count | Should -Be 0
        $result.IsIncomplete | Should -BeExactly $false
        $result.Note | Should -BeLike ('The group and its members were read by the pack as ' +
            'CONTOSO\\reader from dc1.contoso.com over Ldaps*')
        Should -Invoke Get-MtAnssiAdGroupMember -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $Sid -eq 'S-1-5-21-1-2-3-571' -and $Evidence.ResolvedServer -eq 'dc1.contoso.com'
        }
    }

    It 'counts the members of the domain whose SID was not read' {
        $group = [PSCustomObject]@{ DistinguishedName = 'CN=G,DC=contoso,DC=com'; Member = @(
                [PSCustomObject]@{ DistinguishedName = 'CN=A'; Sid = $null; IsInDomain = $true }
                [PSCustomObject]@{ DistinguishedName = 'CN=B'; Sid = $null; IsInDomain = $true }
                [PSCustomObject]@{ DistinguishedName = 'CN=C'; Sid = $null; IsInDomain = $false }
            )
        }
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { $group }

        $result = Read-Group

        @($result.Unread.DistinguishedName) | Should -Be @('CN=A', 'CN=B')
        $result.IsIncomplete | Should -BeExactly $true
        $result.Note | Should -BeLike ('Members held in the domain whose SID could not be read ' +
            'were not assessed: 2 (*). The group and its members were read*')
    }

    It 'marks a group that does not list every member as incomplete, and says so' {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = 'CN=G,DC=contoso,DC=com'; HiddenCount = 2
                Member            = @([PSCustomObject]@{
                        DistinguishedName = 'CN=A'; Sid = 'S-1-5-7'; IsInDomain = $true })
            }
        }

        $result = Read-Group

        $result.IsIncomplete | Should -BeExactly $true
        $result.Note | Should -BeLike ('The group does not list every member to the identity, so ' +
            'others may be missing. Members found only by their memberOf attribute: 2. The group ' +
            'and its members were read by the pack as CONTOSO\\reader*')
    }

    # An identity that cannot read the Membership property set sees every group as empty.
    It 'gives the reason, naming the identity, when a group never empty by default has none' {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=G,DC=contoso,DC=com'; Member = @() }
        }

        $result = Read-Group -NeverEmpty

        $result.Group | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike ('*reading as CONTOSO\\reader, found no member of the ' +
            'Allowed RODC Password Replication Group (RID 571)*Windows never leaves it empty*' +
            'read access to group membership*')
    }

    It 'returns a group that may be empty with no member and no reason' {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=G,DC=contoso,DC=com'; Member = @() }
        }

        $result = Read-Group

        $result.Reason | Should -BeNullOrEmpty
        @($result.Group.Member).Count | Should -Be 0
    }

    It 'gives the reason, naming the identity, when no group has the SID' {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { $null }

        $result = Read-Group

        $result.Group | Should -BeNullOrEmpty
        $result.Note | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike ('*reading as CONTOSO\\reader, found no group with the ' +
            'SID of the Allowed RODC Password Replication Group (RID 571)*read access*')
    }

    It 'gives the error, naming the identity, when the read fails' {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { throw 'Server down.' }

        $result = Read-Group

        $result.Group | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike ('The members of the Allowed RODC Password Replication ' +
            'Group (RID 571) were not assessed: *CONTOSO\\reader*Server down.*')
    }

    It 'adds the note about the credential Maester was given' {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { $null }

        (Read-Group).Reason | Should -BeLike '*cannot use it*'
    }

    It 'gives the reason without reading when Maester returned <Name>' -ForEach @(
        @{ Name = 'no state'; State = $null }
        @{ Name = 'no connection details'; State = [PSCustomObject]@{ ProtocolEvidence = $null } }
    ) {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { }

        $result = Read-Group -State $State

        $result.Reason | Should -BeLike '*ProtocolEvidence*'
        $result.Group | Should -BeNullOrEmpty
        Should -Invoke Get-MtAnssiAdGroupMember -ModuleName Maester -Times 0 -Exactly
    }
}
