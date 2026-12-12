BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Confirm-Group {
        $state = [PSCustomObject]@{
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
            }
        }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Confirm-MtAnssiAdEmptyGroup -State $State -Name 'the Test Group (S-1-5-32-554)'
        }
    }
}

Describe 'Confirm-MtAnssiAdEmptyGroup' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    It 'accepts the group as empty when the built-in Users group shows members' {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith {
            [PSCustomObject]@{ Member = @('a', 'b') }
        }

        $result = Confirm-Group

        $result.Reason | Should -BeNullOrEmpty
        $result.Note | Should -BeExactly ('The group shows no member. It was accepted as empty ' +
            'because the built-in Users group (S-1-5-32-545) lists its members to the same ' +
            'identity: 2. A read restriction on this group alone would not be noticed. ')
        Should -Invoke Get-MtAnssiAdGroupMember -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $Sid -eq 'S-1-5-32-545' -and $Evidence.ResolvedServer -eq 'dc1.contoso.com'
        }
    }

    It 'gives a reason, naming the identity, when Users <Name>' -ForEach @(
        @{ Name = 'shows no member'; Like = '*that group shows none either.*'
            Answer = { [PSCustomObject]@{ Member = @() } } }
        @{ Name = 'shows members only through memberOf'
            Like = '*member attribute of that group is hidden*found only by their memberOf*: 2.*'
            Answer = { [PSCustomObject]@{ Member = @('a', 'b'); HiddenCount = 2 } } }
        @{ Name = 'lists only some of its members'
            Like = '*member attribute of that group is hidden*found only by their memberOf*: 1.*'
            Answer = { [PSCustomObject]@{ Member = @('a', 'b'); HiddenCount = 1 } } }
        @{ Name = 'is not found'; Like = '*that group was not found.*'; Answer = { $null } }
        @{ Name = 'cannot be read'; Like = '*of that group were not assessed: *Server down.*'
            Answer = { throw 'Server down.' } }
    ) {
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith $Answer

        $result = Confirm-Group

        $result.Note | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike $Like
        $result.Reason | Should -BeLike ('The pack, reading as CONTOSO\\reader, found no member ' +
            'of the Test Group (S-1-5-32-554).*the built-in Users group (S-1-5-32-545)*')
    }

    It 'adds the note about the credential Maester was given to the reason' {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }
        Mock Get-MtAnssiAdGroupMember -ModuleName Maester -MockWith { $null }

        (Confirm-Group).Reason | Should -BeLike '*cannot use it*'
    }
}
