BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:state = [PSCustomObject]@{
        ProtocolEvidence = [PSCustomObject]@{
            ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
        }
    }

    function Invoke-Read {
        param([scriptblock] $Read)
        InModuleScope Maester -Parameters @{ State = $script:state; Read = $Read } {
            param($State, $Read)
            Invoke-MtAnssiAdDirectRead -State $State -Subject 'Group accounts' -Read $Read
        }
    }
}

Describe 'Invoke-MtAnssiAdDirectRead' {
    BeforeEach {
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\a_b' }
        Mock Get-MtSession -ModuleName Maester -MockWith {
            [PSCustomObject]@{ ADCredential = $null }
        }
    }

    It 'returns the rows of the read, without null rows, and gives it the connection details' {
        $result = Invoke-Read -Read {
            param($Evidence)
            [PSCustomObject]@{ Server = $Evidence.ResolvedServer }
            $null
        }

        @($result.Rows).Count | Should -Be 1
        $result.Rows[0].Server | Should -Be 'dc1.contoso.com'
        $result.Failure | Should -BeNullOrEmpty
    }

    It 'names the identity, the domain controller and the TLS mode, escaped for markdown' {
        $result = Invoke-Read -Read { @() }

        $result.Identity | Should -Be 'CONTOSO\a_b'
        $result.SafeIdentity | Should -Be 'CONTOSO\\a\_b'
        $result.Server | Should -Be 'dc1.contoso.com'
        $result.TlsMode | Should -Be 'Ldaps'
    }

    It 'returns an empty list when the read returns nothing' {
        $result = Invoke-Read -Read { @() }

        $null -eq $result.Rows | Should -BeFalse
        @($result.Rows).Count | Should -Be 0
    }

    It 'returns no rows and a failure on one line when the read throws' {
        $result = Invoke-Read -Read { throw "The LDAP server`n   is unavailable." }

        $result.Rows | Should -BeNullOrEmpty
        $null -eq $result.Rows | Should -BeTrue
        $result.Failure | Should -Be ('Group accounts were not assessed: the pack could not ' +
            'read them as CONTOSO\\a\_b. The LDAP server is unavailable.')
    }

    It 'cuts a long error to 300 characters' {
        $long = 'x' * 400
        $result = Invoke-Read -Read ({ throw $long }.GetNewClosure())

        $result.Failure | Should -Match ('x{300}\.\.\.$')
        $result.Failure | Should -Not -Match 'x{301}'
    }

    It 'says so when the error has no message' {
        $result = Invoke-Read -Read { throw ' ' }

        $result.Failure | Should -Match 'The error gave no message\.$'
    }

    It 'says nothing about a credential when Maester was given none' {
        (Invoke-Read -Read { @() }).CredentialNote | Should -Be ''
    }

    It 'says the pack cannot use the credential Maester was given' {
        Mock Get-MtSession -ModuleName Maester -MockWith {
            [PSCustomObject]@{ ADCredential = '<redacted>' }
        }

        (Invoke-Read -Read { @() }).CredentialNote | Should -Be (
            " Maester's own connection uses the credential it was given; the pack cannot use " +
            'it and reads as CONTOSO\\a\_b, whose read access can differ.')
    }
}
