BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:state = [PSCustomObject]@{
        Computers        = @()
        ProtocolEvidence = [PSCustomObject]@{
            ResolvedServer       = 'dc1.contoso.com'
            TlsMode              = 'StartTls'
            SkipCertificateCheck = $false
            DefaultNamingContext = 'DC=contoso,DC=com'
        }
    }
    $script:identity = InModuleScope Maester { Get-MtAnssiAdCurrentIdentity }
    $script:safeIdentity = Get-MtSafeMarkdown $script:identity

    function Get-UserRow {
        param([string] $Name = 'alice', [object] $Group = 513)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Users,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = 512
            PrimaryGroupId     = $Group
            Type               = 'User'
        }
    }

    function Use-User {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([AllowNull()] [object[]] $Row)
        Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }

    function Get-DirectUser {
        InModuleScope Maester -Parameters @{ State = $script:state } {
            param($State)
            Get-MtAnssiAdDirectUser -State $State
        }
    }
}

Describe 'Get-MtAnssiAdDirectUser' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
    }

    Context 'users read' {
        It 'returns the users read with the connection details of Maester' {
            Use-User -Row @((Get-UserRow), (Get-UserRow -Name 'bob'))

            $read = Get-DirectUser

            @($read.User).Count | Should -Be 2
            $read.User[1].Name | Should -Be 'bob'
            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Evidence.ResolvedServer -eq 'dc1.contoso.com' }
        }

        It 'names the identity, the domain controller and the TLS mode' {
            Use-User -Row @(Get-UserRow)

            $read = Get-DirectUser

            $read.Identity | Should -Be $identity
            $read.Note.StartsWith("The 1 user accounts were read by the pack as $safeIdentity ") |
                Should -Be $true
            $read.Note | Should -BeLike '*dc1.contoso.com over StartTls*'
            $read.Note | Should -Not -BeLike '*credential*'
        }

        It 'drops null rows' {
            Use-User -Row @($null, (Get-UserRow))

            @((Get-DirectUser).User).Count | Should -Be 1
        }

        It 'reads again on every call, so a new run never sees old users' {
            Use-User -Row @(Get-UserRow)

            $null = Get-DirectUser
            $null = Get-DirectUser

            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 2 -Exactly
        }
    }

    Context 'Maester was given a credential' {
        It 'reads anyway as the current identity and says so' {
            Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }
            Use-User -Row @(Get-UserRow)

            $read = Get-DirectUser

            @($read.User).Count | Should -Be 1
            $read.Note | Should -BeLike (
                "*Maester's own connection uses the credential it was given*" +
                "reads as $safeIdentity, whose read access can differ*")
        }

        It 'says so as well when the read fails' {
            Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }
            Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith { throw 'denied' }

            (Get-DirectUser).Note | Should -BeLike "*Maester's own connection uses the credential*"
        }
    }

    Context 'users not read' {
        It 'returns no users and the error when the read fails' {
            Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith {
                throw 'The LDAP server is unavailable.'
            }

            $read = Get-DirectUser

            $read.User | Should -Be $null
            $read.Note | Should -Be ("User accounts were not assessed: the pack could not read " +
                "them as $safeIdentity. The LDAP server is unavailable.")
        }

        It 'puts the error on one line, escaped, and shortens a long one' {
            $long = "first line`r`n`tsecond  [link](https://x.example) " + ('y' * 400)
            $throwLong = { throw $long }.GetNewClosure()
            Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith $throwLong

            $note = (Get-DirectUser).Note

            $note | Should -Not -Match "[`r`n`t]"
            $note.Contains('[link](https://x.example)') | Should -Be $false
            $note.Contains('\[link\]') | Should -Be $true
            $note.Contains('first line second \[link') | Should -Be $true
            $note.Length | Should -BeLessThan 500
            $note | Should -BeLike '*...'
        }

        It 'says when the error has no message' {
            Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith {
                throw [System.Exception]::new(' ')
            }

            (Get-DirectUser).Note | Should -BeLike '*as *. The error gave no message.'
        }

        It 'returns no users when the directory returned <Label>' -ForEach @(
            @{ Label = 'none'; Row = @() }
            @{ Label = 'null'; Row = $null }
            @{ Label = 'null entries only'; Row = @($null) }
        ) {
            Use-User -Row $Row

            $read = Get-DirectUser

            $read.User | Should -Be $null
            $read.Note | Should -BeLike ("User accounts were not assessed: the pack, reading as " +
                "$safeIdentity, received none. A domain always holds them*")
        }
    }
}
