BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:state = [PSCustomObject]@{
        RootDSE          = [PSCustomObject]@{ ConfigurationNamingContext = 'CN=Configuration,DC=x' }
        ProtocolEvidence = [PSCustomObject]@{
            ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
        }
    }

    function Read-Object {
        param(
            [AllowNull()] [object] $State = $script:state,
            [string[]] $SearchBase = @('CN=DisplaySpecifiers,CN=Configuration,DC=x'),
            [switch] $RequireRow
        )
        $parameters = @{ State = $State; Base = $SearchBase; Require = [bool]$RequireRow }
        InModuleScope Maester -Parameters $parameters {
            param($State, $Base, $Require)
            Read-MtAnssiAdObject -State $State -Subject 'display specifiers' -SearchBase $Base `
                -Filter '(objectClass=displaySpecifier)' -Attribute 'name' `
                -BinaryAttribute 'objectSid' -RequireRow:$Require
        }
    }

    function Get-Row {
        param([string] $Dn)
        [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = @{} }
    }
}

Describe 'Read-MtAnssiAdObject' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    It 'searches each base and returns every row with a note on how they were read' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            Get-Row -Dn "CN=a,$SearchBase"
        }

        $result = Read-Object -SearchBase 'DC=One,DC=x', 'DC=Two,DC=x'

        $result.Reason | Should -BeNullOrEmpty
        @($result.Row.DistinguishedName) | Should -Be @('CN=a,DC=One,DC=x', 'CN=a,DC=Two,DC=x')
        $result.Note | Should -BeExactly ('The display specifiers (2) were read by the pack as ' +
            'CONTOSO\\reader from dc1.contoso.com over Ldaps, the domain controller and TLS mode ' +
            "of Maester's connection.")
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq 'DC=One,DC=x' -and $Filter -eq '(objectClass=displaySpecifier)' -and
            $Attribute -contains 'name' -and $BinaryAttribute -contains 'objectSid' -and
            $Evidence.ResolvedServer -eq 'dc1.contoso.com'
        }
    }

    It 'returns no rows and no reason when it may find none' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

        $result = Read-Object

        $result.Reason | Should -BeNullOrEmpty
        @($result.Row).Count | Should -Be 0
        $result.Note | Should -BeLike 'The display specifiers (0) were read by the pack as *'
    }

    It 'gives a reason, naming the identity, when it must find some and finds none' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

        $result = Read-Object -RequireRow

        $result.Reason | Should -BeLike ('The pack, reading as CONTOSO\\reader, found no display ' +
            'specifiers*read access*')
    }

    It 'gives the error, naming the identity, when a search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

        $result = Read-Object

        $result.Row | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike ('The display specifiers were not assessed: the pack ' +
            'could not read them as CONTOSO\\reader. Server down.')
    }

    It 'adds the note about the credential Maester was given' {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

        (Read-Object).Reason | Should -BeLike '*cannot use it*'
    }

    Context 'with classes to keep' {
        BeforeAll {
            function Read-ByClass {
                InModuleScope Maester -Parameters @{ State = $script:state } {
                    param($State)
                    Read-MtAnssiAdObject -State $State -Subject 'display specifiers' `
                        -SearchBase 'CN=DisplaySpecifiers,CN=Configuration,DC=x' `
                        -Class 'displaySpecifier' -Attribute 'name', 'objectClass' -RequireRow
                }
            }

            function Get-ClassRow {
                param([string] $Dn, [string[]] $Class = @())
                $row = Get-Row -Dn $Dn
                if ($Class) { $row.Attribute['objectClass'] = $Class }
                $row
            }
        }

        It 'searches for every object and reads the class' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

            $null = Read-ByClass

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(objectClass=*)' -and ($Attribute -join ',') -eq 'name,objectClass'
            }
        }

        It 'keeps the classes and gives apart the objects that hide theirs, not the base' {
            $rows = @(
                Get-ClassRow -Dn 'cn=displayspecifiers,CN=Configuration,DC=x'
                Get-ClassRow -Dn 'CN=409,DC=x' -Class 'top', 'container'
                Get-ClassRow -Dn 'CN=user,DC=x' -Class 'top', 'DISPLAYSPECIFIER'
                Get-ClassRow -Dn 'CN=hidden,DC=x')
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())

            $result = Read-ByClass

            $result.Reason | Should -BeNullOrEmpty
            @($result.Row.DistinguishedName) | Should -Be @('CN=user,DC=x')
            @($result.Hidden.DistinguishedName) | Should -Be @('CN=hidden,DC=x')
            $result.Note | Should -BeLike 'The display specifiers (1) were read by the pack as *'
        }

        It 'gives a reason when it must find some and finds only other objects' {
            $rows = @(
                Get-ClassRow -Dn 'CN=409,DC=x' -Class 'top', 'container'
                Get-ClassRow -Dn 'CN=hidden,DC=x')
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())

            $result = Read-ByClass

            $result.Reason | Should -BeLike ('Not assessed: 1 objects that hide their class from ' +
                'the identity and may be display specifiers. The pack, *found no display ' +
                'specifiers*')
            @($result.Hidden.DistinguishedName) | Should -Be @('CN=hidden,DC=x')
        }

        It 'mentions no hidden object in the reason when there is none' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

            (Read-ByClass).Reason | Should -BeLike 'The pack, *found no display specifiers*'
        }
    }

    It 'gives a reason without reading when <Name>' -ForEach @(
        @{ Name = 'Maester returned no state'; Kind = 'none'; Base = 'CN=a,DC=x'
            Like = '*ProtocolEvidence, RootDSE not returned*' }
        @{ Name = 'the RootDSE was not returned'; Kind = 'noRoot'; Base = 'CN=a,DC=x'
            Like = '*RootDSE not returned*' }
        @{ Name = 'a search base lacks its naming context'; Kind = 'full'
            Base = 'CN=DisplaySpecifiers,'; Like = '*does not name the naming context*' }
        @{ Name = 'a search base is empty'; Kind = 'full'; Base = ''
            Like = '*does not name the naming context*' }
    ) {
        $State = switch ($Kind) {
            'none' { $null }
            'noRoot' { [PSCustomObject]@{ RootDSE = $null; ProtocolEvidence = @{} } }
            'full' { $script:state }
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

        $result = Read-Object -State $State -SearchBase $Base

        $result.Reason | Should -BeLike $Like
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
    }
}
