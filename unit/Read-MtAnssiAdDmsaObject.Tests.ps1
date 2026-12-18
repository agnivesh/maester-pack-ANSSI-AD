BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:domainDn = 'DC=contoso,DC=com'
    $script:state = [PSCustomObject]@{
        ProtocolEvidence = [PSCustomObject]@{
            ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
            SkipCertificateCheck = $false; DefaultNamingContext = $script:domainDn
        }
    }
    $script:context = [PSCustomObject]@{
        NamingContext = [PSCustomObject]@{ Domain = $script:domainDn }
    }
    $script:schema = [PSCustomObject]@{ Parent = @('container', 'organizationalunit') }

    function Get-Secured {
        param([string] $Name, [switch] $NoAce)
        [PSCustomObject]@{
            DistinguishedName = "OU=$Name,$script:domainDn"; Name = $Name; ObjectClass = @('top')
            OwnerSid = 'S-1-5-32-544'; Ace = $(if ($NoAce) { $null } else { @() }); Problem = $null
        }
    }

    function Read-Object {
        InModuleScope Maester -Parameters @{
            State = $script:state; Context = $script:context; Schema = $script:schema
        } {
            param($State, $Context, $Schema)
            Read-MtAnssiAdDmsaObject -State $State -Context $Context -Schema $Schema
        }
    }
}

Describe 'Read-MtAnssiAdDmsaObject' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
        $script:filters = [System.Collections.Generic.List[string]]::new()
        Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith {
            $script:filters.Add($Filter)
            $name = if ($Filter -like '(&(|*') { 'Helpdesk' } else { 'D1' }
            Get-Secured -Name $name
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            $script:filters.Add($Filter)
            [PSCustomObject]@{ DistinguishedName = 'CN=a'; Attribute = @{ objectClass = @('top') } }
        }
    }

    It 'reads the places a dMSA can be created in, and the dMSAs, below the domain root' {
        $read = Read-Object

        $read.Reason | Should -BeNullOrEmpty
        $read.Container.Name | Should -Be 'Helpdesk'
        $read.Dmsa.Name | Should -Be 'D1'
        $read.Hidden | Should -Be 0
        $script:filters[0] |
            Should -Be ('(&(|(objectClass=container)(objectClass=organizationalunit))' +
                '(!(objectClass=groupPolicyContainer)))')
        $script:filters[1] | Should -Be '(objectClass=msDS-DelegatedManagedServiceAccount)'
        Should -Invoke Search-MtAnssiAdObjectSecurity -ModuleName Maester -Times 2 -Exactly `
            -ParameterFilter { $SearchBase -eq 'DC=contoso,DC=com' -and $Scope -eq 'Subtree' }
        $read.Note | Should -Match 'CONTOSO'
        $read.Note | Should -Match 'Group policy containers, which can be thousands'
    }

    It 'counts the objects that returned no class, which the search by class cannot see' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            $script:filters.Add($Filter)
            [PSCustomObject]@{ DistinguishedName = 'CN=a'; Attribute = @{ objectClass = @('top') } }
            [PSCustomObject]@{ DistinguishedName = 'CN=b'; Attribute = @{} }
            [PSCustomObject]@{ DistinguishedName = 'CN=c'; Attribute = @{ objectClass = @() } }
        }

        (Read-Object).Hidden | Should -Be 2
        $script:filters[2] | Should -Match '^\(&\(!\(objectClass=user\)\)'
        $script:filters[2] | Should -Match '\(!\(objectClass=container\)\)'
        $script:filters[2] | Should -Match '\(!\(objectClass=organizationalunit\)\)'
    }

    It 'escapes a class name that came from the directory' {
        $schema = [PSCustomObject]@{ Parent = @('a)(objectClass=*') }
        $read = InModuleScope Maester -Parameters @{
            State = $script:state; Context = $script:context; Schema = $schema
        } {
            param($State, $Context, $Schema)
            Read-MtAnssiAdDmsaObject -State $State -Context $Context -Schema $Schema
        }

        $script:filters[0] | Should -Be ('(&(|(objectClass=a\29\28objectClass=\2a))' +
            '(!(objectClass=groupPolicyContainer)))')
        $read.Reason | Should -BeNullOrEmpty
    }

    It 'gives a reason, never an empty read, when a search fails' -ForEach @(
        @{ Which = 'Search-MtAnssiAdObjectSecurity' }
        @{ Which = 'Search-MtAnssiAdLdap' }
    ) {
        Mock $Which -ModuleName Maester -MockWith { throw 'the search failed' }

        $read = Read-Object

        $read.Reason | Should -Match 'the search failed'
        $read.Reason | Should -Match 'not assessed'
    }
}
