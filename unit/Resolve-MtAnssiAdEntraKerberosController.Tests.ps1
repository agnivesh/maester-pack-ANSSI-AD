BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:point = 'CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System,DC=contoso,DC=com'
    $script:entraSid = 'S-1-5-21-111-222-333-1105'

    function Get-State {
        param([AllowNull()] [object] $DomainSid = 'S-1-5-21-111-222-333')
        [pscustomobject]@{
            Domain           = [pscustomobject]@{ DomainSID = $DomainSid }
            ProtocolEvidence = [pscustomobject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
        }
    }

    function Get-Controller {
        param(
            [string] $Name = 'DC1',
            [string] $Type = 'Writable',
            [AllowNull()] [object] $Uac = 532480,
            [AllowNull()] [object] $EntryType = 'Writable',
            [AllowNull()] [object] $Sid = 'S-1-5-21-111-222-333-1000'
        )
        $computer = [pscustomobject]@{
            Name = $Name; UserAccountControl = $Uac; Sid = $Sid
            DistinguishedName = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
        }
        [pscustomobject]@{ Type = $Type; EntryType = $EntryType; Computer = $computer
            DistinguishedName = $computer.DistinguishedName
        }
    }

    function Get-Entra {
        param([string] $Name = 'AzureADKerberos', [AllowNull()] [object] $Sid = $script:entraSid)
        Get-Controller -Name $Name -Type ReadOnly -Uac 83890176 -EntryType $null -Sid $Sid
    }

    function Use-Point {
        param([string] $Json = '{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}',
            [string] $Dn = $script:point, [int] $Rows = 1)
        $row = [pscustomobject]@{
            DistinguishedName = $Dn; Attribute = @{ keywords = @($Json) }
        }
        $list = @(1..$Rows | ForEach-Object { $row })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $list }.GetNewClosure())
    }

    function Resolve-Entra {
        param([object[]] $Controller, [object] $State = (Get-State))
        InModuleScope Maester -Parameters @{ Controller = $Controller; State = $State } {
            Resolve-MtAnssiAdEntraKerberosController -Controller $Controller -State $State
        }
    }
}

Describe 'Resolve-MtAnssiAdEntraKerberosController' {
    Context 'the object is recognized' {
        It 'leaves out the account whose SID the connection point names' {
            Use-Point
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra))

            @($result.Controller).Count | Should -Be 1
            $result.Controller[0].Computer.Name | Should -Be 'DC1'
            $result.Entra.Computer.Name | Should -Be 'AzureADKerberos'
            @($result.Undetermined).Count | Should -Be 0
        }

        It 'recognizes it under any name' {
            Use-Point
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra -Name 'Kerb9'))

            $result.Entra.Computer.Name | Should -Be 'Kerb9'
        }

        It 'reads the SID in the form of a SecurityIdentifier-like value' {
            Use-Point
            $sid = [pscustomobject]@{ Value = $script:entraSid }
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra -Sid $sid))

            $result.Entra | Should -Not -BeNullOrEmpty
        }
    }

    Context 'a rogue controller bears the name' {
        It 'keeps a writable controller named AzureADKerberos' {
            Use-Point
            $rogue = Get-Controller -Name 'AzureADKerberos' -Sid 'S-1-5-21-111-222-333-2000'
            $result = Resolve-Entra -Controller @((Get-Controller), $rogue)

            @($result.Controller).Count | Should -Be 2
            $result.Entra | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'keeps a read-only account of that name whose SID differs from the point' {
            Use-Point
            $rogue = Get-Entra -Sid 'S-1-5-21-111-222-333-2000'
            $result = Resolve-Entra -Controller @((Get-Controller), $rogue)

            @($result.Controller).Count | Should -Be 2
            $result.Entra | Should -BeNullOrEmpty
        }

        It 'keeps an account with an entry in the sites, whatever the point says' {
            Use-Point
            $real = Get-Controller -Name 'RO1' -Type ReadOnly -Uac 83890176 -EntryType ReadOnly `
                -Sid $script:entraSid
            $result = Resolve-Entra -Controller @((Get-Controller), $real)

            @($result.Controller).Count | Should -Be 2
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'keeps an account without PARTIAL_SECRETS_ACCOUNT' {
            Use-Point
            $odd = Get-Controller -Name 'X' -Type ReadOnly -Uac 4096 -EntryType $null `
                -Sid $script:entraSid
            $result = Resolve-Entra -Controller @((Get-Controller), $odd)

            @($result.Controller).Count | Should -Be 2
        }

        It 'does not take an account of unread flags for a candidate' {
            Use-Point
            $odd = Get-Controller -Name 'X' -Type ReadOnly -Uac 0 -EntryType $null `
                -Sid $script:entraSid
            $result = Resolve-Entra -Controller @((Get-Controller), $odd)

            @($result.Controller).Count | Should -Be 2
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }
    }

    Context 'no search is made' {
        It 'makes no search for a domain without a candidate' {
            Use-Point
            $result = Resolve-Entra -Controller @((Get-Controller -Name 'A'), (Get-Controller 'B'))

            @($result.Controller).Count | Should -Be 2
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'keeps the object when it is the only controller' {
            Use-Point
            $result = Resolve-Entra -Controller @((Get-Entra))

            @($result.Controller).Count | Should -Be 1
            $result.Entra | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'handles an empty list' {
            $result = Resolve-Entra -Controller @()

            @($result.Controller).Count | Should -Be 0
        }
    }

    Context 'the metadata is missing or wrong' {
        It '<Name>: keeps the object, without a note' -ForEach @(
            @{ Name = 'no connection point'; Rows = 0; Json = '{}'; Dn = $null }
            @{ Name = 'two rows'; Rows = 2; Dn = $null
                Json = '{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}' }
            @{ Name = 'text that is not JSON'; Rows = 1; Json = 'oops'; Dn = $null }
            @{ Name = 'a SID of another domain'; Rows = 1; Dn = $null
                Json = '{"ComputerAccountSid":"S-1-5-21-9-9-9-1105"}' }
            @{ Name = 'a point at another place'; Rows = 1
                Json = '{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}'
                Dn = 'CN=900274c4-b7d2-43c8-90ee-00a9f650e335,' +
                    'CN=Other,CN=System,DC=contoso,DC=com' }
        ) {
            $dn = if ($Dn) { $Dn } else { $script:point }
            if ($Rows -eq 0) {
                Mock Search-MtAnssiAdLdap -ModuleName Maester { @() }
            } else {
                Use-Point -Json $Json -Dn $dn -Rows $Rows
            }
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra))

            @($result.Controller).Count | Should -Be 2
            $result.Entra | Should -BeNullOrEmpty
            @($result.Undetermined).Count | Should -Be 0
        }

        It 'keeps the object without a note when the connection point has no keywords attribute' {
            $row = [pscustomobject]@{ DistinguishedName = $script:point; Attribute = @{} }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ @($row) }.GetNewClosure())
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra))

            @($result.Controller).Count | Should -Be 2
            $result.Entra | Should -BeNullOrEmpty
            @($result.Undetermined).Count | Should -Be 0
        }

        It 'keeps the object and names it when the search fails' {
            Mock Search-MtAnssiAdLdap -ModuleName Maester { throw 'The server is not operational.' }
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra))

            @($result.Controller).Count | Should -Be 2
            $result.Undetermined | Should -Be 'AzureADKerberos'
            $result.Reason | Should -BeLike '*not operational*'
        }

        It 'names the candidate when the domain SID was not read' {
            Use-Point
            $state = Get-State -DomainSid $null
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra)) -State $state

            @($result.Controller).Count | Should -Be 2
            $result.Undetermined | Should -Be 'AzureADKerberos'
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'names a candidate whose own SID was not read' {
            Use-Point
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra -Sid $null))

            @($result.Controller).Count | Should -Be 2
            $result.Undetermined | Should -Be 'AzureADKerberos'
            $result.Reason | Should -BeLike '*SID of the account*'
        }

        It 'names another unread candidate even when one candidate matched the SCP' {
            Use-Point
            $other = Get-Entra -Name 'RODC_UNREAD' -Sid $null
            $result = Resolve-Entra -Controller @((Get-Controller), (Get-Entra), $other)

            $result.Entra.Computer.Name | Should -Be 'AzureADKerberos'
            @($result.Controller).Count | Should -Be 2
            $result.Undetermined | Should -Be @('RODC_UNREAD')
            $result.Reason | Should -BeLike '*SID of the account*'
        }
    }
}

Describe 'Format-MtAnssiAdEntraKerberosNote' {
    It 'names the object that was left out' {
        $note = InModuleScope Maester {
            $entra = [pscustomobject]@{ Computer = [pscustomobject]@{ Name = 'Az_Kerb' } }
            Format-MtAnssiAdEntraKerberosNote -Resolution ([pscustomobject]@{
                    Entra = $entra; Undetermined = @(); Reason = '' })
        }

        $note | Should -BeLike '*Az\_Kerb*Microsoft Entra Kerberos server object*not counted*'
    }

    It 'says that it could not be told, with the reason' {
        $note = InModuleScope Maester {
            Format-MtAnssiAdEntraKerberosNote -Resolution ([pscustomobject]@{
                    Entra = $null; Undetermined = @('RO1'); Reason = 'the search failed' })
        }

        $note | Should -BeLike (
            '*could not be told*RO1*the search failed*judged as a domain controller*')
    }

    It 'says nothing when there is nothing to say' {
        $note = InModuleScope Maester {
            Format-MtAnssiAdEntraKerberosNote -Resolution ([pscustomobject]@{
                    Entra = $null; Undetermined = @(); Reason = '' })
        }

        $note | Should -BeNullOrEmpty
    }
}
