BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    # A stand-in for one SearchResultEntry: attribute names, and values read with GetValues.
    function New-FakeEntry {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Dn, [hashtable] $Value)
        $attributes = @{}
        foreach ($name in $Value.Keys) {
            $attribute = [PSCustomObject]@{ Values = [string[]]@($Value[$name]) }
            $attribute | Add-Member -MemberType ScriptMethod -Name GetValues -Value {
                param($Type)
                [void]$Type
                , $this.Values
            }
            $attributes[$name] = $attribute
        }
        $attributes | Add-Member -NotePropertyName AttributeNames -NotePropertyValue @($Value.Keys)
        [PSCustomObject]@{ DistinguishedName = $Dn; Attributes = $attributes }
    }

    # One page of a paged search: its entries and the paging control with the cookie of the next
    # page. The control has no public constructor, so the test calls the one the runtime uses.
    function New-FakePage {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([object[]] $Entry = @(), [byte[]] $Cookie = @())
        $type = [System.DirectoryServices.Protocols.PageResultResponseControl]
        $flags = [System.Reflection.BindingFlags]'NonPublic, Instance'
        $constructor = $type.GetConstructors($flags) |
            Where-Object { $_.GetParameters().Count -eq 4 }
        $control = $constructor.Invoke(@(0, $Cookie, $false, [byte[]]@()))
        @{ Entries = $Entry; Controls = @($control) }
    }

    # A stand-in for the bound connection: it records the requests and whether it was disposed.
    # Request n returns page n; with Throw, every request from number ThrowAt on throws.
    function Use-FakeConnection {
        param(
            [object[]] $Entry = @(), [string] $ResultCode = 'Success', [string] $Throw,
            [object[]] $Page, [int] $ThrowAt = 1
        )
        if (-not $Page) { $Page = @(@{ Entries = $Entry; Controls = @() }) }
        $script:connection = [PSCustomObject]@{
            Requests   = [System.Collections.Generic.List[object]]::new()
            Disposed   = 0
            Pages      = $Page
            ResultCode = $ResultCode
            Throw      = $Throw
            ThrowAt    = $ThrowAt
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name SendRequest -Value {
            param($Request)
            $this.Requests.Add($Request)
            if ($this.Throw -and $this.Requests.Count -ge $this.ThrowAt) { throw $this.Throw }
            $current = $this.Pages[$this.Requests.Count - 1]
            [PSCustomObject]@{
                ResultCode = [System.DirectoryServices.Protocols.ResultCode]$this.ResultCode
                Entries    = $current.Entries
                Controls   = $current.Controls
            }
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name Dispose -Value {
            $this.Disposed++
        }
        $fake = $script:connection
        InModuleScope Maester { Close-MtAnssiAdSharedLdapConnection }
        Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith ({ $fake }.GetNewClosure())
    }

    function Search-User {
        param([AllowNull()] [object] $Evidence = $script:evidence, [switch] $AnyClass)
        $given = @{ Evidence = $Evidence }
        if ($AnyClass) { $given['AnyClass'] = $true }
        InModuleScope Maester -Parameters @{ Given = $given } {
            param($Given)
            , @(Search-MtAnssiAdLdapUser @Given)
        }
    }
}

Describe 'Search-MtAnssiAdLdapUser' {
    Context 'connection details that are not usable' {
        It 'throws without opening a connection when the evidence is <Label>' -ForEach @(
            @{ Label = 'missing'; Evidence = $null; Message = '*ProtocolEvidence*' }
            @{
                Label    = 'plain LDAP'
                Evidence = [PSCustomObject]@{
                    ResolvedServer = 'dc1'; TlsMode = 'None'; DefaultNamingContext = 'DC=x'
                }
                Message  = '*TLS mode*'
            }
        ) {
            Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith { throw 'opened' }

            { Search-User -Evidence $Evidence } | Should -Throw $Message

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 0 -Exactly
        }
    }

    Context 'search' {
        It 'opens the connection on the endpoint of Maester connection' {
            Use-FakeConnection

            $null = Search-User

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Endpoint.Server -eq 'dc1.contoso.com' -and $Endpoint.Port -eq 636 -and
                $Endpoint.TlsMode -eq 'Ldaps'
            }
        }

        It 'searches user accounts under the naming context, with a fixed filter and attributes' {
            Use-FakeConnection

            $null = Search-User

            $request = $script:connection.Requests[0]
            $request.DistinguishedName | Should -Be 'DC=contoso,DC=com'
            $request.Filter | Should -Be '(&(objectCategory=person)(objectClass=user))'
            [string]$request.Scope | Should -Be 'Subtree'
            @($request.Attributes) | Should -Be @(
                'distinguishedName', 'sAMAccountName', 'userAccountControl', 'primaryGroupID')
        }

        It 'searches also by account type and primary group with AnyClass' {
            Use-FakeConnection

            $null = Search-User -AnyClass

            $script:connection.Requests.Count | Should -Be 1
            $request = $script:connection.Requests[0]
            $request.Filter | Should -Be ('(|(&(objectCategory=person)(objectClass=user))' +
                '(sAMAccountType=805306368)(primaryGroupID<=512)(primaryGroupID>=516)' +
                '(&(primaryGroupID=515)(userAccountControl:1.2.840.113556.1.4.804:=67119616))' +
                '(&(|(primaryGroupID=513)(primaryGroupID=514))(|(sAMAccountType=805306369)' +
                '(userAccountControl:1.2.840.113556.1.4.804:=12288))))')
            @($request.Attributes) | Should -Be @(
                'distinguishedName', 'sAMAccountName', 'userAccountControl', 'primaryGroupID',
                'objectClass', 'sAMAccountType')
        }

        It 'gives the type with AnyClass: <Type> for <Label>' -ForEach @(
            @{ Label = 'a user'; Type = 'User'; Value = @{ objectClass = 'top', 'user' } }
            @{ Label = 'a computer'; Type = 'Computer'
                Value = @{ objectClass = 'top', 'user', 'computer'; sAMAccountType = '805306368' }
            }
            @{ Label = 'another class'; Type = 'Other'; Value = @{ objectClass = 'contact' } }
            @{ Label = 'a normal account'; Type = 'User'
                Value = @{ sAMAccountType = '805306368' } }
            @{ Label = 'a trust account'; Type = 'User'
                Value = @{ sAMAccountType = '805306370' } }
            @{ Label = 'a machine account'; Type = 'Computer'
                Value = @{ sAMAccountType = '805306369' } }
            @{ Label = 'normal account flags'; Type = 'User'
                Value = @{ userAccountControl = '66050' } }
            @{ Label = 'workstation flags'; Type = 'Computer'
                Value = @{ userAccountControl = '4096' } }
            @{ Label = 'domain controller flags'; Type = 'Computer'
                Value = @{ userAccountControl = '532480' } }
            @{ Label = 'nothing read'; Type = 'Unknown'; Value = @{ primaryGroupID = '512' } }
        ) {
            Use-FakeConnection -Entry @(New-FakeEntry -Dn 'CN=x,DC=contoso,DC=com' -Value $Value)

            (Search-User -AnyClass)[0].Type | Should -Be $Type
        }

        It 'asks for pages of 1000 entries' {
            Use-FakeConnection

            $null = Search-User

            $paging = @($script:connection.Requests[0].Controls).Where({
                    $_ -is [System.DirectoryServices.Protocols.PageResultRequestControl] })
            $paging.Count | Should -Be 1
            $paging[0].PageSize | Should -Be 1000
        }

        It 'returns one typed row for each entry' {
            Use-FakeConnection -Entry @(
                New-FakeEntry -Dn 'CN=alice,DC=contoso,DC=com' -Value @{
                    sAMAccountName = 'alice'; userAccountControl = '512'; primaryGroupID = '513'
                }
                New-FakeEntry -Dn 'CN=bob,DC=contoso,DC=com' -Value @{
                    sAMAccountName = 'bob'; userAccountControl = '512'
                }
            )

            $rows = Search-User

            $rows.Count | Should -Be 2
            $rows[0].Name | Should -Be 'alice'
            $rows[0].PrimaryGroupId | Should -Be 513
            $rows[0].UserAccountControl | Should -Be 512
            $rows[1].DistinguishedName | Should -Be 'CN=bob,DC=contoso,DC=com'
            $rows[1].PrimaryGroupId | Should -Be $null
        }

        It 'reads every page and sends the cookie of the previous page' {
            Use-FakeConnection -Page @(
                New-FakePage -Cookie 1, 2, 3 -Entry @(
                    New-FakeEntry -Dn 'CN=alice,DC=contoso,DC=com' `
                        -Value @{ sAMAccountName = 'alice' }
                )
                New-FakePage -Entry @(
                    New-FakeEntry -Dn 'CN=bob,DC=contoso,DC=com' `
                        -Value @{ sAMAccountName = 'bob' }
                )
            )

            $rows = Search-User

            $cookies = foreach ($request in $script:connection.Requests) {
                $paging = @($request.Controls).Where({
                        $_ -is [System.DirectoryServices.Protocols.PageResultRequestControl] })
                , [byte[]]$paging[0].Cookie
            }
            $cookies.Count | Should -Be 2
            $cookies[0].Length | Should -Be 0
            $cookies[1] | Should -Be @(1, 2, 3)
            @($rows.Name) | Should -Be @('alice', 'bob')
        }

        It 'returns no row when the directory returns no entry' {
            Use-FakeConnection

            (Search-User).Count | Should -Be 0
        }

        It 'keeps the shared connection after the search, without disposing of it' {
            Use-FakeConnection

            $null = Search-User

            $script:connection.Disposed | Should -Be 0
        }
    }

    Context 'search that fails' {
        It 'throws and keeps the connection when the request fails without losing it' {
            Use-FakeConnection -Throw 'The LDAP server is unavailable.'

            { Search-User } | Should -Throw '*server is unavailable*'

            $script:connection.Disposed | Should -Be 0
        }

        It 'throws, not the rows of the first page, when a later page fails' {
            Use-FakeConnection -Throw 'The LDAP server is unavailable.' -ThrowAt 2 -Page @(
                New-FakePage -Cookie 1 -Entry @(
                    New-FakeEntry -Dn 'CN=alice,DC=contoso,DC=com' `
                        -Value @{ sAMAccountName = 'alice' }
                )
            )
            $script:rows = $null

            { $script:rows = Search-User } | Should -Throw '*server is unavailable*'

            $script:connection.Requests.Count | Should -Be 2
            $script:rows | Should -BeNullOrEmpty
            $script:connection.Disposed | Should -Be 0
        }

        It 'throws, not a partial answer, when the search ends with <Code>' -ForEach @(
            @{ Code = 'SizeLimitExceeded' }
            @{ Code = 'InsufficientAccessRights' }
        ) {
            Use-FakeConnection -ResultCode $Code -Entry @(
                New-FakeEntry -Dn 'CN=alice,DC=contoso,DC=com' -Value @{ primaryGroupID = '513' }
            )

            { Search-User } | Should -Throw "*$Code*"

            $script:connection.Disposed | Should -Be 0
        }
    }

    AfterAll {
        InModuleScope Maester { Close-MtAnssiAdSharedLdapConnection }
    }
}
