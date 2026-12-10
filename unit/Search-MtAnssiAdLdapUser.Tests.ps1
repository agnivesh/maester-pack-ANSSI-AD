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

    # A stand-in for the bound connection: it records the requests and whether it was disposed.
    function Use-FakeConnection {
        param([object[]] $Entry = @(), [string] $ResultCode = 'Success', [string] $Throw)
        $script:connection = [PSCustomObject]@{
            Requests   = [System.Collections.Generic.List[object]]::new()
            Disposed   = 0
            Entries    = $Entry
            ResultCode = $ResultCode
            Throw      = $Throw
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name SendRequest -Value {
            param($Request)
            $this.Requests.Add($Request)
            if ($this.Throw) { throw $this.Throw }
            [PSCustomObject]@{
                ResultCode = [System.DirectoryServices.Protocols.ResultCode]$this.ResultCode
                Entries    = $this.Entries
                Controls   = @()
            }
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name Dispose -Value {
            $this.Disposed++
        }
        $fake = $script:connection
        Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith ({ $fake }.GetNewClosure())
    }

    function Search-User {
        param([AllowNull()] [object] $Evidence = $script:evidence)
        InModuleScope Maester -Parameters @{ Evidence = $Evidence } {
            param($Evidence)
            , @(Search-MtAnssiAdLdapUser -Evidence $Evidence)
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

        It 'returns no row when the directory returns no entry' {
            Use-FakeConnection

            (Search-User).Count | Should -Be 0
        }

        It 'disposes of the connection after the search' {
            Use-FakeConnection

            $null = Search-User

            $script:connection.Disposed | Should -Be 1
        }
    }

    Context 'search that fails' {
        It 'throws and disposes of the connection when the request fails' {
            Use-FakeConnection -Throw 'The LDAP server is unavailable.'

            { Search-User } | Should -Throw '*server is unavailable*'

            $script:connection.Disposed | Should -Be 1
        }

        It 'throws, not a partial answer, when the search ends with <Code>' -ForEach @(
            @{ Code = 'SizeLimitExceeded' }
            @{ Code = 'InsufficientAccessRights' }
        ) {
            Use-FakeConnection -ResultCode $Code -Entry @(
                New-FakeEntry -Dn 'CN=alice,DC=contoso,DC=com' -Value @{ primaryGroupID = '513' }
            )

            { Search-User } | Should -Throw "*$Code*"

            $script:connection.Disposed | Should -Be 1
        }
    }
}
