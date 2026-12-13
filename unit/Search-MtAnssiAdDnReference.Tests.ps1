BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:guid = '<GUID=bdbfd4b3-453c-42ee-98e2-7b4a698a61b8>;'

    # A stand-in for a search response with one entry, whose attributes give text values.
    function Get-FakeResponse {
        param([string] $Dn = "$script:guid<SID=S-1-5-32-544>;CN=g,DC=x",
            [System.Collections.IDictionary] $Value = @{}, [string] $ResultCode = 'Success')
        $attributes = @{}
        foreach ($name in $Value.Keys) {
            $attribute = [PSCustomObject]@{ Values = [string[]]@($Value[$name]) }
            $attribute | Add-Member -MemberType ScriptMethod -Name GetValues -Value {
                , $this.Values
            }
            $attributes[$name] = $attribute
        }
        $attributes | Add-Member -NotePropertyName AttributeNames -NotePropertyValue @($Value.Keys)
        [PSCustomObject]@{
            ResultCode = [System.DirectoryServices.Protocols.ResultCode]$ResultCode
            Entries    = @([PSCustomObject]@{ DistinguishedName = $Dn; Attributes = $attributes })
        }
    }

    # Mocks the connection: it gives the responses in order and records the requests.
    function Use-FakeConnection {
        param([object[]] $Response)
        $script:connection = [PSCustomObject]@{
            Requests = [System.Collections.Generic.List[object]]::new()
            Response = $Response; Disposed = 0
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name SendRequest -Value {
            param($Request)
            $this.Requests.Add($Request)
            $this.Response[$this.Requests.Count - 1]
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name Dispose -Value {
            $this.Disposed++
        }
        $fake = $script:connection
        Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith ({ $fake }.GetNewClosure())
    }

    function Search-Reference {
        param([hashtable] $Set = @{})
        $splat = @{ Evidence = $script:evidence; SearchBase = 'CN=g,DC=x'; Scope = 'Base'
            Filter = '(objectClass=*)'; Attribute = 'member' }
        foreach ($key in $Set.Keys) { $splat[$key] = $Set[$key] }
        InModuleScope Maester -Parameters @{ Splat = $splat } {
            param($Splat)
            , @(Search-MtAnssiAdDnReference @Splat)
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdExtendedDn' {
    It 'reads <Name>' -ForEach @(
        @{ Name = 'the SID and the plain name'
            Value = '<GUID=b-1>;<SID=S-1-5-21-7-8-9-519>;CN=EA,CN=Users,DC=root,DC=com'
            Dn = 'CN=EA,CN=Users,DC=root,DC=com'; Sid = 'S-1-5-21-7-8-9-519' }
        @{ Name = 'an object without a SID'; Value = '<GUID=b-1>;CN=c,DC=x'; Dn = 'CN=c,DC=x'
            Sid = '' }
        @{ Name = 'a plain name'; Value = 'CN=c,DC=x'; Dn = 'CN=c,DC=x'; Sid = '' }
        @{ Name = 'no SID from a name that imitates the form'
            Value = '<GUID=b-1>;CN=\<SID=S-1-5-21-7-8-9-519\>\;CN\=a,DC=x'
            Dn = 'CN=\<SID=S-1-5-21-7-8-9-519\>\;CN\=a,DC=x'; Sid = '' }
        @{ Name = 'no SID from a plain name that imitates the form'
            Value = 'CN=<SID=S-1-5-21-7-8-9-519>;CN=a,DC=x'
            Dn = 'CN=<SID=S-1-5-21-7-8-9-519>;CN=a,DC=x'; Sid = '' }
        @{ Name = 'no SID in hexadecimal form'; Value = '<GUID=b1>;<SID=0105>;CN=c,DC=x'
            Dn = 'CN=c,DC=x'; Sid = '' }
    ) {
        $read = InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertFrom-MtAnssiAdExtendedDn -Value $Value
        }

        $read.DistinguishedName | Should -BeExactly $Dn
        $read.Sid | Should -BeExactly $Sid
    }
}

Describe 'Search-MtAnssiAdDnReference' {
    It 'asks for extended names with SIDs as text, and returns plain names with their SID' {
        Use-FakeConnection -Response (Get-FakeResponse -Value @{ member = @(
                    "$script:guid<SID=S-1-5-21-7-8-9-519>;CN=EA,DC=root",
                    "${script:guid}CN=c,DC=x") })

        $row = Search-Reference

        $row.Count | Should -Be 1
        $row[0].DistinguishedName | Should -BeExactly 'CN=g,DC=x'
        $row[0].Reference.DistinguishedName | Should -Be @('CN=EA,DC=root', 'CN=c,DC=x')
        $row[0].Reference[0].Sid | Should -BeExactly 'S-1-5-21-7-8-9-519'
        $row[0].Reference[1].Sid | Should -BeNullOrEmpty
        $control = @($script:connection.Requests[0].Controls)
        $control.Type | Should -Be @('1.2.840.113556.1.4.529')
        $control[0].GetValue() | Should -Be @(0x30, 3, 2, 1, 1)
        $script:connection.Disposed | Should -Be 1
    }

    It 'reads a long list to its end, with the control and the plain name as base' {
        Use-FakeConnection -Response @(
            (Get-FakeResponse -Value ([ordered]@{
                    member = @(); 'member;range=0-0' = 'CN=a,DC=x' })),
            (Get-FakeResponse -Value @{ 'member;range=1-1' = 'CN=b,DC=x' }),
            (Get-FakeResponse -Value @{
                'member;range=2-*' = "$script:guid<SID=S-1-5-21-7-8-9-519>;CN=EA,DC=root" }))

        $row = Search-Reference

        $row[0].Reference.DistinguishedName |
            Should -Be @('CN=a,DC=x', 'CN=b,DC=x', 'CN=EA,DC=root')
        $row[0].Reference[2].Sid | Should -BeExactly 'S-1-5-21-7-8-9-519'
        $script:connection.Requests.Count | Should -Be 3
        $next = $script:connection.Requests[1]
        $next.DistinguishedName | Should -BeExactly 'CN=g,DC=x'
        $next.Attributes[0] | Should -BeExactly 'member;range=1-*'
        @($next.Controls).Type | Should -Be @('1.2.840.113556.1.4.529')
    }

    It 'throws when a range does not come back' {
        Use-FakeConnection -Response @(
            (Get-FakeResponse -Value @{ 'member;range=0-0' = 'CN=a,DC=x' }), (Get-FakeResponse))

        { Search-Reference } | Should -Throw '*did not return the values of member from 1*'
        $script:connection.Disposed | Should -Be 1
    }

    It 'throws when <Name>' -ForEach @(
        @{ Name = 'the first range does not start at 0'; Range = @('5-9'); From = 0 }
        @{ Name = 'the same range comes again'; Range = @('0-0', '0-0'); From = 1 }
        @{ Name = 'a range skips values'; Range = @('0-0', '3-*'); From = 1 }
        @{ Name = 'a range ends before it starts'; Range = @('0-4', '5-3'); From = 5 }
    ) {
        Use-FakeConnection -Response @($Range | ForEach-Object {
                Get-FakeResponse -Value @{ "member;range=$_" = 'CN=a,DC=x' } })

        { Search-Reference } |
            Should -Throw "*did not return the values of member from $From on CN=g,DC=x*"
    }

    It 'throws when a range has values but cannot be chosen: <Name>' -ForEach @(
        @{ Name = 'two ranges have values'; Value = @{
                'member;range=0-0' = 'CN=a,DC=x'; 'member;range=1-*' = 'CN=b,DC=x' } }
        @{ Name = 'two ranges, next to the plain name'; Value = @{ member = @()
                'member;range=0-0' = 'CN=a,DC=x'; 'member;range=1-*' = 'CN=b,DC=x' } }
        @{ Name = 'its name is malformed'; Value = @{ 'member;range=x-1' = 'CN=a,DC=x' } }
    ) {
        Use-FakeConnection -Response (Get-FakeResponse -Value $Value)

        { Search-Reference } |
            Should -Throw '*did not return the values of member from 0 on CN=g,DC=x*'
    }

    It 'returns no reference when the only range has no values' {
        Use-FakeConnection -Response (Get-FakeResponse -Value @{
                member = @(); 'member;range=0-*' = @() })

        @((Search-Reference)[0].Reference).Count | Should -Be 0
    }

    It 'returns no reference for an entry without the attribute' {
        Use-FakeConnection -Response (Get-FakeResponse)

        @((Search-Reference)[0].Reference).Count | Should -Be 0
    }

    It 'throws when the search does not succeed, and closes the connection' {
        Use-FakeConnection -Response (Get-FakeResponse -ResultCode 'UnavailableCriticalExtension')

        { Search-Reference } | Should -Throw '*UnavailableCriticalExtension*'
        $script:connection.Disposed | Should -Be 1
    }

    It 'searches the domain when no base is given' {
        Use-FakeConnection -Response (Get-FakeResponse)

        $null = Search-Reference -Set @{ SearchBase = ''; Scope = 'Subtree' }

        $script:connection.Requests[0].DistinguishedName | Should -BeExactly 'DC=contoso,DC=com'
        [string]$script:connection.Requests[0].Scope | Should -Be 'Subtree'
    }
}
