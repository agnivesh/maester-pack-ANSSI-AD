BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    # A stand-in for one SearchResultEntry. A value given as a byte array is returned when the
    # caller asks for byte[]; any other value is returned as text.
    function New-FakeEntry {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Dn, [System.Collections.IDictionary] $Value = @{})
        $attributes = @{}
        foreach ($name in $Value.Keys) {
            $attribute = [PSCustomObject]@{ Values = @($Value[$name]) }
            $attribute | Add-Member -MemberType ScriptMethod -Name GetValues -Value {
                param($Type)
                if ($Type -eq [byte[]]) {
                    return , [object[]]@($this.Values | ForEach-Object { , [byte[]]$_ })
                }
                , [string[]]@($this.Values | ForEach-Object { [string]$_ })
            }
            $attributes[$name] = $attribute
        }
        $attributes | Add-Member -NotePropertyName AttributeNames -NotePropertyValue @($Value.Keys)
        [PSCustomObject]@{ DistinguishedName = $Dn; Attributes = $attributes }
    }

    # One response: its entries, its result code, and the paging cookie of the next page.
    function New-FakeResponse {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([object[]] $Entry = @(), [byte[]] $Cookie = @(), [string] $ResultCode = 'Success')
        $controls = @()
        if ($Cookie.Length -gt 0) {
            $type = [System.DirectoryServices.Protocols.PageResultResponseControl]
            $flags = [System.Reflection.BindingFlags]'NonPublic, Instance'
            $constructor = $type.GetConstructors($flags) |
                Where-Object { $_.GetParameters().Count -eq 4 }
            $controls = @($constructor.Invoke(@(0, $Cookie, $false, [byte[]]@())))
        }
        [PSCustomObject]@{
            ResultCode = [System.DirectoryServices.Protocols.ResultCode]$ResultCode
            Entries    = $Entry
            Controls   = $controls
        }
    }

    # A stand-in for the bound connection. Respond gets each request and its number (from 1) and
    # returns the response; it may throw. The requests and the disposal are recorded.
    function Use-FakeConnection {
        param([scriptblock] $Respond)
        $script:connection = [PSCustomObject]@{
            Requests = [System.Collections.Generic.List[object]]::new()
            Disposed = 0
            Respond  = $Respond
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name SendRequest -Value {
            param($Request)
            $this.Requests.Add($Request)
            & $this.Respond $Request $this.Requests.Count
        }
        $script:connection | Add-Member -MemberType ScriptMethod -Name Dispose -Value {
            $this.Disposed++
        }
        $fake = $script:connection
        InModuleScope Maester { Close-MtAnssiAdSharedLdapConnection }
        Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith ({ $fake }.GetNewClosure())
    }

    # One stand-in connection, as in Use-FakeConnection, without mocking the opening.
    function New-FakeConnection {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([scriptblock] $Respond)
        $connection = [PSCustomObject]@{
            Requests = [System.Collections.Generic.List[object]]::new()
            Disposed = 0
            Respond  = $Respond
        }
        $connection | Add-Member -MemberType ScriptMethod -Name SendRequest -Value {
            param($Request)
            $this.Requests.Add($Request)
            & $this.Respond $Request $this.Requests.Count
        }
        $connection | Add-Member -MemberType ScriptMethod -Name Dispose -Value {
            $this.Disposed++
        }
        $connection
    }

    # Hands out the given connections in order, one per opening, and keeps them in
    # $script:connections: the last one is handed out again once they are exhausted.
    function Use-SwitchingFakeConnection {
        param([object[]] $Connection)
        $script:connections = $Connection
        $holder = [PSCustomObject]@{ Fakes = $Connection; Index = 0 }
        InModuleScope Maester { Close-MtAnssiAdSharedLdapConnection }
        Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith ({
                $fake = $holder.Fakes[[Math]::Min($holder.Index, $holder.Fakes.Count - 1)]
                $holder.Index++
                $fake
            }.GetNewClosure())
    }

    function Search-Ldap {
        param([hashtable] $Parameter)
        if (-not $Parameter.ContainsKey('Evidence')) { $Parameter['Evidence'] = $script:evidence }
        InModuleScope Maester -Parameters @{ Splat = $Parameter } {
            param($Splat)
            , @(Search-MtAnssiAdLdap @Splat)
        }
    }

    # A response holding group CN=g,DC=x with one range of its members, such as 'member;range=0-1'.
    function New-RangeResponse {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Range, [string[]] $Member)
        $entry = New-FakeEntry -Dn 'CN=g,DC=x' -Value @{ "member;range=$Range" = $Member }
        New-FakeResponse -Entry @($entry)
    }

    $script:user = @{ Filter = '(objectClass=user)'; Attribute = @('sAMAccountName') }
    $script:group = @{ Filter = '(objectClass=group)'; Attribute = @('member') }
}

Describe 'Search-MtAnssiAdLdap' {
    Context 'connection details that are not usable' {
        It 'throws without opening a connection when the evidence is missing' {
            Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith { throw 'opened' }

            { Search-Ldap -Parameter (@{ Evidence = $null } + $user) } |
                Should -Throw '*ProtocolEvidence*'

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 0 -Exactly
        }
    }

    Context 'request' {
        It 'searches the subtree of the naming context by default, for the attributes asked' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter @{
                Filter = '(objectClass=computer)'; Attribute = @('name')
                BinaryAttribute = @('objectSid')
            }

            $request = $script:connection.Requests[0]
            $request.DistinguishedName | Should -Be 'DC=contoso,DC=com'
            $request.Filter | Should -Be '(objectClass=computer)'
            [string]$request.Scope | Should -Be 'Subtree'
            @($request.Attributes) | Should -Be @('name', 'objectSid')
        }

        It 'uses the search base and scope it is given' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter (@{
                    SearchBase = 'CN=Configuration,DC=contoso,DC=com'; Scope = 'OneLevel'
                } + $user)

            $request = $script:connection.Requests[0]
            $request.DistinguishedName | Should -Be 'CN=Configuration,DC=contoso,DC=com'
            [string]$request.Scope | Should -Be 'OneLevel'
        }

        It 'asks for pages of 1000 entries' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter $user

            $paging = @($script:connection.Requests[0].Controls).Where({
                    $_ -is [System.DirectoryServices.Protocols.PageResultRequestControl] })
            $paging.Count | Should -Be 1
            $paging[0].PageSize | Should -Be 1000
        }
    }

    Context 'security descriptor flags' {
        It 'asks for the owner, group and DACL with the SD flags control on every page' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                $cookie = [byte[]]@()
                if ($Number -eq 1) { $cookie = [byte[]]@(1) }
                New-FakeResponse -Cookie $cookie
            }

            $null = Search-Ldap -Parameter (@{ SecurityDescriptorFlags = 7 } + $user)

            $script:connection.Requests.Count | Should -Be 2
            foreach ($request in $script:connection.Requests) {
                $control = @($request.Controls).Where({
                        $_ -is [System.DirectoryServices.Protocols.SecurityDescriptorFlagControl] })
                $control.Count | Should -Be 1
                $control[0].Type | Should -Be '1.2.840.113556.1.4.801'
                [int]$control[0].SecurityMasks | Should -Be 7
            }
        }

        It 'asks for the owner alone when given 1' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter (@{ SecurityDescriptorFlags = 1 } + $user)

            $control = @($script:connection.Requests[0].Controls).Where({
                    $_ -is [System.DirectoryServices.Protocols.SecurityDescriptorFlagControl] })
            [int]$control[0].SecurityMasks | Should -Be 1
        }

        It 'sends no SD flags control when none is asked' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter $user

            @($script:connection.Requests[0].Controls).Where({
                    $_ -is [System.DirectoryServices.Protocols.SecurityDescriptorFlagControl]
                }).Count | Should -Be 0
        }

        It 'refuses <Value>, which <Why>' -ForEach @(
            @{ Value = 8; Why = 'asks for the SACL, readable only by administrators' }
            @{ Value = 15; Why = 'asks for the SACL among the other parts' }
            @{ Value = 0; Why = 'asks for nothing' }
        ) {
            Use-FakeConnection -Respond { New-FakeResponse }

            { Search-Ldap -Parameter (@{ SecurityDescriptorFlags = $Value } + $user) } |
                Should -Throw

            $script:connection.Requests.Count | Should -Be 0
        }
    }

    Context 'results' {
        It 'returns each entry with its distinguished name and its values as text' {
            Use-FakeConnection -Respond {
                New-FakeResponse -Entry @(
                    New-FakeEntry -Dn 'CN=alice,DC=contoso,DC=com' -Value @{
                        sAMAccountName = 'alice'; servicePrincipalName = @('http/a', 'http/b')
                    }
                )
            }

            $rows = Search-Ldap -Parameter $user

            $rows.Count | Should -Be 1
            $rows[0].DistinguishedName | Should -Be 'CN=alice,DC=contoso,DC=com'
            @($rows[0].Attribute['samaccountname']) | Should -Be @('alice')
            @($rows[0].Attribute['servicePrincipalName']) | Should -Be @('http/a', 'http/b')
        }

        It 'returns a binary attribute as bytes' {
            Use-FakeConnection -Respond {
                New-FakeResponse -Entry @(
                    New-FakeEntry -Dn 'CN=pc,DC=contoso,DC=com' -Value @{
                        objectSid = , [byte[]]@(1, 5, 0)
                    }
                )
            }

            $rows = Search-Ldap -Parameter @{
                Filter = '(objectClass=computer)'; Attribute = @(); BinaryAttribute = @('objectSid')
            }

            $value = @($rows[0].Attribute['objectSid'])
            $value.Count | Should -Be 1
            , $value[0] | Should -BeOfType [byte[]]
            $value[0] | Should -Be @(1, 5, 0)
        }

        It 'leaves out an attribute that the directory did not return' {
            Use-FakeConnection -Respond {
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=bob,DC=contoso,DC=com')
            }

            $rows = Search-Ldap -Parameter $user

            $rows[0].Attribute.ContainsKey('sAMAccountName') | Should -BeFalse
        }

        It 'reads every page and sends the cookie of the previous page' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -eq 1) {
                    return New-FakeResponse -Cookie 7, 8 -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
                }
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=b,DC=x')
            }

            $rows = Search-Ldap -Parameter $user

            @($rows.DistinguishedName) | Should -Be @('CN=a,DC=x', 'CN=b,DC=x')
            $paging = @($script:connection.Requests[1].Controls).Where({
                    $_ -is [System.DirectoryServices.Protocols.PageResultRequestControl] })
            [byte[]]$paging[0].Cookie | Should -Be @(7, 8)
        }

        It 'follows a ranged attribute to its end, with base searches on the entry' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                switch ($Number) {
                    1 { New-RangeResponse -Range '0-1' -Member 'm0', 'm1' }
                    2 { New-RangeResponse -Range '2-3' -Member 'm2', 'm3' }
                    default { New-RangeResponse -Range '4-*' -Member 'm4' }
                }
            }

            $rows = Search-Ldap -Parameter $group

            @($rows[0].Attribute['member']) | Should -Be @('m0', 'm1', 'm2', 'm3', 'm4')
            $rows[0].Attribute.Keys | Should -Not -Contain 'member;range=0-1'
            $follow = $script:connection.Requests[1]
            $follow.DistinguishedName | Should -Be 'CN=g,DC=x'
            [string]$follow.Scope | Should -Be 'Base'
            @($follow.Attributes) | Should -Be @('member;range=2-*')
            @($script:connection.Requests[2].Attributes) | Should -Be @('member;range=4-*')
        }
    }

    Context 'ranged attributes as the directory returns them' {
        It 'keeps every range of a binary attribute as bytes' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                $range = if ($Number -eq 1) { 'blob;range=0-0' } else { 'blob;range=1-*' }
                $bytes = if ($Number -eq 1) { [byte[]](1, 2) } else { [byte[]](200, 3) }
                $entry = New-FakeEntry -Dn 'CN=g,DC=x' -Value @{ $range = @(, $bytes) }
                New-FakeResponse -Entry @($entry)
            }

            $rows = Search-Ldap -Parameter @{
                Filter = '(objectClass=*)'; Attribute = @(); BinaryAttribute = @('blob')
            }

            $value = @($rows[0].Attribute['blob'])
            $value.Count | Should -Be 2
            , $value[0] | Should -BeOfType [byte[]]
            , $value[1] | Should -BeOfType [byte[]]
            $value[1] | Should -Be @(200, 3)
        }

        It 'keeps the ranged values when the empty plain attribute comes <Order>' -ForEach @(
            @{ Order = 'first'; PlainFirst = $true }
            @{ Order = 'last'; PlainFirst = $false }
        ) {
            $script:plainFirst = $PlainFirst
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -gt 1) { return New-RangeResponse -Range '2-*' -Member 'm2' }
                $value = [ordered]@{}
                if ($script:plainFirst) { $value['member'] = [string[]]@() }
                $value['member;range=0-1'] = [string[]]@('m0', 'm1')
                if (-not $script:plainFirst) { $value['member'] = [string[]]@() }
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=g,DC=x' -Value $value)
            }

            $rows = Search-Ldap -Parameter $group

            @($rows[0].Attribute['member']) | Should -Be @('m0', 'm1', 'm2')
        }

        It 'ignores an empty range next to the populated one, listed <Order>' -ForEach @(
            @{ Order = 'first'; EmptyFirst = $true }
            @{ Order = 'last'; EmptyFirst = $false }
        ) {
            $script:emptyFirst = $EmptyFirst
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                switch ($Number) {
                    1 { return New-RangeResponse -Range '0-1' -Member 'm0', 'm1' }
                    3 { return New-RangeResponse -Range '4-*' -Member 'm4' }
                }
                $value = [ordered]@{}
                if ($script:emptyFirst) { $value['member;range=2-*'] = [string[]]@() }
                $value['member;range=2-3'] = [string[]]@('m2', 'm3')
                if (-not $script:emptyFirst) { $value['member;range=2-*'] = [string[]]@() }
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=g,DC=x' -Value $value)
            }

            $rows = Search-Ldap -Parameter $group

            @($rows[0].Attribute['member']) | Should -Be @('m0', 'm1', 'm2', 'm3', 'm4')
        }

        It 'keeps the values of a range asked by name when an empty one comes <Order>' -ForEach @(
            @{ Order = 'first'; EmptyFirst = $true }
            @{ Order = 'last'; EmptyFirst = $false }
        ) {
            $script:emptyFirst = $EmptyFirst
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -gt 1) { return New-RangeResponse -Range '4-*' -Member 'm4' }
                $value = [ordered]@{}
                if ($script:emptyFirst) { $value['member;range=2-*'] = [string[]]@() }
                $value['member;range=2-3'] = [string[]]@('m2', 'm3')
                if (-not $script:emptyFirst) { $value['member;range=2-*'] = [string[]]@() }
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=g,DC=x' -Value $value)
            }
            $byRange = $group.Clone()
            $byRange['Attribute'] = @('member;range=2-*')

            $rows = Search-Ldap -Parameter $byRange

            @($rows[0].Attribute['member']) | Should -Be @('m2', 'm3', 'm4')
        }

        It 'gives no key for an attribute returned only as an empty range' {
            Use-FakeConnection -Respond {
                $value = @{ 'member;range=2-*' = [string[]]@() }
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=g,DC=x' -Value $value)
            }

            $rows = Search-Ldap -Parameter $group

            $rows[0].Attribute.ContainsKey('member') | Should -BeFalse
        }

        It 'keeps an empty plain attribute as an empty value list' {
            Use-FakeConnection -Respond {
                $value = @{ 'member' = [string[]]@() }
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=g,DC=x' -Value $value)
            }

            $rows = Search-Ldap -Parameter $group

            $rows[0].Attribute.ContainsKey('member') | Should -BeTrue
            @($rows[0].Attribute['member']).Count | Should -Be 0
        }

        It 'throws when a continuation returns ranges without any value' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -eq 1) { return New-RangeResponse -Range '0-1' -Member 'm0', 'm1' }
                $entry = New-FakeEntry -Dn 'CN=g,DC=x' -Value @{
                    'member;range=2-*' = [string[]]@()
                }
                New-FakeResponse -Entry @($entry)
            }

            { Search-Ldap -Parameter $group } | Should -Throw '*did not return the values*'
        }

        It 'throws when a continuation returns two populated ranges' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -eq 1) { return New-RangeResponse -Range '0-1' -Member 'm0', 'm1' }
                if ($Number -gt 2) { return New-RangeResponse -Range '4-*' -Member 'm4' }
                $entry = New-FakeEntry -Dn 'CN=g,DC=x' -Value ([ordered]@{
                        'member;range=2-3' = [string[]]@('m2', 'm3')
                        'member;range=2-*' = [string[]]@('m2', 'm3', 'm4')
                    })
                New-FakeResponse -Entry @($entry)
            }

            { Search-Ldap -Parameter $group } | Should -Throw '*did not return the values*'
        }
    }

    Context 'shared connection' {
        It 'opens once and reuses the connection for the next search on the same endpoint' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter $user
            $null = Search-Ldap -Parameter $user

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 1 -Exactly
            $script:connection.Requests.Count | Should -Be 2
            $script:connection.Disposed | Should -Be 0
        }

        It 'opens a new connection for a new evidence object with the same values' {
            Use-FakeConnection -Respond { New-FakeResponse }
            $null = Search-Ldap -Parameter $user
            $other = [PSCustomObject]@{
                ResolvedServer       = 'dc1.contoso.com'
                TlsMode              = 'Ldaps'
                SkipCertificateCheck = $false
                DefaultNamingContext = 'DC=contoso,DC=com'
            }
            $null = Search-Ldap -Parameter @{ Evidence = $other; Filter = '(objectClass=user)'
                Attribute = @('sAMAccountName') }

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 2 -Exactly
            $script:connection.Disposed | Should -Be 1
        }

        It 'retries after a transport failure while opening the connection' {
            $fake = New-FakeConnection -Respond {
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
            }
            $holder = [PSCustomObject]@{ Fake = $fake; Calls = 0 }
            InModuleScope Maester { Close-MtAnssiAdSharedLdapConnection }
            Mock Open-MtAnssiAdLdapConnection -ModuleName Maester -MockWith ({
                    $holder.Calls += 1
                    if ($holder.Calls -eq 1) {
                        throw [System.DirectoryServices.Protocols.LdapException]::new(
                            81, 'The server is down.')
                    }
                    $holder.Fake
                }.GetNewClosure())

            $rows = Search-Ldap -Parameter $user

            @($rows.DistinguishedName) | Should -Be @('CN=a,DC=x')
            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 2 -Exactly
        }

        It 'disposes of the connection and opens a new one when the endpoint changes' {
            $script:connections = @(
                New-FakeConnection -Respond { New-FakeResponse }
                New-FakeConnection -Respond { New-FakeResponse }
            )
            Use-SwitchingFakeConnection -Connection $script:connections
            $other = [PSCustomObject]@{
                ResolvedServer = 'dc2.contoso.com'; TlsMode = 'Ldaps'
                SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
            }

            $otherSearch = @{ Evidence = $other; Filter = '(objectClass=user)'
                Attribute = @('sAMAccountName') }
            $null = Search-Ldap -Parameter $user
            $null = Search-Ldap -Parameter $otherSearch

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 2 -Exactly
            $script:connections[0].Disposed | Should -Be 1
            $script:connections[1].Disposed | Should -Be 0
            $script:connections[1].Requests.Count | Should -Be 1
        }

        It 'retries once on a fresh connection after a transport failure' {
            $down = {
                throw [System.DirectoryServices.Protocols.LdapException]::new(
                    81, 'The server is down.')
            }
            $script:connections = @(
                New-FakeConnection -Respond $down
                New-FakeConnection -Respond {
                    New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
                }
            )
            Use-SwitchingFakeConnection -Connection $script:connections

            $rows = Search-Ldap -Parameter $user

            @($rows.DistinguishedName) | Should -Be @('CN=a,DC=x')
            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 2 -Exactly
            $script:connections[0].Disposed | Should -Be 1
            $script:connections[0].Requests.Count | Should -Be 1
            $script:connections[1].Disposed | Should -Be 0
            $script:connections[1].Requests.Count | Should -Be 1
        }

        It 'retries a paged search from page one, without keeping rows of the failed attempt' {
            $first = New-FakeConnection -Respond {
                if ($args[1] -eq 1) {
                    New-FakeResponse -Cookie 7, 8 -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
                } else {
                    throw [System.DirectoryServices.Protocols.LdapException]::new(
                        81, 'The server is down.')
                }
            }
            $second = New-FakeConnection -Respond {
                New-FakeResponse -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
            }
            Use-SwitchingFakeConnection -Connection @($first, $second)

            $rows = Search-Ldap -Parameter $user

            @($rows.DistinguishedName) | Should -Be @('CN=a,DC=x')
            $first.Disposed | Should -Be 1
            $first.Requests.Count | Should -Be 2
            $second.Requests.Count | Should -Be 1
        }

        It 'throws after a second transport failure, and drops both connections' {
            $down = {
                throw [System.DirectoryServices.Protocols.LdapException]::new(
                    81, 'The server is down.')
            }
            $script:connections = @(
                New-FakeConnection -Respond $down
                New-FakeConnection -Respond $down
            )
            Use-SwitchingFakeConnection -Connection $script:connections

            { Search-Ldap -Parameter $user } | Should -Throw '*server is down*'

            Should -Invoke Open-MtAnssiAdLdapConnection -ModuleName Maester -Times 2 -Exactly
            $script:connections[0].Disposed | Should -Be 1
            $script:connections[1].Disposed | Should -Be 1
            $script:connections[1].Requests.Count | Should -Be 1
        }
    }

    Context 'search that fails' {
        It 'keeps the shared connection after the search, without disposing of it' {
            Use-FakeConnection -Respond { New-FakeResponse }

            $null = Search-Ldap -Parameter $user

            $script:connection.Disposed | Should -Be 0
        }

        It 'throws and keeps the connection when the request fails without losing it' {
            Use-FakeConnection -Respond { throw 'The LDAP server is unavailable.' }

            { Search-Ldap -Parameter $user } | Should -Throw '*server is unavailable*'

            $script:connection.Disposed | Should -Be 0
        }

        It 'throws, not a partial answer, when a page ends with <Code>' -ForEach @(
            @{ Code = 'SizeLimitExceeded' }
            @{ Code = 'InsufficientAccessRights' }
        ) {
            $script:code = $Code
            Use-FakeConnection -Respond {
                New-FakeResponse -ResultCode $script:code -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
            }

            { Search-Ldap -Parameter $user } | Should -Throw "*$Code*"

            $script:connection.Disposed | Should -Be 0
        }

        It 'throws, not the rows of the first page, when a later page fails' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -eq 2) { throw 'The LDAP server is unavailable.' }
                New-FakeResponse -Cookie 1 -Entry @(New-FakeEntry -Dn 'CN=a,DC=x')
            }
            $script:rows = $null

            { $script:rows = Search-Ldap -Parameter $user } | Should -Throw '*unavailable*'

            $script:rows | Should -BeNullOrEmpty
            $script:connection.Disposed | Should -Be 0
        }

        It 'throws when a range of a ranged attribute cannot be read' {
            Use-FakeConnection -Respond {
                param($Request, $Number)
                [void]$Request
                if ($Number -eq 2) {
                    return New-FakeResponse -ResultCode 'InsufficientAccessRights'
                }
                New-RangeResponse -Range '0-1' -Member 'm0', 'm1'
            }

            { Search-Ldap -Parameter $group } |
                Should -Throw '*InsufficientAccessRights*'

            $script:connection.Disposed | Should -Be 0
        }
    }

    AfterAll {
        InModuleScope Maester { Close-MtAnssiAdSharedLdapConnection }
    }
}
