BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.009.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcResourceDelegation {
        InModuleScope Maester { Test-MtAnssiAdDcResourceDelegation }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:attribute = 'msDS-AllowedToActOnBehalfOfOtherIdentity'

    function Get-ComputerFixture {
        param([string] $Name = 'DC1', [int] $Uac = 532480, [int] $Group = 516)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
        }
    }

    function ConvertTo-BinarySid {
        param([string] $Sid)
        $parts = $Sid -split '-'
        $bytes = [System.Collections.Generic.List[byte]]::new()
        $bytes.Add([byte]$parts[1])
        $bytes.Add([byte]($parts.Count - 3))
        $authority = [uint64]$parts[2]
        for ($shift = 40; $shift -ge 0; $shift -= 8) {
            $bytes.Add([byte](($authority -shr $shift) -band 0xff))
        }
        for ($index = 3; $index -lt $parts.Count; $index++) {
            $bytes.AddRange([BitConverter]::GetBytes([uint32]$parts[$index]))
        }
        , $bytes.ToArray()
    }

    function ConvertTo-BinaryDescriptor {
        param([object[]] $Ace = @(), [switch] $NoDacl)
        $header = [System.Collections.Generic.List[byte]]::new()
        $header.AddRange([byte[]](1, 0, 4, 0x80))
        $owner = ConvertTo-BinarySid -Sid 'S-1-5-32-544'
        $header.AddRange([BitConverter]::GetBytes([uint32]20))
        $header.AddRange([BitConverter]::GetBytes([uint32]0))
        $header.AddRange([BitConverter]::GetBytes([uint32]0))
        $daclOffset = if ($NoDacl) { 0 } else { 20 + $owner.Length }
        $header.AddRange([BitConverter]::GetBytes([uint32]$daclOffset))
        $header.AddRange($owner)
        if (-not $NoDacl) {
            $entries = [System.Collections.Generic.List[byte]]::new()
            foreach ($item in $Ace) {
                [byte[]] $sidBytes = if ($item.ContainsKey('Sid') -and $item.Sid) {
                    ConvertTo-BinarySid -Sid $item.Sid
                } else {
                    0, 0, 0, 0, 0, 0, 0, 0
                }
                $mask = if ($item.ContainsKey('Mask')) { $item.Mask } else { 0x000F01FF }
                $flags = if ($item.ContainsKey('Flags')) { $item.Flags } else { 0 }
                [byte[]] $objBytes = if ($item.ContainsKey('ObjectType') -and $item.ObjectType) {
                    $b = [System.Collections.Generic.List[byte]]::new()
                    $b.AddRange([BitConverter]::GetBytes([uint32]1))
                    $b.AddRange(([guid]::new($item.ObjectType)).ToByteArray())
                    $b.ToArray()
                } else {
                    @()
                }
                $entries.Add([byte]$item.Type)
                $entries.Add([byte]$flags)
                $entries.AddRange([BitConverter]::GetBytes(
                        [uint16](8 + $objBytes.Length + $sidBytes.Length)))
                $entries.AddRange([BitConverter]::GetBytes([uint32]$mask))
                if ($objBytes.Length -gt 0) { $entries.AddRange($objBytes) }
                $entries.AddRange($sidBytes)
            }
            $header.AddRange([byte[]](2, 0))
            $header.AddRange([BitConverter]::GetBytes([uint16](8 + $entries.Count)))
            $header.AddRange([BitConverter]::GetBytes([uint16]$Ace.Count))
            $header.AddRange([byte[]](0, 0))
            $header.AddRange($entries)
        }
        , $header.ToArray()
    }

    $script:defaultDescriptor = ConvertTo-BinaryDescriptor -Ace @(
        @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1201' }
    )

    # An object with the attribute, as the pack's own search returns it: the descriptor as bytes.
    # An empty name leaves sAMAccountName out.
    function Get-Row {
        param(
            [AllowEmptyString()] [string] $Name = 'DC1$',
            [string] $Dn = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com',
            [AllowNull()] [byte[]] $Descriptor = $script:defaultDescriptor,
            [switch] $EmptyAttribute
        )
        $values = @{ $script:attribute = @(, $Descriptor) }
        if ($EmptyAttribute) { $values[$script:attribute] = @() }
        if ($Name) { $values['sAMAccountName'] = @($Name) }
        [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = $values }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(
                (Get-ComputerFixture), (Get-ComputerFixture -Name 'RO1' -Uac 83890176 -Group 521)),
            [AllowNull()] [object[]] $Row = @(
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com'),
            [object[]] $User = @(Get-FixtureObject -Name 'alice' -Rid '1100'),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [AllowNull()] [object] $Configuration = [PSCustomObject]@{ DsHeuristics = '000' }
        )
        Use-PrivilegedAd -User $User -Computer $Computer -Member $Member -Extra @{
            Configuration     = $Configuration
            DomainControllers = @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDcResourceDelegation' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when only other servers have the attribute' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'passes when no object has the attribute' {
            Use-Ad -Row @()

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'fails for a <Label>' -ForEach @(
            @{ Label = 'writable domain controller'; Name = 'DC1' }
            @{ Label = 'read-only domain controller'; Name = 'RO1' }
        ) {
            Use-Ad -Row @(Get-Row -Name "$Name`$" `
                    -Dn "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com")

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }

        It 'fails for the krbtgt account <Name>' -ForEach @(
            @{ Name = 'krbtgt' }, @{ Name = 'krbtgt_1234' }
        ) {
            Use-Ad -Row @(Get-Row -Name $Name -Dn "CN=$Name,CN=Users,DC=contoso,DC=com")

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }

        It 'does not take <Name> for a krbtgt account' -ForEach @(
            @{ Name = 'krbtgt_app' }, @{ Name = 'krbtgt_' }, @{ Name = 'krbtgt_12a' }
            @{ Name = 'krbtgt_1.2' }, @{ Name = "krbtgt_12`n" }
        ) {
            Use-Ad -Row @(Get-Row -Name $Name -Dn "CN=$Name,CN=Users,DC=contoso,DC=com")

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'is skipped when the name of an object that is no domain controller was not read' {
            Use-Ad -Row @(
                Get-Row -Name '' -Dn 'CN=krbtgt,CN=Users,DC=contoso,DC=com'
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com'
            )

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 objects with msDS-AllowedToAct\w+ could ' +
                'not be assessed' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'fails and counts an object whose name was not read beside a finding' {
            Use-Ad -Row @((Get-Row), (Get-Row -Name '' -Dn 'CN=x,CN=Users,DC=contoso,DC=com'))

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 privileged accounts allow' -and
                $Result -match '1 of 2 objects with msDS-AllowedToAct\w+ could not be assessed'
            }
        }

        It 'reports a domain controller whose account name was not read' {
            Use-Ad -Row @(Get-Row -Name '')

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'could not be assessed'
            }
        }

        It 'joins a domain controller without regard to case' {
            Use-Ad -Row @(Get-Row -Dn 'cn=dc1,ou=domain controllers,dc=contoso,dc=com')

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }
    }

    Context 'privileged accounts' {
        It 'fails for a privileged user and names the group' {
            Use-Ad -Row @(Get-Row -Name 'alice' -Dn 'cn=ALICE,cn=Users,dc=contoso,dc=com')

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $expected = 'alice'
                $Result -match "\| $expected \| User privileged through Domain Admins \| " +
                'S-1-5-21-1-2-3-1201 \|'
            }
        }

        It 'states the limit when Schema Admins was taken as empty' {
            Use-Ad -Member @{ 'Domain Admins' = @('alice'); 'Schema Admins' = $null }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'taken as empty' }
        }

        It 'fails for a privileged computer that is not a domain controller' {
            $server = Get-ComputerFixture -Name 'SRV1' -Uac 4096 -Group 515
            Use-Ad -Computer @((Get-ComputerFixture), $server) `
                -Row @(Get-Row -Name 'SRV1$' -Dn $server.DistinguishedName) `
                -Member @{ 'Domain Admins' = @('alice', $server.DistinguishedName) }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }

        It '<Verdict> when the list of privileged accounts is incomplete and <Label>' -ForEach @(
            @{ Verdict = 'is skipped'; Label = 'another account allows it'; Kind = 'Other' }
            @{ Verdict = 'passes'; Label = 'no account allows it'; Kind = 'None' }
            @{ Verdict = 'fails'; Label = 'a domain controller allows it'; Kind = 'Dc' }
        ) {
            $parameters = @{ Member = @{
                    'Domain Admins' = @('alice'); Administrators = @('CN=EA,DC=root,DC=com') } }
            if ($Kind -eq 'None') { $parameters.Row = @() }
            if ($Kind -eq 'Dc') { $parameters.Row = @(Get-Row) }
            $expected = @{ Other = $null; None = $true; Dc = $false }[$Kind]
            $note = $Kind -ne 'None'
            Use-Ad @parameters

            Test-MtAnssiAdDcResourceDelegation | Should -Be $expected
            Should -Invoke @script:detail -ParameterFilter {
                ("$Result$SkippedCustomReason" -match 'may be incomplete') -eq $note
            }
        }
    }

    Context 'name not read and list of privileged accounts incomplete' {
        It '<Verdict> with both reasons' -ForEach @(
            @{ Verdict = 'is skipped'; Finding = $false; Expected = $null }
            @{ Verdict = 'fails'; Finding = $true; Expected = $false }
        ) {
            $unnamed = Get-Row -Dn 'CN=X,OU=Servers,DC=contoso,DC=com'
            $unnamed.Attribute.Remove('sAMAccountName')
            $rows = @($unnamed)
            if ($Finding) { $rows += Get-Row }
            Use-Ad -Row $rows -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,DC=root,DC=com') }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match '1 of . objects with' -and
                "$Result$SkippedCustomReason" -match 'privileged accounts may be incomplete'
            }
        }
    }

    Context 'result text' {
        It 'names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 2 domain controllers, nor a krbtgt account' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'says in the pass text that domain controllers of other domains are not read' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'their domain controllers were not read: ' +
                'run the pack there'
            }
        }

        It 'lists the accounts with their type, allowed principals, and descriptor size, escaped' {
            Use-Ad -Row @(
                Get-Row
                Get-Row -Name 'RO1$' -Dn 'CN=RO1,OU=Domain Controllers,DC=contoso,DC=com'
                Get-Row -Name 'krbtgt_9' -Dn 'CN=krbtgt_9,CN=Users,DC=contoso,DC=com'
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com'
            )

            Test-MtAnssiAdDcResourceDelegation

            $size = $script:defaultDescriptor.Length
            Should -Invoke @script:detail -ParameterFilter {
                $sid = 'S-1-5-21-1-2-3-1201'
                $Result -match '3 privileged accounts allow resource-based' -and
                $Result -match "RO1\$ \| Read-only domain controller \| $sid \| $size \|" -and
                $Result -match "DC1\$ \| Writable domain controller \| $sid \| $size \|" -and
                $Result -match "krbtgt\\_9 \| krbtgt account \| $sid \| $size \|" -and
                $Result -notmatch 'APP1' -and
                $Result -match 'Allowed principals'
            }
        }
    }

    Context 'security descriptor parsing' {
        It 'resolves allowed principals from Users, Computers, Groups, well-known and raw SIDs' {
            $app = Get-ComputerFixture -Name 'APP1' -Uac 4096 -Group 515
            $app | Add-Member -NotePropertyName 'SamAccountName' -NotePropertyValue 'APP1$'
            $app | Add-Member -NotePropertyName 'Sid' -NotePropertyValue ([PSCustomObject]@{
                Value = 'S-1-5-21-1-2-3-2001'
            })
            $sd = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100' }
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-2001' }
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-512' }
                @{ Type = 0; Sid = 'S-1-1-0' }
                @{ Type = 0; Sid = 'S-1-5-21-9-9-9-9999' }
            )
            Use-Ad -Computer @((Get-ComputerFixture), $app) -Row @(Get-Row -Descriptor $sd)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $expected = 'alice, APP1\$, Domain Admins, Everyone, S-1-5-21-9-9-9-9999'
                $Result -match "\| DC1\$ \| Writable domain controller \| $expected \|"
            }
        }

        It 'ignores a descriptor with an empty DACL' {
            $emptyDacl = ConvertTo-BinaryDescriptor -Ace @()
            Use-Ad -Row @(Get-Row -Descriptor $emptyDacl)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'ignores a descriptor with a Deny-only DACL' {
            $denyOnly = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 1; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x000F01FF }
            )
            Use-Ad -Row @(Get-Row -Descriptor $denyOnly)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'ignores an Allow ACE with WriteProperty only' {
            $writeProp = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x20 }
            )
            Use-Ad -Row @(Get-Row -Descriptor $writeProp)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'ignores an Allow ACE with GenericExecute only' {
            $execOnly = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x20000000 }
            )
            Use-Ad -Row @(Get-Row -Descriptor $execOnly)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'ignores an Allow ACE with a non-empty ObjectType GUID' {
            $objectAce = ConvertTo-BinaryDescriptor -Ace @(
                @{
                    Type       = 5
                    Sid        = 'S-1-5-21-1-2-3-1100'
                    Mask       = 0x100
                    ObjectType = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
                }
            )
            Use-Ad -Row @(Get-Row -Descriptor $objectAce)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'ignores a GenericAll Allow ACE cancelled by an earlier 0x100-only Deny ACE' {
            $cancelled = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 1; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x100 }
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x10000000 }
            )
            Use-Ad -Row @(Get-Row -Descriptor $cancelled)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'skips when a descriptor contains an Other ACE and no effective Allow' {
            $otherAce = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 2; Mask = 0x100 }
            )
            Use-Ad -Row @(Get-Row -Descriptor $otherAce)

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 objects with msDS-AllowedToAct\w+ could ' +
                'not be assessed'
            }
        }

        It 'does not skip for TargetGap when another account has a valid empty DACL' {
            $emptyDacl = ConvertTo-BinaryDescriptor -Ace @()
            Use-Ad -Row @(
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com' `
                    -Descriptor $emptyDacl
            ) -Member @{
                'Domain Admins' = @('alice')
                Administrators  = @('CN=EA,DC=root,DC=com')
            }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'may be incomplete'
            }
        }

        It 'ignores an Allow ACE cancelled by an earlier Deny ACE' {
            $cancelled = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 1; Sid = 'S-1-1-0'; Mask = 0x000F01FF }
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x000F01FF }
            )
            Use-Ad -Row @(Get-Row -Descriptor $cancelled)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'does not list an Allow ACE that an earlier group Deny may cancel' {
            $groupDenied = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 1; Sid = 'S-1-5-21-1-2-3-512'; Mask = 0x100 }
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x000F01FF }
            )
            Use-Ad -Row @(Get-Row -Descriptor $groupDenied)

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be assessed' -and
                $SkippedCustomReason -match 'deny entry for a group'
            }
        }

        It 'still fails for a settled Allow ACE before a group Deny and a later unsettled Allow' {
            $mixed = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x000F01FF }
                @{ Type = 1; Sid = 'S-1-5-21-1-2-3-512'; Mask = 0x100 }
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1201'; Mask = 0x000F01FF }
            )
            Use-Ad -Row @(Get-Row -Descriptor $mixed)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| DC1\$ \| Writable domain controller \| alice \|' -and
                $Result -match 'deny entry for a group may cancel an allowed account'
            }
        }

        It 'still reports an Allow ACE when a Deny ACE follows it' {
            $notCancelled = ConvertTo-BinaryDescriptor -Ace @(
                @{ Type = 0; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x000F01FF }
                @{ Type = 1; Sid = 'S-1-5-21-1-2-3-1100'; Mask = 0x000F01FF }
            )
            Use-Ad -Row @(Get-Row -Descriptor $notCancelled)

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| DC1\$ \| Writable domain controller \| alice \|'
            }
        }

        It 'skips when a privileged target has corrupt descriptor and no other finding' {
            Use-Ad -Row @(Get-Row -Descriptor ([byte[]](1, 0, 4, 128, 20, 0, 0, 0)))

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 objects with msDS-AllowedToAct\w+ could ' +
                'not be assessed'
            }
        }

        It 'skips when descriptor bytes are missing and no other finding exists' {
            Use-Ad -Row @(Get-Row -EmptyAttribute)

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 objects with msDS-AllowedToAct\w+ could ' +
                'not be assessed'
            }
        }

        It 'fails and notes an unparseable descriptor when another finding exists' {
            Use-Ad -Row @(
                Get-Row
                Get-Row -Name 'RO1$' -Dn 'CN=RO1,OU=Domain Controllers,DC=contoso,DC=com' `
                    -Descriptor ([byte[]](1, 0, 4, 128))
            )

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 privileged accounts allow' -and
                $Result -match '1 of 2 objects with msDS-AllowedToAct\w+ could not be assessed'
            }
        }
    }

    Context 'data requested' {
        It 'reads the objects that have the attribute, the descriptor as bytes' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq "($script:attribute=*)" -and
                ($Attribute -join ',') -eq 'sAMAccountName' -and
                ($BinaryAttribute -join ',') -eq $script:attribute
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped when List Object mode is on and no finding exists' {
            Use-Ad -Configuration ([PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode is enabled'
            }
        }

        It 'fails with the note when List Object mode is on and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration ([PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is enabled'
            }
        }

        It 'includes List Object mode note even when Users were not returned' {
            Use-Ad -User $null -Row @(Get-Row) -Configuration (
                [PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Configuration was not returned and no finding exists' {
            Use-Ad -Configuration $null

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'did not return the Configuration partition'
            }
        }

        It 'fails with the note when Configuration was not returned and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration $null

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics is unset' {
            Use-Ad -Configuration ([PSCustomObject]@{ DsHeuristics = $null })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'List Object mode'
            }
        }

        It 'fails without a List Object note when dSHeuristics is unset and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration ([PSCustomObject]@{ DsHeuristics = $null })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'List Object mode'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the domain controller entries were not returned' {
            $state = [PSCustomObject]@{
                Computers = @(Get-ComputerFixture); DomainControllers = $null
                ProtocolEvidence = $script:evidence
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped, not thrown, when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Computers, DomainControllers not returned'
            }
        }

        It 'is skipped when no domain controller account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Uac 4096 -Group 515)

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Size limit.' }

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Size limit\.' -and
                $SkippedCustomReason -match 'CONTOSO'
            }
        }
    }
}
