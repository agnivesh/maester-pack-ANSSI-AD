BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    function Get-Row {
        param([AllowNull()] [object] $Descriptor, [switch] $NoDescriptor)
        $attribute = @{ name = @('AdminSDHolder'); objectClass = @('top', 'container') }
        if (-not $NoDescriptor) { $attribute['nTSecurityDescriptor'] = @(, [byte[]]$Descriptor) }
        [PSCustomObject]@{
            DistinguishedName = 'CN=AdminSDHolder,CN=System,DC=contoso,DC=com'
            Attribute         = $attribute
        }
    }

    function ConvertFrom-Row {
        param([object] $Row, [switch] $OwnerOnly)
        InModuleScope Maester -Parameters @{ Row = $Row; OwnerOnly = [bool]$OwnerOnly } {
            param($Row, $OwnerOnly)
            ConvertFrom-MtAnssiAdSecurityRow -Row $Row -OwnerOnly:$OwnerOnly
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdSecurityRow' {
    It 'returns the name, classes, owner and DACL entries of the object' {
        $descriptor = ConvertTo-BinaryDescriptor -Owner 'S-1-5-21-1-2-3-512' -Ace @(
            @{ Type = 0; Sid = 'S-1-5-11'; Flags = 0; Mask = 0x20094 })

        $result = ConvertFrom-Row -Row (Get-Row -Descriptor $descriptor)

        $result.DistinguishedName | Should -BeExactly 'CN=AdminSDHolder,CN=System,DC=contoso,DC=com'
        $result.Name | Should -BeExactly 'AdminSDHolder'
        @($result.ObjectClass) | Should -Be @('top', 'container')
        $result.OwnerSid | Should -BeExactly 'S-1-5-21-1-2-3-512'
        @($result.Ace).Count | Should -Be 1
        $result.Ace[0].Sid | Should -BeExactly 'S-1-5-11'
        $result.Problem | Should -BeNullOrEmpty
        $result.Attribute['name'] | Should -Be 'AdminSDHolder'
    }

    It 'returns an empty DACL as no entries, not as an unread one' {
        $result = ConvertFrom-Row -Row (Get-Row -Descriptor (ConvertTo-BinaryDescriptor))

        $null -eq $result.Ace | Should -Be $false
        @($result.Ace).Count | Should -Be 0
        $result.Problem | Should -BeNullOrEmpty
    }

    It 'marks the object not assessed when the server returned no descriptor' {
        $result = ConvertFrom-Row -Row (Get-Row -NoDescriptor)

        $null -eq $result.Ace | Should -Be $true
        $result.OwnerSid | Should -BeNullOrEmpty
        $result.Problem | Should -BeLike '*security descriptor was not returned*'
    }

    It 'marks the object not assessed when the descriptor <Name>' -ForEach @(
        @{ Name = 'is cut short'; Kind = 'short' }
        @{ Name = 'points its DACL outside itself'; Kind = 'dacl' }
        @{ Name = 'holds no DACL'; Kind = 'nodacl' }
        @{ Name = 'is empty'; Kind = 'empty' }
    ) {
        $bytes = ConvertTo-BinaryDescriptor -Ace @(@{ Type = 0; Sid = 'S-1-5-11'; Flags = 0 })
        switch ($Kind) {
            'short' { $bytes = [byte[]]$bytes[0..($bytes.Length - 5)] }
            'dacl' { [BitConverter]::GetBytes([uint32]4000).CopyTo($bytes, 16) }
            'nodacl' { $bytes[2] = 0 }
            'empty' { $bytes = [byte[]]@() }
        }

        $result = ConvertFrom-Row -Row (Get-Row -Descriptor $bytes)

        $null -eq $result.Ace | Should -Be $true
        $result.OwnerSid | Should -BeNullOrEmpty
        $result.Problem | Should -BeLike 'The security descriptor cannot be read: ?*'
    }

    It 'reads only the owner when asked, without a DACL' {
        $descriptor = ConvertTo-BinaryDescriptor -Owner 'S-1-5-18'
        $descriptor[2] = 0

        $result = ConvertFrom-Row -Row (Get-Row -Descriptor $descriptor) -OwnerOnly

        $result.OwnerSid | Should -BeExactly 'S-1-5-18'
        $result.Problem | Should -BeNullOrEmpty
        $null -eq $result.Ace | Should -Be $true
    }

    It 'marks the object not assessed when a full descriptor names no owner' {
        $descriptor = ConvertTo-BinaryDescriptor -Ace @(@{ Type = 0; Sid = 'S-1-5-11'; Flags = 0 })
        [BitConverter]::GetBytes([uint32]0).CopyTo($descriptor, 4)

        $result = ConvertFrom-Row -Row (Get-Row -Descriptor $descriptor)

        $result.OwnerSid | Should -BeNullOrEmpty
        $null -eq $result.Ace | Should -Be $true
        $result.Problem | Should -BeLike '*names no owner*'
    }

    It 'marks the object not assessed when its objectClass was not returned' {
        $row = Get-Row -Descriptor (ConvertTo-BinaryDescriptor)
        $row.Attribute.Remove('objectClass')

        $result = ConvertFrom-Row -Row $row

        $null -eq $result.Ace | Should -Be $true
        $result.Problem | Should -BeLike '*objectClass*'
    }

    It 'keeps the DACL of an unknown class, <Want> when it has <Name>' -ForEach @(
        @{ Name = 'a property write on an object type'; Want = 'not assessed'
            Ace = @{ Type = 5; Mask = 0x20; Flags = 0 } }
        @{ Name = 'the right to change the permissions on an object type'; Want = 'not assessed'
            Ace = @{ Type = 5; Mask = 0x40000; Flags = 0 } }
        @{ Name = 'the right to change the owner on an object type'; Want = 'not assessed'
            Ace = @{ Type = 5; Mask = 0x80000; Flags = 0 } }
        @{ Name = 'generic all on an object type'; Want = 'not assessed'
            Ace = @{ Type = 5; Mask = 0x10000000; Flags = 0 } }
        @{ Name = 'generic write on an object type'; Want = 'not assessed'
            Ace = @{ Type = 5; Mask = 0x40000000; Flags = 0 } }
        @{ Name = 'full control on a class of Exchange'; Want = 'assessed'
            Ace = @{ Type = 5; Mask = 0xF01FF; Flags = 2
                ObjectType = '018849b0-a981-11d2-a9ff-00c04f8eedd8' } }
        @{ Name = 'full control on the class user'; Want = 'assessed'
            Ace = @{ Type = 5; Mask = 0xF01FF; Flags = 2
                ObjectType = 'bf967aba-0de6-11d0-a285-00aa003049e2' } }
        @{ Name = 'a write of a known attribute'; Want = 'assessed'
            Ace = @{ Type = 5; Mask = 0x20; Flags = 0
                ObjectType = 'bf9679c0-0de6-11d0-a285-00aa003049e2' } }
        @{ Name = 'a write of a property set'; Want = 'assessed'
            Ace = @{ Type = 5; Mask = 0x20; Flags = 0
                ObjectType = '77b5b886-944a-11d1-aebd-0000f80367c1' } }
        @{ Name = 'such a write for children only'; Want = 'assessed'
            Ace = @{ Type = 5; Mask = 0x20; Flags = 8 } }
        @{ Name = 'such a deny'; Want = 'assessed'; Ace = @{ Type = 6; Mask = 0x20; Flags = 0 } }
        @{ Name = 'a read of an object type'; Want = 'assessed'
            Ace = @{ Type = 5; Mask = 0x10; Flags = 0 } }
    ) {
        $entry = $Ace.Clone()
        $entry.Sid = 'S-1-5-11'
        if (-not $entry.ObjectType) {
            $entry.ObjectType = '11111111-2222-3333-4444-555555555555'
        }
        $row = Get-Row -Descriptor (ConvertTo-BinaryDescriptor -Ace @(
                $entry, @{ Type = 0; Sid = 'S-1-5-11'; Flags = 0; Mask = 0x40000 }))
        $row.Attribute['objectClass'] = @('top', 'contosoThing')

        $result = ConvertFrom-Row -Row $row

        [bool]$result.Problem | Should -Be ($Want -eq 'not assessed')
        @($result.Ace).Count | Should -Be 2
        if ($Want -eq 'not assessed') { $result.Problem | Should -BeLike '*contosoThing*' }
    }

    It 'knows the class of a dynamic distribution list, so that full control on it counts' {
        $row = Get-Row -Descriptor (ConvertTo-BinaryDescriptor -Ace @(@{
                    Type = 5; Sid = 'S-1-5-11'; Flags = 0; Mask = 0xF01FF
                    ObjectType = '018849b0-a981-11d2-a9ff-00c04f8eedd8' }))
        $row.Attribute['objectClass'] = @('top', 'msExchDynamicDistributionList')

        $object = ConvertFrom-Row -Row $row

        $object.Problem | Should -BeNullOrEmpty
        $rows = InModuleScope Maester -Parameters @{ Object = $object } {
            param($Object)
            $trusted = [System.Collections.Generic.HashSet[string]]::new([string[]]@('S-1-5-18'))
            @(Get-MtAnssiAdAceControl -Object @($Object) -TrustedSid $trusted)
        }
        @($rows.Control) | Should -Contain 'GenericAll'
    }

    It 'takes the name from the distinguished name when it was not returned: <Dn>' -ForEach @(
        @{ Dn = 'CN=Web Server,CN=x'; Want = 'Web Server' }
        @{ Dn = 'CN=a\,b\5Cc,CN=x'; Want = 'a,b\c' }
    ) {
        $row = Get-Row -Descriptor (ConvertTo-BinaryDescriptor)
        $row.Attribute.Remove('name')
        $row.DistinguishedName = $Dn

        (ConvertFrom-Row -Row $row).Name | Should -BeExactly $Want
    }

    It 'reads the owner alone without objectClass' {
        $row = Get-Row -Descriptor (ConvertTo-BinaryDescriptor -Owner 'S-1-5-18')
        $row.Attribute.Remove('objectClass')

        $result = ConvertFrom-Row -Row $row -OwnerOnly

        $result.OwnerSid | Should -BeExactly 'S-1-5-18'
        $result.Problem | Should -BeNullOrEmpty
    }

    It 'marks the owner not read when the descriptor names none' {
        $descriptor = ConvertTo-BinaryDescriptor
        [BitConverter]::GetBytes([uint32]0).CopyTo($descriptor, 4)

        $result = ConvertFrom-Row -Row (Get-Row -Descriptor $descriptor) -OwnerOnly

        $result.OwnerSid | Should -BeNullOrEmpty
        $result.Problem | Should -BeLike '*names no owner*'
    }
}
