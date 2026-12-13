BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x' }

    function Search-Owner {
        InModuleScope Maester -Parameters @{ Evidence = $script:evidence } {
            param($Evidence)
            , @((Search-MtAnssiAdObjectOwner -Evidence $Evidence).Object)
        }
    }
}

Describe 'Search-MtAnssiAdObjectOwner' {
    It 'returns the name, class, creation date, SID and owner of each object' {
        $descriptor = ConvertTo-BinaryDescriptor -Owner 'S-1-5-21-1-2-3-1105'
        $sid = ConvertTo-BinarySid -Sid 'S-1-5-21-1-2-3-1200'
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = 'CN=alice,OU=Staff,DC=x'
                Attribute         = @{
                    name = @('alice'); objectClass = @('top', 'person', 'user')
                    whenCreated = @('20240305123456.0Z'); objectSid = @(, $sid)
                    nTSecurityDescriptor = @(, $descriptor)
                }
            }
        }.GetNewClosure()

        $result = Search-Owner

        $result.Count | Should -Be 1
        $result[0].Name | Should -BeExactly 'alice'
        $result[0].OwnerSid | Should -BeExactly 'S-1-5-21-1-2-3-1105'
        $result[0].Sid | Should -BeExactly 'S-1-5-21-1-2-3-1200'
        $result[0].Created |
            Should -Be ([datetime]::new(2024, 3, 5, 12, 34, 56, [System.DateTimeKind]::Utc))
        $result[0].Created.Kind | Should -Be 'Utc'
        $result[0].Problem | Should -BeNullOrEmpty
    }

    It 'asks for the owner alone of every object, since a class filter misses hidden classes' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

        $null = Search-Owner

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SecurityDescriptorFlags -eq 1 -and
            $Filter -eq '(objectClass=*)' -and
            $BinaryAttribute -contains 'nTSecurityDescriptor' -and
            $BinaryAttribute -contains 'objectSid' -and $Attribute -contains 'whenCreated' -and
            $Evidence.ResolvedServer -eq 'dc1'
        }
    }

    It 'gives no date when the creation date is <Name>' -ForEach @(
        @{ Name = 'missing'; Value = $null }
        @{ Name = 'not a date'; Value = 'yesterday' }
    ) {
        $descriptor = ConvertTo-BinaryDescriptor
        $attribute = @{ name = @('a'); nTSecurityDescriptor = @(, $descriptor) }
        if ($null -ne $Value) { $attribute['whenCreated'] = @($Value) }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=a,DC=x'; Attribute = $attribute }
        }.GetNewClosure()

        $null -eq (Search-Owner)[0].Created | Should -Be $true
    }

    It 'marks an object whose owner was not returned as not assessed' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=a,DC=x'; Attribute = @{ name = @('a') } }
        }

        $result = Search-Owner

        $result[0].OwnerSid | Should -BeNullOrEmpty
        $result[0].Problem | Should -Not -BeNullOrEmpty
    }

    It 'lets a failed search throw' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

        { Search-Owner } | Should -Throw 'Server down.'
    }
}
