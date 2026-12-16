BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Get-MtAnssiAdOperatingSystemSupport' {
    It '<Text> is <Name>, supported until <End>' -ForEach @(
        @{ Text = 'Windows NT 4.0'; Name = 'Windows NT'; End = '2004-12-31' }
        @{ Text = 'Windows Small Business Server 2011'
            Name = 'Windows Small Business Server 2011'; End = '2020-01-14' }
        @{ Text = 'Windows Small Business Server 2008'
            Name = 'Windows Small Business Server 2008'; End = '2020-01-14' }
        @{ Text = 'Windows Small Business Server 2003'
            Name = 'Windows Small Business Server'; End = '2015-07-14' }
        @{ Text = 'Windows 2000 Server'; Name = 'Windows 2000'; End = '2010-07-13' }
        @{ Text = 'Windows Server 2003'; Name = 'Windows Server 2003'; End = '2015-07-14' }
        @{ Text = 'Windows Server 2003 R2'; Name = 'Windows Server 2003'; End = '2015-07-14' }
        @{ Text = 'Windows Server 2008 Standard'; Name = 'Windows Server 2008'; End = '2020-01-14' }
        @{ Text = 'Windows Server 2008 R2 Enterprise'; Name = 'Windows Server 2008 R2'
            End = '2020-01-14' }
        @{ Text = 'Windows Server 2012 Datacenter'; Name = 'Windows Server 2012'
            End = '2023-10-10' }
        @{ Text = 'Windows Server 2012 R2 Standard'; Name = 'Windows Server 2012 R2'
            End = '2023-10-10' }
        @{ Text = 'Windows Server 2016 Standard'; Name = 'Windows Server 2016'; End = '2027-01-12' }
        @{ Text = 'Windows Server 2019 Datacenter'; Name = 'Windows Server 2019'
            End = '2029-01-09' }
        @{ Text = 'Windows Server 2022 Standard'; Name = 'Windows Server 2022'; End = '2031-10-14' }
        @{ Text = 'Windows Server 2025 Datacenter'; Name = 'Windows Server 2025'
            End = '2034-11-14' }
        @{ Text = 'windows server 2022 standard'; Name = 'Windows Server 2022'; End = '2031-10-14' }
        @{ Text = 'Windows Server Standard'; Name = 'Windows Server Semi-Annual Channel'
            End = '2022-08-09' }
        @{ Text = 'Windows Server Datacenter'; Name = 'Windows Server Semi-Annual Channel'
            End = '2022-08-09' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Text = $Text } {
            Get-MtAnssiAdOperatingSystemSupport -OperatingSystem $Text
        }

        $result.Name | Should -Be $Name
        $result.EndOfSupport.ToString('yyyy-MM-dd') | Should -Be $End
    }

    It 'reads the trademark forms stored by older versions' -ForEach @(
        @{ Text = 'Windows Server(R) 2008 R2 Standard' }
        @{ Text = ('Windows Server{0} 2008 R2 Standard' -f [char]0x00AE) }
        @{ Text = ('Windows Server{0} 2008 R2 Standard' -f [char]0x2122) }
        @{ Text = '  Windows   Server 2008 R2   Standard ' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Text = $Text } {
            Get-MtAnssiAdOperatingSystemSupport -OperatingSystem $Text
        }

        $result.Name | Should -Be 'Windows Server 2008 R2'
    }

    # Annual Channel 23H2 reports the product name of Windows Server 2022: only its build tells
    # them apart.
    It 'reads build <Version> of <Text> as <Name>' -ForEach @(
        @{ Text = 'Windows Server 2022 Datacenter'; Version = '10.0 (25398)'
            Name = 'Windows Server Annual Channel 23H2'; End = '2025-10-24' }
        @{ Text = 'Windows Server 2022 Standard'; Version = '10.0 (25398)'
            Name = 'Windows Server Annual Channel 23H2'; End = '2025-10-24' }
        @{ Text = 'Windows Server 2022 Datacenter'; Version = '10.0 (20348)'
            Name = 'Windows Server 2022'; End = '2031-10-14' }
        @{ Text = 'Windows Server 2022 Datacenter'; Version = '10.0 (253980)'
            Name = 'Windows Server 2022'; End = '2031-10-14' }
        @{ Text = 'Windows Server 2022 Datacenter'; Version = $null
            Name = 'Windows Server 2022'; End = '2031-10-14' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Text = $Text; Version = $Version } {
            Get-MtAnssiAdOperatingSystemSupport -OperatingSystem $Text `
                -OperatingSystemVersion $Version
        }

        $result.Name | Should -Be $Name
        $result.EndOfSupport.ToString('yyyy-MM-dd') | Should -Be $End
    }

    It 'returns null for <Text>' -ForEach @(
        @{ Text = $null }
        @{ Text = '' }
        @{ Text = '   ' }
        @{ Text = 'Windows Server' }
        @{ Text = 'Windows Server Essentials' }
        @{ Text = 'Linux' }
        @{ Text = 'Samba Windows Server 2016' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Text = $Text } {
            Get-MtAnssiAdOperatingSystemSupport -OperatingSystem $Text
        }

        $result | Should -Be $null
    }
}
