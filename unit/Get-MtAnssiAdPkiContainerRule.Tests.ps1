BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Rule {
        InModuleScope Maester { @(Get-MtAnssiAdPkiContainerRule) }
    }
}

Describe 'Get-MtAnssiAdPkiContainerRule' {
    It 'lists the rights that let a principal take over a PKI object, in matching order' {
        $rows = Get-Rule

        @($rows | ForEach-Object { '{0}|0x{1:X}|{2}' -f $_.Control, $_.Mask, $_.ObjectType }) |
            Should -Be @(
            'GenericAll|0x10000000|*'
            'GenericAll|0xF01FF|*'
            'WriteDacl|0x40000|*'
            'WriteOwner|0x80000|*'
            'GenericWrite|0x40000000|*'
            'GenericWrite|0x20|'
            'WriteCaCertificate|0x20|bf967932-0de6-11d0-a285-00aa003049e2'
            'WriteCertificateTemplates|0x20|2a39c5b1-8960-11d1-aebc-0000f80367c1'
            'CreateChild|0x1|*'
        )
    }

    It 'gives every right level 1, no ignored type, and limits templates to enrollment services' {
        foreach ($row in Get-Rule) {
            $row.Level | Should -Be 1
            if ($row.Control -eq 'WriteCertificateTemplates') {
                @($row.Class) | Should -Be @('pKIEnrollmentService')
            } else {
                $null -eq $row.Class | Should -Be $true
            }
            $null -eq $row.IgnoreType | Should -Be $true
            $row.Mask -is [uint32] | Should -Be $true
        }
    }
}
