BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:state = [PSCustomObject]@{
        RootDSE          = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
        ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
    }

    # One privileged user holding one AD key per device.
    function New-Holder {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([guid[]] $Device)
        $values = foreach ($id in $Device) {
            [PSCustomObject]@{ Valid = $true; Usage = 1; Source = 0; DeviceId = $id.ToString() }
        }
        [PSCustomObject]@{ Role = 'User'; Value = @($values) }
    }

    function Resolve-Device {
        param([object[]] $Holder)
        InModuleScope Maester -Parameters @{ State = $script:state; Holder = $Holder } {
            Resolve-MtAnssiAdKeyDevice -State $State -Holder $Holder -SafeIdentity 'CONTOSO\\reader'
        }
    }
}

Describe 'Resolve-MtAnssiAdKeyDevice' {
    BeforeEach {
        Mock Get-MtAnssiAdForestDomainSid -ModuleName Maester -MockWith {
            [PSCustomObject]@{ Sid = @('S-1-5-21-1-2-3'); Reason = '' } }
    }

    It 'keeps the computers found by earlier chunks when a later chunk fails' {
        $ids = 1..45 | ForEach-Object { [guid]::NewGuid() }
        $script:calls = 0
        $script:firstChunk = $ids[0..39]
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            $script:calls++
            if ($script:calls -eq 2) { throw 'chunk busy' }
            $script:firstChunk | ForEach-Object {
                [PSCustomObject]@{ Attribute = @{ objectGUID = @(, $_.ToByteArray()) } } }
        }

        $read = Resolve-Device -Holder (New-Holder -Device $ids)

        @($read.Resolved).Count | Should -Be 40
        $read.Resolved | Should -Contain $ids[0].ToString()
        $read.Gap | Should -Match 'chunk busy'
        $read.SingleDomain | Should -BeFalse
    }
}
