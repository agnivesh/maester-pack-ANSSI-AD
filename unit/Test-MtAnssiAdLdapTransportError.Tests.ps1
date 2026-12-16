BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # An error as a failed bind or request raises it for a lost connection: a LdapException
    # whose ErrorCode is a client code (81 serverDown, 85 timeout, 91 connectError).
    function Get-LdapError {
        param([int] $Code, [switch] $Wrapped)
        $exception = [System.DirectoryServices.Protocols.LdapException]::new($Code, 'error')
        if ($Wrapped) {
            $exception = [System.Management.Automation.MethodInvocationException]::new(
                'Exception calling "SendRequest"', $exception)
        }
        try { throw $exception } catch { $_ }
    }

    function Test-TransportError {
        param([object] $ErrorRecord)
        InModuleScope Maester -Parameters @{ Record = $ErrorRecord } {
            param($Record)
            Test-MtAnssiAdLdapTransportError -ErrorRecord $Record
        }
    }
}

Describe 'Test-MtAnssiAdLdapTransportError' {
    It 'is true for the client code <Code>, wrapped: <Wrapped>' -ForEach @(
        @{ Code = 81; Wrapped = $false }
        @{ Code = 81; Wrapped = $true }
        @{ Code = 85; Wrapped = $false }
        @{ Code = 85; Wrapped = $true }
        @{ Code = 91; Wrapped = $false }
        @{ Code = 91; Wrapped = $true }
        @{ Code = -1; Wrapped = $false }
        @{ Code = -5; Wrapped = $false }
        @{ Code = -11; Wrapped = $false }
    ) {
        $record = Get-LdapError -Code $Code -Wrapped:$Wrapped

        Test-TransportError -ErrorRecord $record | Should -BeTrue
    }

    It 'is false for the client code <Code> of another failure' -ForEach @(
        @{ Code = 34 }
        @{ Code = 50 }
        @{ Code = 80 }
    ) {
        $record = Get-LdapError -Code $Code

        Test-TransportError -ErrorRecord $record | Should -BeFalse
    }

    It 'is false for a Win32Exception that carries a transport code' {
        $exception = [System.ComponentModel.Win32Exception]::new(81)
        $record = try { throw $exception } catch { $_ }

        Test-TransportError -ErrorRecord $record | Should -BeFalse
    }

    It 'is true for a LdapException wrapped more than one level deep' {
        $inner = [System.DirectoryServices.Protocols.LdapException]::new(85, 'error')
        $wrapped = [System.Management.Automation.MethodInvocationException]::new(
            'Exception calling "SendRequest"',
            [System.Management.Automation.MethodInvocationException]::new('inner', $inner))
        $record = try { throw $wrapped } catch { $_ }

        Test-TransportError -ErrorRecord $record | Should -BeTrue
    }

    It 'is false for an error that is not from the client library' {
        $record = try { throw 'The LDAP server is unavailable.' } catch { $_ }

        Test-TransportError -ErrorRecord $record | Should -BeFalse
    }
}
