BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # An error as a failed SendRequest raises it: the response carries the result code.
    function Get-LdapError {
        param([string] $ResultCode, [switch] $Wrapped)
        $type = [System.DirectoryServices.Protocols.SearchResponse]
        $flags = [System.Reflection.BindingFlags]'NonPublic, Instance'
        $constructor = $type.GetConstructors($flags) |
            Where-Object { $_.GetParameters().Count -eq 5 }
        $controls = [System.DirectoryServices.Protocols.DirectoryControl[]]@()
        $code = [System.DirectoryServices.Protocols.ResultCode]$ResultCode
        $response = $constructor.Invoke(@('CN=System,DC=x', $controls, $code, 'error', [uri[]]@()))
        $exception = [System.DirectoryServices.Protocols.DirectoryOperationException]::new(
            $response, 'The object does not exist.')
        if ($Wrapped) {
            $exception = [System.Management.Automation.MethodInvocationException]::new(
                'Exception calling "SendRequest"', $exception)
        }
        try { throw $exception } catch { $_ }
    }

    function Test-NoSuchObject {
        param([object] $ErrorRecord)
        InModuleScope Maester -Parameters @{ Record = $ErrorRecord } {
            param($Record)
            Test-MtAnssiAdNoSuchObject -ErrorRecord $Record
        }
    }
}

Describe 'Test-MtAnssiAdNoSuchObject' {
    It 'is true for a noSuchObject result, <Name>' -ForEach @(
        @{ Name = 'raised directly'; Wrapped = $false }
        @{ Name = 'wrapped by the method call'; Wrapped = $true }
    ) {
        $record = Get-LdapError -ResultCode 'NoSuchObject' -Wrapped:$Wrapped

        Test-NoSuchObject -ErrorRecord $record | Should -Be $true
    }

    It 'is true for the message of a search that ended with noSuchObject' {
        $record = try {
            throw 'The search under CN=System,DC=x ended with NoSuchObject.'
        } catch { $_ }

        Test-NoSuchObject -ErrorRecord $record | Should -Be $true
    }

    It 'is false for <Name>' -ForEach @(
        @{ Name = 'another result code'; Code = 'InsufficientAccessRights' }
        @{ Name = 'a busy server'; Code = 'Busy' }
    ) {
        $record = Get-LdapError -ResultCode $Code -Wrapped

        Test-NoSuchObject -ErrorRecord $record | Should -Be $false
    }

    It 'is false for an error that is not an LDAP result' {
        $record = try { throw 'The LDAP server is unavailable.' } catch { $_ }

        Test-NoSuchObject -ErrorRecord $record | Should -Be $false
    }
}
