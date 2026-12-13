BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:pks = 'CN=Public Key Services,CN=Services,CN=Configuration,DC=x'
    $script:caHostName = 'ca1host-longname.contoso.com'
    $script:service = "CN=CA1,CN=Enrollment Services,$script:pks"
    $script:own = @(
        $script:service
        "CN=CA1,CN=AIA,$script:pks"
        "CN=CA1(1),CN=AIA,$script:pks"
        "CN=CA1,CN=ca1host-longnam,CN=CDP,$script:pks"
        "CN=CA1(2),CN=CA1HOST-LONGNAM,CN=CDP,$script:pks"
        "CN=CA1,CN=Certification Authorities,$script:pks"
        "CN=CA1,CN=KRA,$script:pks"
    )
    $script:shared = @(
        "CN=NTAuthCertificates,$script:pks"
        "CN=AIA,$script:pks"
        "CN=ca1host-longnam,CN=CDP,$script:pks"
        "CN=CA1,CN=ca1host-longname,CN=CDP,$script:pks"
        "CN=CA10,CN=AIA,$script:pks"
        "CN=CA1,CN=otherhost,CN=CDP,$script:pks"
        "CN=CA1,CN=OID,$script:pks"
    )

    function Get-HostOf {
        param(
            [string[]] $Dn = ($script:own + $script:shared),
            [AllowNull()] [string] $HostName = 'ca1host-longname.contoso.com',
            [AllowNull()] [object[]] $Computer = @([PSCustomObject]@{
                    DnsHostName = 'CA1host-longname.contoso.com'; Sid = 'S-1-5-21-1-2-3-1500'
                    SamAccountName = 'CA1HOST-LONGNAM$' }),
            [byte[]] $AiaCertificate = @(0x30, 1, 2)
        )
        $object = @($Dn | ForEach-Object {
                $class = if ($_ -eq $script:service) { 'pKIEnrollmentService' } else { 'other' }
                [PSCustomObject]@{
                    DistinguishedName = $_; Name = 'CA1'; ObjectClass = @('top', $class)
                    Attribute = @{ dNSHostName = @($HostName) }
                }
            })
        $certificate = @(
            [PSCustomObject]@{
                DistinguishedName = $script:service
                Certificate = @([byte[]](9, 9), [byte[]](0x30, 1, 2))
            }
            [PSCustomObject]@{
                DistinguishedName = "CN=CA1(1),CN=AIA,$script:pks"
                Certificate = @(, $AiaCertificate)
            }
        )
        $parameters = @{ Object = $object; Certificate = $certificate; Computer = $Computer }
        InModuleScope Maester -Parameters $parameters {
            param($Object, $Certificate, $Computer)
            Get-MtAnssiAdCaHost -Object $Object -CaCertificate $Certificate -Computer $Computer
        }
    }
}

Describe 'Get-MtAnssiAdCaHost' {
    It 'ties the host to its CA and names the objects of that CA only' {
        $result = Get-HostOf

        $result.CaName | Should -BeExactly 'CA1'
        $result.Sid | Should -BeExactly 'S-1-5-21-1-2-3-1500'
        $result.Reason | Should -BeNullOrEmpty
        @($result.OwnDn) | Should -Be $script:own
    }

    It 'gives no SID and a reason when <Name>' -ForEach @(
        @{ Name = 'the service names no host'; Set = @{ HostName = '' }; Like = '*names no host*' }
        @{ Name = 'the host is in another domain'; Set = @{ Computer = @() }
            Like = '*not among the computers*' }
        @{ Name = 'the computers were not read'; Set = @{ Computer = $null }
            Like = '*not among the computers*' }
        @{ Name = 'the host has no SID'
            Set = @{ Computer = @(@{ DnsHostName = $script:caHostName; Sid = $null }) }
            Like = '*not among the computers*' }
        @{ Name = 'two computers have the host name'
            Set = @{ Computer = @(
                    @{ DnsHostName = 'ca1host-longname.contoso.com'
                        Sid = 'S-1-5-21-1-2-3-1500' }
                    @{ DnsHostName = 'ca1host-longname.contoso.com'
                        Sid = 'S-1-5-21-1-2-3-1501' }) }
            Like = '*several computers*' }
        @{ Name = 'the AIA object holds another certificate'
            Set = @{ AiaCertificate = [byte[]](0x30, 7) }; Like = '*certificate*AIA*' }
    ) {
        $result = Get-HostOf @Set

        $result.Sid | Should -BeNullOrEmpty
        $want = $Set.ContainsKey('HostName') ? '' : $script:caHostName
        $result.HostName | Should -Be $want
        $result.Reason | Should -BeLike $Like
    }

    It 'gives no SID when the CA has no CDP object under the name of the host' {
        $result = Get-HostOf -Dn @($script:own | Where-Object { $_ -notlike '*CN=CDP*' })

        $result.Sid | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike '*CDP*'
    }

    It 'gives no SID for the account name <Account>, which is not that of a computer' -ForEach @(
        @{ Account = 'ca1host-longnam$$' }, @{ Account = 'ca1host-longnam' }
        @{ Account = 'ca1host$longnam$' }, @{ Account = '$' }, @{ Account = $null }
    ) {
        $result = Get-HostOf -Computer @(@{
                DnsHostName = 'ca1host-longname.contoso.com'; Sid = 'S-1-5-21-1-2-3-1500'
                SamAccountName = $Account })

        $result.Sid | Should -BeNullOrEmpty
        $result.Reason | Should -BeLike 'The account name of the host was not read or*'
    }

    It 'returns nothing without an enrollment service' {
        $null -eq (Get-HostOf -Dn $script:shared) | Should -Be $true
    }
}
