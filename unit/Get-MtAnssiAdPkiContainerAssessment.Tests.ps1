BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:pks = 'CN=Public Key Services,CN=Services,CN=Configuration,DC=contoso,DC=com'

    # An object of the PKI containers: its class, the trustees given write access to it, the
    # container it is in, its certificate, and whether its descriptor came back.
    function Get-PkiRow {
        param([string] $Name, [AllowNull()] [string] $Class = 'container', [string[]] $Writer = @(),
            [string] $HostName, [switch] $NoDescriptor, [string] $In = '',
            [byte[]] $Certificate)
        $ace = @(foreach ($sid in $Writer) { @{ Type = 0; Sid = $sid; Flags = 0; Mask = 0x40000 } })
        $attribute = @{ name = @($Name) }
        if ($Class) { $attribute['objectClass'] = @('top', $Class) }
        if ($HostName) { $attribute['dNSHostName'] = @($HostName) }
        if ($Certificate) { $attribute['cACertificate'] = @(, $Certificate) }
        if (-not $NoDescriptor) {
            $attribute['nTSecurityDescriptor'] = @(, (ConvertTo-BinaryDescriptor -Ace $ace))
        }
        [PSCustomObject]@{ DistinguishedName = "CN=$Name,$In$script:pks"; Attribute = $attribute }
    }

    function Get-Assessment {
        param([object[]] $Row)
        $script:pkiRow = $Row
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            $script:pkiRow |
                Where-Object {
                    $class = [string]@($_.Attribute.objectClass)[-1]
                    $Filter -eq '(objectClass=*)' -or ($class -and $Filter -like "*=$class)*")
                }
        }
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3' }
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=contoso,DC=com'
                ConfigurationNamingContext = 'CN=Configuration,DC=contoso,DC=com'
                SchemaNamingContext        = 'CN=Schema,CN=Configuration,DC=contoso,DC=com'
            }
            Computers        = @([PSCustomObject]@{
                    DnsHostName = 'ca1.contoso.com'; Sid = 'S-1-5-21-1-2-3-1500'
                    SamAccountName = 'CA1$'
                })
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x'
            }
        }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            $trusted = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]@('S-1-5-32-544', 'S-1-5-21-1-2-3-512'))
            Get-MtAnssiAdPkiContainerAssessment -AdState $State -TrustedSid $trusted
        }
    }
}

Describe 'Get-MtAnssiAdPkiContainerAssessment' {
    BeforeAll {
        $script:caHost = 'S-1-5-21-1-2-3-1500'

        # The objects of CA1, each writable by its host, then objects that the host must not own.
        function Get-CaRow {
            param([switch] $NoCdp, [string] $HostName = 'CA1.contoso.com')
            $common = @{ Name = 'CA1'; Writer = $script:caHost }
            $certificate = [byte[]](0x30, 1, 2)
            Get-PkiRow @common -Class 'pKIEnrollmentService' -In 'CN=Enrollment Services,' `
                -HostName $HostName -Certificate $certificate
            Get-PkiRow @common -Class 'certificationAuthority' -In 'CN=AIA,' `
                -Certificate $certificate
            if (-not $NoCdp) {
                Get-PkiRow @common -Class 'cRLDistributionPoint' -In 'CN=CA1,CN=CDP,'
            }
        }
    }

    It 'accepts the host of a CA on the objects of that CA' {
        $result = Get-Assessment -Row @(Get-CaRow)

        @($result.Object).Count | Should -Be 3
        @($result.Finding).Count | Should -Be 0
        @($result.UnverifiedHost).Count | Should -Be 0
    }

    It 'reports the host of a CA on the shared objects and on those of another CA' {
        $result = Get-Assessment -Row @(
            Get-CaRow
            Get-PkiRow -Name 'NTAuthCertificates' -Class 'certificationAuthority' `
                -Writer $script:caHost
            Get-PkiRow -Name 'AIA' -Writer $script:caHost
            Get-PkiRow -Name 'CA2' -Class 'certificationAuthority' -In 'CN=AIA,' `
                -Writer $script:caHost
        )

        @($result.Finding.Name) | Should -Be @('NTAuthCertificates', 'AIA', 'CA2')
    }

    It 'reports and names a host that cannot be tied to its CA, <Name>' -ForEach @(
        @{ Name = 'without a CDP object'; Set = @{ NoCdp = $true }; Count = 2 }
        @{ Name = 'in another domain'; Set = @{ HostName = 'CA1.other.com' }; Count = 3 }
    ) {
        $result = Get-Assessment -Row @(Get-CaRow @Set)

        @($result.Finding).Count | Should -Be $Count
        @($result.UnverifiedHost.CaName) | Should -Be @('CA1')
        $result.UnverifiedHost[0].Reason | Should -Not -BeNullOrEmpty
    }

    It 'reports an untrusted writer and Cert Publishers on shared containers' {
        $result = Get-Assessment -Row @(
            Get-PkiRow -Name 'NTAuthCertificates' -Class 'certificationAuthority' `
                -Writer 'S-1-5-21-1-2-3-1105', 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'Certification Authorities' -Writer 'S-1-5-21-1-2-3-517'
        )

        @($result.Object).Count | Should -Be 2
        @($result.Finding.Sid) | Should -Be @(
            'S-1-5-21-1-2-3-1105', 'S-1-5-21-1-2-3-517', 'S-1-5-21-1-2-3-517')
        @($result.Unread).Count | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq $script:pks -and $SecurityDescriptorFlags -eq 7 -and
            $Filter -eq '(objectClass=*)'
        }
    }

    It 'accepts Cert Publishers on AIA and CDP, and on the CAs below Certification Authorities' {
        $cert = [byte[]](0x30, 1, 2)
        $result = Get-Assessment -Row @(
            Get-PkiRow -Name 'AIA' -Writer 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'CA1' -Class 'certificationAuthority' -In 'CN=AIA,' `
                -Certificate $cert -Writer 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'CA1' -Class 'certificationAuthority' `
                -In 'CN=Certification Authorities,' -Writer 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'CDP' -Writer 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'CA1' -In 'CN=CDP,' -Writer 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'CA1' -Class 'cRLDistributionPoint' -In 'CN=CA1,CN=CDP,' `
                -Writer 'S-1-5-21-1-2-3-517'
        )

        @($result.Finding).Count | Should -Be 0
    }

    It 'reports Cert Publishers on an enrollment service, and others on the object of a root CA' {
        $cert = [byte[]](0x30, 1, 2)
        $result = Get-Assessment -Row @(
            Get-PkiRow -Name 'CA1' -Class 'pKIEnrollmentService' -In 'CN=Enrollment Services,' `
                -HostName 'CA1.contoso.com' -Certificate $cert -Writer 'S-1-5-21-1-2-3-517'
            Get-PkiRow -Name 'CA1' -Class 'certificationAuthority' -In 'CN=AIA,' `
                -Certificate $cert
            Get-PkiRow -Name 'CA1' -Class 'cRLDistributionPoint' -In 'CN=CA1,CN=CDP,'
            Get-PkiRow -Name 'CA1' -Class 'certificationAuthority' `
                -In 'CN=Certification Authorities,' `
                -Writer 'S-1-5-21-1-2-3-517', 'S-1-5-21-1-2-3-1105', 'S-1-5-21-7-8-9-517'
        )

        @($result.Finding.Sid) | Should -Be @(
            'S-1-5-21-1-2-3-517', 'S-1-5-21-1-2-3-1105', 'S-1-5-21-7-8-9-517')
        @($result.Finding.DistinguishedName) | Should -Be @(
            "CN=CA1,CN=Enrollment Services,$script:pks"
            "CN=CA1,CN=Certification Authorities,$script:pks"
            "CN=CA1,CN=Certification Authorities,$script:pks"
        )
    }

    It 'reports Cert Publishers on an object below Certification Authorities that is no CA' {
        $result = Get-Assessment -Row @(
            Get-PkiRow -Name 'Folder' -In 'CN=Certification Authorities,' `
                -Writer 'S-1-5-21-1-2-3-517'
        )

        @($result.Finding.DistinguishedName) | Should -Be @(
            "CN=Folder,CN=Certification Authorities,$script:pks")
    }

    It 'returns an object whose descriptor was not read as not assessed, and judges the others' {
        $result = Get-Assessment -Row @(
            Get-PkiRow -Name 'AIA' -NoDescriptor
            Get-PkiRow -Name 'CDP' -Writer 'S-1-5-21-1-2-3-1105'
        )

        @($result.Unread.DistinguishedName) | Should -Be @("CN=AIA,$script:pks")
        @($result.Finding.Sid) | Should -Be @('S-1-5-21-1-2-3-1105')
    }

    It 'returns an object that hides its class as not assessed, a template aside' {
        $result = Get-Assessment -Row @(
            Get-PkiRow -Name 'hidden' -Class $null -In 'CN=AIA,' -Writer 'S-1-5-21-1-2-3-1105'
            Get-PkiRow -Name 'near\,CN=Certificate Templates' -Class $null
            Get-PkiRow -Name 'tpl' -Class $null -In 'CN=Certificate Templates,'
            Get-PkiRow -Name 'User' -Class 'pKICertificateTemplate' -In 'CN=Certificate Templates,'
        )

        @($result.Unread.DistinguishedName) | Should -Be @(
            "CN=hidden,CN=AIA,$script:pks", "CN=near\,CN=Certificate Templates,$script:pks")
        @($result.Object).Count | Should -Be 2
    }

    It 'throws when the SID of the domain was not read' {
        Mock Get-MtAnssiAdDomainSid -ModuleName Maester -MockWith { $null }

        { Get-Assessment -Row @() } | Should -Throw '*SID of the domain*'
    }
}
