# Test fixtures for the checks of certificate templates beyond the ANSSI checklist (103 to 105, 110).
# Dot-source it in BeforeAll after Initialize-AnssiPermissionFixture.ps1.

$script:pks = "CN=Public Key Services,CN=Services,$script:configuration"
$script:enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'

# A template that only the administrators may enroll in, without usage and with a name from the
# directory. An attribute set to $null is left out, one set to an array replaces the default.
function Get-AddedTemplate {
    param([string] $Name, [hashtable[]] $Ace = @(), [hashtable] $Set = @{},
        [hashtable] $Attribute = @{}, [switch] $ByUsers, [string[]] $Rid = @('512'))
    $entry = { param($Rid) @{ Type = 5; Flags = 0; Mask = 0x130; Sid = "$script:domainSid-$Rid"
            ObjectType = $script:enroll } }
    $value = @{ 'msPKI-Certificate-Name-Flag' = @('0'); revision = @('100') }
    foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
    foreach ($key in @($value.Keys)) { if ($null -eq $value[$key]) { $value.Remove($key) } }
    $item = @{
        Dn = "CN=$Name,CN=Certificate Templates,$script:pks"; Class = 'pKICertificateTemplate'
        Default = 'pKICertificateTemplate'; Attribute = $value
        Ace = @($Rid | ForEach-Object { & $entry $_ }) + @(if ($ByUsers) { & $entry 513 }) + $Ace
    }
    foreach ($key in $Set.Keys) { $item[$key] = $Set[$key] }
    Get-DirectoryObject @item
}

function Get-AddedOid {
    param([string] $Name, [string] $Oid, [string] $Group)
    $value = @{ 'msPKI-Cert-Template-OID' = @($Oid) }
    if ($Group) { $value['msDS-OIDToGroupLink'] = @($Group) }
    Get-DirectoryObject -Dn "CN=$Name,CN=OID,$script:pks" -Class 'msPKI-Enterprise-Oid' `
        -Attribute $value
}

# The container below which the CAs are, which exists in a forest without AD CS too.
function Get-CaContainer {
    param([switch] $Omit, [switch] $Hide)
    if ($Omit) { return }
    $class = if ($Hide) { $null } else { 'container' }
    Get-DirectoryObject -Dn "CN=Enrollment Services,$script:pks" -Class $class `
        -Default 'container'
}

# The directory of a forest with one CA that publishes the templates named in Published, and
# trusts it for logon. The template User is there too, as in a default forest.
function Use-AddedTarget {
    param([string] $Name = 'Target_1', [hashtable] $Attribute = @{}, [hashtable] $Set = @{},
        [hashtable[]] $Ace = @(), [string[]] $Published = @($Name), [switch] $ByUsers,
        [hashtable] $Privileged = @{}, [object[]] $More = @(), [switch] $NoCa,
        [switch] $NoCaContainer, [switch] $HideCaContainer, [hashtable] $CaAttribute = @{})
    $item = Get-AddedTemplate -Name $Name -Attribute $Attribute -Set $Set -Ace $Ace `
        -ByUsers:$ByUsers
    $user = Get-AddedTemplate -Name 'User' -ByUsers -Attribute @{
        pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2') }
    $certificate = , [byte[]](0x30, 1, 2)
    Use-PermissionAd -Privileged $Privileged -Object @(
        $item
        $user
        $More
        Get-CaContainer -Omit:$NoCaContainer -Hide:$HideCaContainer
        if (-not $NoCa) {
            $ca = @{ certificateTemplates = $Published; cACertificate = $certificate
                dNSHostName = @('ca1.contoso.com') }
            foreach ($key in $CaAttribute.Keys) { $ca[$key] = $CaAttribute[$key] }
            foreach ($key in @($ca.Keys)) { if ($null -eq $ca[$key]) { $ca.Remove($key) } }
            Get-DirectoryObject -Dn "CN=CA1,CN=Enrollment Services,$script:pks" `
                -Class 'pKIEnrollmentService' -Attribute $ca
        }
        Get-DirectoryObject -Dn "CN=NTAuthCertificates,$script:pks" `
            -Class 'certificationAuthority' -Attribute @{ cACertificate = $certificate })
}

# The templates that Windows Server 2008 and later install, with the subject name flag
# (msPKI-Certificate-Name-Flag), the enrollment flag, the authorized signatures, the usage and the
# application policy of [MS-CRTD] Appendix A, product behavior note <43> (Microsoft Learn). Rid
# lists who may enroll (512 Domain Admins, 519 Enterprise Admins, 513 Domain Users, 515 Domain
# Computers, 516 Domain Controllers, 553 RAS and IAS Servers): these come from lab dumps of a
# fresh forest published by others and are not confirmed in a lab.
$script:defaultTemplate = [ordered]@{
    Administrator                  = @{ Eku = @('1.3.6.1.4.1.311.10.3.1',
        '1.3.6.1.4.1.311.10.3.4', '1.3.6.1.5.5.7.3.4', '1.3.6.1.5.5.7.3.2'); Flag = '-1509949440';
        Enroll = '41'; Ra = '0'; Rid = @('512', '519') }
    CA                             = @{ Eku = @(); Flag = '1'; Enroll = '0'; Ra = '0';
        Rid = @('512', '519') }
    CAExchange                     = @{ Eku = @('1.3.6.1.4.1.311.21.5'); Flag = '1'; Enroll = '1';
        Ra = '0'; Rid = @('512', '519'); App = @('1.3.6.1.4.1.311.21.5') }
    CEPEncryption                  = @{ Eku = @('1.3.6.1.4.1.311.20.2.1'); Flag = '1';
        Enroll = '0'; Ra = '0'; Rid = @('512', '519') }
    ClientAuth                     = @{ Eku = @('1.3.6.1.5.5.7.3.2'); Flag = '-2113929216';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    CodeSigning                    = @{ Eku = @('1.3.6.1.5.5.7.3.3'); Flag = '-2113929216';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    CrossCA                        = @{ Eku = @(); Flag = '1'; Enroll = '8'; Ra = '1';
        Rid = @('512', '519') }
    CTLSigning                     = @{ Eku = @('1.3.6.1.4.1.311.10.3.1'); Flag = '-2113929216';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    DirectoryEmailReplication      = @{ Eku = @('1.3.6.1.4.1.311.21.19'); Flag = '150994944';
        Enroll = '41'; Ra = '0'; Rid = @('512', '519', '516'); App = @('1.3.6.1.4.1.311.21.19') }
    DomainController               = @{ Eku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1');
        Flag = '419430400'; Enroll = '41'; Ra = '0'; Rid = @('512', '519', '516') }
    DomainControllerAuthentication = @{ Eku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.4.1.311.20.2.2'); Flag = '134217728'; Enroll = '32'; Ra = '0'; Rid = @('512',
        '519', '516'); App = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.4.1.311.20.2.2') }
    EFS                            = @{ Eku = @('1.3.6.1.4.1.311.10.3.4'); Flag = '-2113929216';
        Enroll = '41'; Ra = '0'; Rid = @('512', '519', '513') }
    EFSRecovery                    = @{ Eku = @('1.3.6.1.4.1.311.10.3.4.1'); Flag = '-2113929216';
        Enroll = '33'; Ra = '0'; Rid = @('512', '519') }
    EnrollmentAgent                = @{ Eku = @('1.3.6.1.4.1.311.20.2.1'); Flag = '-2113929216';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    EnrollmentAgentOffline         = @{ Eku = @('1.3.6.1.4.1.311.20.2.1'); Flag = '1';
        Enroll = '0'; Ra = '0'; Rid = @('512', '519') }
    ExchangeUser                   = @{ Eku = @('1.3.6.1.5.5.7.3.4'); Flag = '1'; Enroll = '1';
        Ra = '0'; Rid = @('512', '519') }
    ExchangeUserSignature          = @{ Eku = @('1.3.6.1.5.5.7.3.4'); Flag = '1'; Enroll = '0';
        Ra = '0'; Rid = @('512', '519') }
    IPSECIntermediateOffline       = @{ Eku = @('1.3.6.1.5.5.8.2.2'); Flag = '1'; Enroll = '0';
        Ra = '0'; Rid = @('512', '519') }
    IPSECIntermediateOnline        = @{ Eku = @('1.3.6.1.5.5.8.2.2'); Flag = '402653184';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    KerberosAuthentication         = @{ Eku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.5'); Flag = '138412032'; Enroll = '32'; Ra = '0';
        Rid = @('512', '519', '516'); App = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.5') }
    KeyRecoveryAgent               = @{ Eku = @('1.3.6.1.4.1.311.21.6'); Flag = '-2113929216';
        Enroll = '39'; Ra = '0'; Rid = @('512', '519'); App = @('1.3.6.1.4.1.311.21.6') }
    Machine                        = @{ Eku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1');
        Flag = '402653184'; Enroll = '32'; Ra = '0'; Rid = @('512', '519', '515') }
    MachineEnrollmentAgent         = @{ Eku = @('1.3.6.1.4.1.311.20.2.1'); Flag = '402653184';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    OCSPResponseSigning            = @{ Eku = @('1.3.6.1.5.5.7.3.9'); Flag = '402653184';
        Enroll = '4096'; Ra = '0'; Rid = @('512', '519'); App = @('1.3.6.1.5.5.7.3.9') }
    OfflineRouter                  = @{ Eku = @('1.3.6.1.5.5.7.3.2'); Flag = '1'; Enroll = '0';
        Ra = '0'; Rid = @('512', '519') }
    RASAndIASServer                = @{ Eku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1');
        Flag = '1207959552'; Enroll = '32'; Ra = '0'; Rid = @('512', '519', '553');
        App = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1') }
    SmartcardLogon                 = @{ Eku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2');
        Flag = '-2113929216'; Enroll = '0'; Ra = '0'; Rid = @('512', '519') }
    SmartcardUser                  = @{ Eku = @('1.3.6.1.5.5.7.3.4', '1.3.6.1.5.5.7.3.2',
        '1.3.6.1.4.1.311.20.2.2'); Flag = '-1509949440'; Enroll = '9'; Ra = '0'; Rid = @('512',
        '519') }
    SubCA                          = @{ Eku = @(); Flag = '1'; Enroll = '0'; Ra = '0';
        Rid = @('512', '519') }
    User                           = @{ Eku = @('1.3.6.1.4.1.311.10.3.4', '1.3.6.1.5.5.7.3.4',
        '1.3.6.1.5.5.7.3.2'); Flag = '-1509949440'; Enroll = '41'; Ra = '0'; Rid = @('512', '519',
        '513') }
    UserSignature                  = @{ Eku = @('1.3.6.1.5.5.7.3.4', '1.3.6.1.5.5.7.3.2');
        Flag = '-1509949440'; Enroll = '32'; Ra = '0'; Rid = @('512', '519') }
    WebServer                      = @{ Eku = @('1.3.6.1.5.5.7.3.1'); Flag = '1'; Enroll = '0';
        Ra = '0'; Rid = @('512', '519') }
    Workstation                    = @{ Eku = @('1.3.6.1.5.5.7.3.2'); Flag = '134217728';
        Enroll = '32'; Ra = '0'; Rid = @('512', '519'); App = @('1.3.6.1.5.5.7.3.2') }
}

# What a new enterprise CA publishes: Microsoft's table for Windows Server 2008 (Certificate
# Templates Overview) plus Domain Controller Authentication, which a certutil -CATemplates listing
# of a later CA shows. Microsoft documents no list for Windows Server 2022 or 2025.
$script:defaultPublished = 'Administrator', 'EFS', 'Machine', 'DirectoryEmailReplication',
'DomainController', 'DomainControllerAuthentication', 'EFSRecovery', 'KerberosAuthentication',
'SubCA', 'User', 'WebServer'

# A forest in which Windows installed its templates and one CA publishes the default ones.
function Use-DefaultForest {
    param([hashtable] $Privileged = @{})
    $item = foreach ($name in $script:defaultTemplate.Keys) {
        $row = $script:defaultTemplate[$name]
        # Schema versions of the same note: the templates with an application policy are newer.
        $version = if ($name -eq 'OCSPResponseSigning') { '3' } elseif (
            $row.App -or $name -eq 'CrossCA') { '2' } else { '1' }
        $attribute = @{
            'msPKI-Template-Schema-Version' = @($version)
            'msPKI-Certificate-Name-Flag' = @($row.Flag); pKIExtendedKeyUsage = @($row.Eku)
            'msPKI-Enrollment-Flag'       = @($row.Enroll); 'msPKI-RA-Signature' = @($row.Ra)
        }
        if ($row.App) { $attribute['msPKI-Certificate-Application-Policy'] = @($row.App) }
        Get-AddedTemplate -Name $name -Rid $row.Rid -Attribute $attribute
    }
    $certificate = , [byte[]](0x30, 1, 2)
    # The OID container is an object of the class itself, with no policy OID of its own.
    $container = Get-DirectoryObject -Dn "CN=OID,$script:pks" -Class 'msPKI-Enterprise-Oid'
    Use-PermissionAd -Privileged $Privileged -Object @(
        $item
        $container
        Get-CaContainer
        Get-DirectoryObject -Dn "CN=CA1,CN=Enrollment Services,$script:pks" `
            -Class 'pKIEnrollmentService' -Attribute @{
            certificateTemplates = $script:defaultPublished; cACertificate = $certificate
            dNSHostName = @('ca1.contoso.com') }
        Get-DirectoryObject -Dn "CN=NTAuthCertificates,$script:pks" `
            -Class 'certificationAuthority' -Attribute @{ cACertificate = $certificate })
}
