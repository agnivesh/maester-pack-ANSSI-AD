# Test fixtures for the checks of certificate templates beyond the ANSSI checklist (104, 105, 103).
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

# The templates that Windows installs, with the usage and the enrollment rights they have by
# default (Microsoft: Certificate templates concepts; lab dumps of a fresh forest published by
# others, in which Domain Admins and Enterprise Admins alone may enroll in all but the ones named
# below). Not yet confirmed in a lab. Name = EKUs, name flag, who may enroll (RIDs; 512 Domain
# Admins, 519 Enterprise Admins, 513 Domain Users, 515 Domain Computers, 516 Domain Controllers,
# 553 RAS and IAS Servers).
$script:defaultTemplate = [ordered]@{
    User                           = @{ Eku = '1.3.6.1.4.1.311.10.3.4', '1.3.6.1.5.5.7.3.4',
        '1.3.6.1.5.5.7.3.2'; Rid = '512', '519', '513' }
    Machine                        = @{ Eku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1'
        Rid = '512', '519', '515' }
    EFS                            = @{ Eku = '1.3.6.1.4.1.311.10.3.4'; Rid = '512', '519', '513' }
    DomainController               = @{ Eku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1'
        Rid = '512', '519', '516' }
    DomainControllerAuthentication = @{ Eku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.4.1.311.20.2.2'; Rid = '512', '519', '516' }
    KerberosAuthentication         = @{ Eku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.5'; Rid = '512', '519', '516' }
    DirectoryEmailReplication      = @{ Eku = '1.3.6.1.4.1.311.21.19'; Rid = '512', '519', '516' }
    WebServer                      = @{ Eku = '1.3.6.1.5.5.7.3.1'; Rid = '512', '519' }
    Administrator                  = @{ Eku = '1.3.6.1.4.1.311.10.3.1', '1.3.6.1.4.1.311.10.3.4',
        '1.3.6.1.5.5.7.3.4', '1.3.6.1.5.5.7.3.2'; Rid = '512', '519' }
    SubCA                          = @{ Eku = @(); Rid = '512', '519' }
    CA                             = @{ Eku = @(); Rid = '512', '519' }
    CrossCA                        = @{ Eku = @(); Rid = '512', '519' }
    EFSRecovery                    = @{ Eku = '1.3.6.1.4.1.311.10.3.4.1'; Rid = '512', '519' }
    EnrollmentAgent                = @{ Eku = '1.3.6.1.4.1.311.20.2.1'; Rid = '512', '519' }
    EnrollmentAgentOffline         = @{ Eku = '1.3.6.1.4.1.311.20.2.1'; Rid = '512', '519'
        Flag = '1' }
    MachineEnrollmentAgent         = @{ Eku = '1.3.6.1.4.1.311.20.2.1'; Rid = '512', '519' }
    CEPEncryption                  = @{ Eku = '1.3.6.1.4.1.311.20.2.1'; Rid = '512', '519'
        Flag = '1' }
    ExchangeUser                   = @{ Eku = '1.3.6.1.5.5.7.3.4'; Rid = '512', '519'; Flag = '1' }
    RASAndIASServer                = @{ Eku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1'
        Rid = '512', '519', '553' }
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
        $flag = if ($row.Flag) { $row.Flag } else { '0' }
        Get-AddedTemplate -Name $name -Rid $row.Rid -Attribute @{
            'msPKI-Certificate-Name-Flag' = @($flag); pKIExtendedKeyUsage = @($row.Eku) }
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
