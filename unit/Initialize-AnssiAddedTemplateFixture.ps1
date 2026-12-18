# Test fixtures for the checks of certificate templates beyond the ANSSI checklist (104, 105, 103).
# Dot-source it in BeforeAll after Initialize-AnssiPermissionFixture.ps1.

$script:pks = "CN=Public Key Services,CN=Services,$script:configuration"
$script:enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'

# A template that only the administrators may enroll in, without usage and with a name from the
# directory. An attribute set to $null is left out, one set to an array replaces the default.
function Get-AddedTemplate {
    param([string] $Name, [hashtable[]] $Ace = @(), [hashtable] $Set = @{},
        [hashtable] $Attribute = @{}, [switch] $ByUsers)
    $entry = { param($Rid) @{ Type = 5; Flags = 0; Mask = 0x130; Sid = "$script:domainSid-$Rid"
            ObjectType = $script:enroll } }
    $value = @{ 'msPKI-Certificate-Name-Flag' = @('0') }
    foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
    foreach ($key in @($value.Keys)) { if ($null -eq $value[$key]) { $value.Remove($key) } }
    $item = @{
        Dn = "CN=$Name,CN=Certificate Templates,$script:pks"; Class = 'pKICertificateTemplate'
        Default = 'pKICertificateTemplate'; Attribute = $value
        Ace = @(& $entry 512) + @(if ($ByUsers) { & $entry 513 }) + $Ace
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

# The directory of a forest with one CA that publishes the templates named in Published, and
# trusts it for logon. The template User is there too, as in a default forest.
function Use-AddedTarget {
    param([string] $Name = 'Target_1', [hashtable] $Attribute = @{}, [hashtable] $Set = @{},
        [hashtable[]] $Ace = @(), [string[]] $Published = @($Name), [switch] $ByUsers,
        [hashtable] $Privileged = @{}, [object[]] $More = @())
    $item = Get-AddedTemplate -Name $Name -Attribute $Attribute -Set $Set -Ace $Ace `
        -ByUsers:$ByUsers
    $user = Get-AddedTemplate -Name 'User' -ByUsers -Attribute @{
        pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2') }
    $certificate = , [byte[]](0x30, 1, 2)
    Use-PermissionAd -Privileged $Privileged -Object @(
        $item
        $user
        $More
        Get-DirectoryObject -Dn "CN=CA1,CN=Enrollment Services,$script:pks" `
            -Class 'pKIEnrollmentService' -Attribute @{
            certificateTemplates = $Published; cACertificate = $certificate }
        Get-DirectoryObject -Dn "CN=NTAuthCertificates,$script:pks" `
            -Class 'certificationAuthority' -Attribute @{ cACertificate = $certificate })
}
