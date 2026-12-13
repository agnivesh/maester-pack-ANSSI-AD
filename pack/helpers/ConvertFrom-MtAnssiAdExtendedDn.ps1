function ConvertFrom-MtAnssiAdExtendedDn {
    <#
    .SYNOPSIS
    Splits an extended distinguished name into the plain name and the SID.

    .DESCRIPTION
    With the control LDAP_SERVER_EXTENDED_DN_OID and Flag 1, a domain controller returns each name
    as <GUID=...>;<SID=S-...>;name, or as <GUID=...>;name for an object without a SID (MS-ADTS
    3.1.1.3.4.1.5). Returns DistinguishedName and Sid, which is empty when the value gives none.
    The SID is read only from the part that the domain controller puts in front, after the GUID:
    a name that contains the same characters never gives a SID.

    .PARAMETER Value
    The value, as the directory returned it.

    .EXAMPLE
    (ConvertFrom-MtAnssiAdExtendedDn -Value $value).Sid

    Returns the SID of the object, for example S-1-5-21-1-2-3-519.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Value
    )

    $pattern = '^<GUID=[0-9a-f-]+>;(?:<SID=([^<>]+)>;)?(.+)$'
    if ($Value -notmatch $pattern) {
        return [pscustomobject]@{ DistinguishedName = $Value; Sid = '' }
    }
    $name, $sid = $Matches[2], [string]$Matches[1]
    if ($sid -notmatch '^S-1-\d+(-\d+)+$') { $sid = '' }
    return [pscustomobject]@{ DistinguishedName = $name; Sid = $sid }
}
