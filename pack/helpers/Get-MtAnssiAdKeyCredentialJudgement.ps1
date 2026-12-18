function Get-MtAnssiAdKeyCredentialJudgement {
    <#
    .SYNOPSIS
    Judges each key credential of the privileged accounts and domain controllers.

    .DESCRIPTION
    Returns Finding, Listed and Unassessed, lists of rows with Name, Role, Usage, Source, Device,
    Created and Why.

    A value that does not follow MS-ADTS 2.2.20 is not assessed, never ignored.

    A Machine (a domain controller or a privileged computer) may hold a key that it registered
    for itself (Microsoft: domain-joined devices register one on a Windows Server 2016 or later
    domain controller). Microsoft documents no property of that key that a planted key could not
    copy, so every value of a machine is listed, and the sentence says whether its device ID is
    the objectGUID of the account.

    A privileged User may hold keys that Windows Hello for Business and security keys write. A
    key of another source than AD (Entra ID), a FIDO or file encryption key, a key with no device
    ID and a key with an unknown usage are listed. A key from AD with usage NGC is listed when its
    device ID is the objectGUID of a computer of the domain (Resolved). When it is no computer of
    the domain it is a finding only when this domain is the only one of the forest (SingleDomain),
    and is listed otherwise: its device may belong to another domain. When the device lookup
    failed (DeviceGap) the key is not assessed.

    .PARAMETER Holder
    The holders of Select-MtAnssiAdKeyCredentialHolder.

    .PARAMETER Resolved
    The device GUIDs that are computers of the domain (Resolve-MtAnssiAdKeyDevice).

    .PARAMETER DeviceGap
    The sentence of a failed device lookup, or empty.

    .PARAMETER SingleDomain
    True when this domain is the only one of the forest (Resolve-MtAnssiAdKeyDevice).

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialJudgement -Holder $holders -Resolved $found -DeviceGap ''
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Holder,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Resolved,
        [AllowEmptyString()] [string] $DeviceGap = '',
        [switch] $SingleDomain
    )

    $bucket = @{
        Finding    = [System.Collections.Generic.List[object]]::new()
        Listed     = [System.Collections.Generic.List[object]]::new()
        Unassessed = [System.Collections.Generic.List[object]]::new()
    }
    foreach ($item in $Holder) {
        foreach ($value in $item.Value) {
            $verdict = Get-MtAnssiAdKeyCredentialVerdict -Holder $item -Value $value `
                -Resolved $Resolved -DeviceGap $DeviceGap `
                -SingleDomain:$SingleDomain
            $bucket[$verdict.Kind].Add([pscustomobject]@{
                    Name    = $item.Name
                    Role    = $item.Role
                    Usage   = $verdict.Usage
                    Source  = $verdict.Source
                    Device  = $value.DeviceId
                    Created = $value.Created
                    Why     = $verdict.Why
                })
        }
    }
    return [pscustomobject]@{
        Finding    = $bucket.Finding.ToArray()
        Listed     = $bucket.Listed.ToArray()
        Unassessed = $bucket.Unassessed.ToArray()
    }
}
