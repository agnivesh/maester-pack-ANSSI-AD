function Get-MtAnssiAdKeyCredentialJudgement {
    <#
    .SYNOPSIS
    Judges each key credential of the privileged accounts and domain controllers.

    .DESCRIPTION
    Returns Finding, Listed and Unassessed, lists of rows with Name, Role, Usage, Source, Device,
    Created and Why.

    A Machine (a domain controller or a privileged computer) is expected to hold only the device
    key that its own computer made: usage NGC, source AD and a DeviceId equal to its own
    objectGUID (Microsoft: domain-joined devices register a key for their computer account on a
    Windows Server 2016 or later domain controller). Anything else is a finding, and so is a
    value that does not follow MS-ADTS 2.2.20. A missing objectGUID is not assessed.

    A privileged User may hold keys that Windows Hello for Business and security keys write. A
    key from AD whose DeviceId is the objectGUID of a computer of the domain (Resolved) is listed.
    A key from AD without a device, or with a device that is no computer of the domain, is a
    finding. A key of another source, or a FIDO or FEK key, is listed as one that the directory
    cannot check. Another usage is a finding. When the device lookup failed (DeviceGap), the keys
    that depend on it are not assessed.

    .PARAMETER Holder
    The holders of Select-MtAnssiAdKeyCredentialHolder.

    .PARAMETER Resolved
    The device GUIDs that are computers of the domain (Resolve-MtAnssiAdKeyDevice).

    .PARAMETER DeviceGap
    The sentence of a failed device lookup, or empty.

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialJudgement -Holder $holders -Resolved $found -DeviceGap ''
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Holder,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Resolved,
        [AllowEmptyString()] [string] $DeviceGap = ''
    )

    $bucket = @{
        Finding    = [System.Collections.Generic.List[object]]::new()
        Listed     = [System.Collections.Generic.List[object]]::new()
        Unassessed = [System.Collections.Generic.List[object]]::new()
    }
    foreach ($item in $Holder) {
        foreach ($value in $item.Value) {
            $verdict = Get-MtAnssiAdKeyCredentialVerdict -Holder $item -Value $value `
                -Resolved $Resolved -DeviceGap $DeviceGap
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
