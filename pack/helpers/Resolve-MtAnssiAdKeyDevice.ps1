function Resolve-MtAnssiAdKeyDevice {
    <#
    .SYNOPSIS
    Finds which device identifiers of key credentials are computer objects of the domain.

    .DESCRIPTION
    The DeviceId of a key that Windows Hello for Business registers in AD is the objectGUID of
    the computer it was created on (Microsoft's script for msDS-KeyCredentialLink). This
    collects the DeviceId of the keys of privileged users that come from AD (source 0, usage
    NGC; Get-MtAnssiAdKeyDeviceId) and asks the directory, with the pack's own search and in
    chunks of 40, which of them is the objectGUID of a computer. Returns Resolved (the GUIDs
    found, as text; those of the chunks read before a failure stay), Gap, the sentence for a
    search that failed (the caller then does not know the answer for the rest), and
    SingleDomain, true only when a device was not found and the cross-references of the
    configuration partition show that this domain is the only one of the forest
    (Test-MtAnssiAdSingleDomainForest): only then can a device that is no computer here be said
    to be unknown in the forest.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with RootDSE and ProtocolEvidence.

    .PARAMETER Holder
    The holders of Select-MtAnssiAdKeyCredentialHolder.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown.

    .EXAMPLE
    Resolve-MtAnssiAdKeyDevice -State $adState -Holder $holders -SafeIdentity $safe
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Holder,
        [Parameter(Mandatory)] [string] $SafeIdentity
    )

    $all = @(Get-MtAnssiAdKeyDeviceId -Holder $Holder)
    $resolved = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    for ($start = 0; $start -lt $all.Count; $start += 40) {
        $chunk = $all[$start..([math]::Min($start + 39, $all.Count - 1))]
        $filter = '(&(objectClass=computer)(|' + (ConvertTo-MtAnssiAdGuidFilter -Guid $chunk) + '))'
        try {
            $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                    -SearchBase ([string]$State.RootDSE.DefaultNamingContext) `
                    -Filter $filter `
                    -Attribute @('sAMAccountName') -BinaryAttribute 'objectGUID')
        } catch {
            $failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
                -Subject 'The computers that created the keys'
            return [pscustomobject]@{
                Resolved = @($resolved); Gap = $failure; SingleDomain = $false }
        }
        foreach ($row in $rows) {
            $bytes = @($row.Attribute['objectGUID'])[0]
            if ($bytes -is [byte[]] -and $bytes.Length -eq 16) {
                [void]$resolved.Add(([guid]::new($bytes)).ToString())
            }
        }
    }
    $single = $false
    if (@($all | Where-Object { $_ -notin $resolved }).Count -gt 0) {
        $single = Test-MtAnssiAdSingleDomainForest -State $State
    }
    return [pscustomobject]@{ Resolved = @($resolved); Gap = ''; SingleDomain = $single }
}
