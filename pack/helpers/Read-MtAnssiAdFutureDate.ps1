function Read-MtAnssiAdFutureDate {
    <#
    .SYNOPSIS
    Reads the objects dated after a limit in the domain, configuration and schema partitions.

    .DESCRIPTION
    Asks the domain controller, with the pack's own search, for the objects whose whenCreated or
    whenChanged is later than the limit (an LDAP filter, so a large domain is not read in full),
    then checks each date again (Get-MtAnssiAdFutureDateObject). The partitions come from the root
    DSE of the state. Returns Object, the objects after the limit, and Gap, the sentences about
    what was not assessed: a partition that the root DSE did not name, a partition that could not
    be read, and the objects with a date that does not read as a time.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with RootDSE and ProtocolEvidence.

    .PARAMETER Limit
    The date in UTC that a date must be after to be reported.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Read-MtAnssiAdFutureDate -State $adState -Limit $limit -SafeIdentity $context.SafeIdentity

    Returns Object and Gap.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [datetime] $Limit,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $stamp = $Limit.AddSeconds(1).ToString('yyyyMMddHHmmss', [cultureinfo]::InvariantCulture)
    $filter = "(|(whenCreated>=$stamp.0Z)(whenChanged>=$stamp.0Z))"
    $partition = [ordered]@{
        'The domain partition'        = [string]$State.RootDSE.DefaultNamingContext
        'The configuration partition' = [string]$State.RootDSE.ConfigurationNamingContext
        'The schema partition'        = [string]$State.RootDSE.SchemaNamingContext
    }
    $gap = [System.Collections.Generic.List[string]]::new()
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($name in $partition.Keys) {
        $base = $partition[$name]
        if (-not $base) {
            $gap.Add("$name was not returned by the root DSE, so it was not read.")
            continue
        }
        try {
            $rows.AddRange([object[]]@(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                        -SearchBase $base -Filter $filter `
                        -Attribute @('whenCreated', 'whenChanged')))
        } catch {
            $gap.Add((Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
                        -Subject "The objects of $(Get-MtSafeMarkdown $base)"))
        }
    }
    # An object changed while the searches ran is not from the future.
    $future = Get-MtAnssiAdFutureDateObject -Row $rows.ToArray() `
        -Limit $Limit.Add($watch.Elapsed)
    if ($future.Unparsed -gt 0) {
        $gap.Add("$($future.Unparsed) object(s) returned a date the pack cannot read, so they " +
            'were not assessed.')
    }
    return [pscustomobject]@{ Object = @($future.Object); Gap = $gap.ToArray() }
}
