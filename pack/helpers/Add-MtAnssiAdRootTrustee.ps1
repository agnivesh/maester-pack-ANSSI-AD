function Add-MtAnssiAdRootTrustee {
    <#
    .SYNOPSIS
    Trusts the principals of a child domain that an administrator group of the forest root holds.

    .DESCRIPTION
    Such an account is privileged, but no group of its own domain shows it, so the trusted set
    lacks it and its rights would be reported. Asks once for each SID of a collected account or
    group (Test-MtAnssiAdRootAdminMember) and adds those found to TrustedSid
    of the context. When the question cannot be answered because the search failed, the rights are
    in doubt: the reason goes to DoubtBySid (Get-MtAnssiAdRightDoubt). Does nothing in the forest
    root domain, or when the SID of the root is not known.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext. Its TrustedSid and DoubtBySid are changed.

    .PARAMETER Sid
    The SIDs of the principals with a right that are not trusted.

    .EXAMPLE
    Add-MtAnssiAdRootTrustee -Context $context -Sid $rows.Sid

    Completes $context.TrustedSid.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()] [string[]] $Sid
    )

    $root = $Context.ForestRootSid
    if (-not $root -or $root -eq $Context.DomainSid) { return }
    foreach ($value in $Sid | Sort-Object -Unique) {
        $entry = $Context.Privileged.Index.BySid[$value]
        if (-not $entry -or (Test-MtAnssiAdBroadSid -Sid $value)) { continue }
        if (-not $Context.RootAsked.Add($value)) { continue }
        try {
            if (Test-MtAnssiAdRootAdminMember -Context $Context -Entry $entry) {
                $null = $Context.TrustedSid.Add($value)
            }
        } catch {
            $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
            $Context.DoubtBySid[$value] = "Its groups could not be read ($message), so it may be " +
            'in Enterprise Admins of the forest root domain.'
        }
    }
}
