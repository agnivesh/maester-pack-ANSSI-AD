function Add-MtAnssiAdRootTrustee {
    <#
    .SYNOPSIS
    Trusts the principals of a child domain that an administrator group of the forest root holds.

    .DESCRIPTION
    Such an account is privileged, but no group of its own domain shows it, so the trusted set
    lacks it and its rights would be reported. Asks once for each SID of a collected account or
    group (Test-MtAnssiAdRootAdminMember) and adds those found to TrustedSid of the context. Does
    nothing in the forest root domain, or when the SID of the root is not known.

    Only a positive answer changes anything. When a search fails, the rights stay findings,
    RootLookupNote of the context says so, and no other search is made.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext. Its TrustedSid, RootAsked, RootParent and
    RootLookupNote are changed.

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

    if ([string]$Context.ForestRootSid -in '', $Context.DomainSid) { return }
    if ($Context.RootLookupNote) { return }
    $entry = @($Sid | Where-Object { $_ -and $Context.RootAsked.Add($_) } |
            ForEach-Object { $Context.Privileged.Index.BySid[$_] } |
            Where-Object { $_ -and -not (Test-MtAnssiAdBroadSid -Sid $_.Sid) })
    try {
        # One search for all of them; the test below then reads only the groups above.
        Read-MtAnssiAdRootParent -Context $Context `
            -DistinguishedName @($entry | ForEach-Object { [string]$_.Item.DistinguishedName })
        foreach ($item in $entry) {
            if (Test-MtAnssiAdRootAdminMember -Context $Context -Entry $item) {
                $null = $Context.TrustedSid.Add($item.Sid)
            }
        }
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $Context.RootLookupNote = 'The groups of accounts of this domain with a right could not ' +
        "be read ($(Get-MtSafeMarkdown $message)): a reported account may be an administrator " +
        'through a group of the forest root domain.'
    }
}
