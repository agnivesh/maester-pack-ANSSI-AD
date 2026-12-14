function Find-MtAnssiAdUnseenDnsAdmins {
    <#
    .SYNOPSIS
    Looks for DnsAdmins by its account name alone when Maester returned no such group.

    .DESCRIPTION
    Maester finds the groups by their class, so a group that hides its class is missing, and
    whoever owns it can arrange that. The account name is unique in a domain. An object with that
    name is taken for the group unless its class, or its account type (sAMAccountType), shows
    something else.

    Returns Group, with DistinguishedName and Sid, added to the context
    (Add-MtAnssiAdUnseenDnsAdmins), or $null; and Gap, a sentence for the result that names the
    group found or says that a search failed, empty when there is no such group.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    $unseen = Find-MtAnssiAdUnseenDnsAdmins -Context $context

    Returns the group in $unseen.Group.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '', Justification = 'DnsAdmins is the name of one group.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context
    )

    $result = [pscustomobject]@{ Group = $null; Gap = '' }

    # Global, universal and domain local groups, for security and for distribution.
    $groupType = '268435456', '268435457', '536870912', '536870913'
    try {
        $row = Search-MtAnssiAdLdap -Evidence $Context.Evidence `
            -SearchBase $Context.NamingContext.Domain -Filter '(sAMAccountName=DnsAdmins)' `
            -Attribute 'objectClass', 'sAMAccountType', 'member' -BinaryAttribute 'objectSid' |
            Where-Object {
                $class = @($_.Attribute['objectClass'] | Where-Object { $_ })
                $type = [string]@($_.Attribute['sAMAccountType'])[0]
                'group' -in $class -or
                ($class.Count -eq 0 -and (-not $type -or $type -in $groupType))
            } | Select-Object -First 1
        if ($null -eq $row) { return $result }
        $result.Group = Add-MtAnssiAdUnseenDnsAdmins -Context $Context -Row $row
        $result.Gap = 'Maester did not return DnsAdmins, and the pack found it only by its ' +
        "account name ($(Get-MtSafeMarkdown $row.DistinguishedName)): the group may hide its " +
        'class or members.'
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $result.Gap = 'Maester returned no group named DnsAdmins, and the search of the pack ' +
        "for it failed: $(Get-MtSafeMarkdown $message)"
    }
    return $result
}
