function Get-MtAnssiAdOidGroupWarning {
    <#
    .SYNOPSIS
    Says what is doubtful about a group that a template gives, from its scope and category.

    .DESCRIPTION
    Microsoft's guide to authentication mechanism assurance demands a security group of universal
    scope without members for a link, so a link to another group may have no effect (not
    verified: the template is reported all the same). The scope is read first: DomainLocal,
    Global and Universal are the values Maester gives when it read the group type. Anything
    else (Unknown, empty) means that it was not read, and so does the category then, since
    Maester gives Distribution when it did not read the type. A distribution group is named only
    when the scope was read. Returns an empty string for a universal security group.

    .PARAMETER Scope
    The GroupScope of the collected group.

    .PARAMETER Category
    The GroupCategory of the collected group.

    .EXAMPLE
    Get-MtAnssiAdOidGroupWarning -Scope 'Global' -Category 'Security'

    Returns the sentence, with a leading space.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string] $Scope = '',

        [AllowEmptyString()]
        [string] $Category = ''
    )

    $suffix = ' Microsoft demands a universal security group without members for a link, so ' +
    'the link may have no effect. This was not verified, and the template is reported all ' +
    'the same.'
    if ($Scope -notin 'DomainLocal', 'Global', 'Universal') {
        return ' The scope of the group was not read, so whether it is a universal security ' +
        'group is not known.' + $suffix
    }
    $notes = @()
    if ($Scope -ne 'Universal') { $notes += "a $Scope group, not a universal one" }
    if ($Category -eq 'Distribution') { $notes += 'a distribution group, not a security group' }
    if ($notes.Count -eq 0) { return '' }
    return " It is $($notes -join ' and ').$suffix"
}
