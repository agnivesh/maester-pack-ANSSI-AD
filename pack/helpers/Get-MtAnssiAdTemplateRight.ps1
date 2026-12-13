function Get-MtAnssiAdTemplateRight {
    <#
    .SYNOPSIS
    Lists the dangerous rights that AdminSDHolder passes on to the objects it protects.

    .DESCRIPTION
    Active Directory copies the permissions of AdminSDHolder to protected users, computers and
    groups (MS-ADTS 3.1.1.6.1). A right on an attribute of one of these classes therefore
    matters, although AdminSDHolder is a container. Judges the object once as each class
    (Get-MtAnssiAdUntrustedRight) and returns each right once.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Object
    The AdminSDHolder object, as Read-MtAnssiAdPermission returns it.

    .EXAMPLE
    Get-MtAnssiAdTemplateRight -Context $context -Object $read.Object

    Returns the rows to give to Write-MtAnssiAdPermissionVerdict.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($class in @(, @('top', 'user')) + @(, @('top', 'user', 'computer')) +
        @(, @('top', 'group'))) {
        $copy = foreach ($item in $Object) {
            $clone = $item.PSObject.Copy()
            $clone.ObjectClass = $class
            $clone
        }
        foreach ($row in @(Get-MtAnssiAdUntrustedRight -Context $Context -Object @($copy))) {
            if ($seen.Add("$($row.Sid)|$($row.Control)|$($row.IsInherited)")) { $row }
        }
    }
}
