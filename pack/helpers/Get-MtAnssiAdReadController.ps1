function Get-MtAnssiAdReadController {
    <#
    .SYNOPSIS
    Returns the domain controllers with what Maester or the pack read of their accounts.

    .DESCRIPTION
    Maester and the pack can read as different identities. The flags and the managedBy attribute
    come from Maester when it has a value, and otherwise from the pack's read. A controller that
    only the sites showed to Maester (Get-MtAnssiAdUnseenController) gets its row from the pack's
    read alone. Returns the same objects as Get-MtAnssiAdDomainController.

    .PARAMETER Object
    The objects that the pack read, with the attributes userAccountControl and managedBy.

    .PARAMETER Computer
    The computer accounts of the controllers that Maester returned.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdReadController -Object $read.Object -Computer $accounts -DomainController $entries

    Returns the controllers to judge.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    $known = @{}
    foreach ($item in $Computer) { $known[[string]$item.DistinguishedName] = $item }
    $account = foreach ($item in $Object) {
        $own = $known[[string]$item.DistinguishedName]
        if ($null -eq $item.Attribute) { $own; continue }
        $flags = @($own.UserAccountControl, @($item.Attribute['userAccountControl'])[0])
        $manager = @($own.ManagedBy, @($item.Attribute['managedBy'])[0])
        [PSCustomObject]@{
            DistinguishedName  = $item.DistinguishedName
            Name               = $item.Name
            UserAccountControl = $flags.Where({ $_ }, 'First')[0]
            PrimaryGroupId     = $own.PrimaryGroupId
            ManagedBy          = [string]$manager.Where({ $_ }, 'First')[0]
        }
    }
    Get-MtAnssiAdDomainController -Computer @($account | Where-Object { $_ }) `
        -DomainController $DomainController
}
