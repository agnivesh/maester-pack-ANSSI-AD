function Get-MtAnssiAdRevealRule {
    <#
    .SYNOPSIS
    Returns the rights to choose which secrets a read-only domain controller may store.

    .DESCRIPTION
    An attacker who controls a read-only domain controller gets the secrets it may store. Writing
    msDS-RevealOnDemandGroup (303d9f4a) adds accounts to these, and writing msDS-NeverRevealGroup
    (15585999) removes the exceptions. The right needs control of the server to be of use, so it
    has level 2, potentially dangerous. Get-MtAnssiAdRodcControl keeps it on read-only domain
    controllers only: other servers do not use the attributes.

    .EXAMPLE
    Get-MtAnssiAdRevealRule

    Returns two rows in the form of Get-MtAnssiAdAceRule.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($type in '303d9f4a-1dd6-4b38-8fc5-33afe8c988ad',
        '15585999-fd49-4d66-b25d-eeb96aba8174') {
        [PSCustomObject]@{
            Control = 'WriteRevealGroup'; Level = 2; Mask = [uint32]0x20; ObjectType = $type
            Class = $null; IgnoreType = $null
        }
    }
}
