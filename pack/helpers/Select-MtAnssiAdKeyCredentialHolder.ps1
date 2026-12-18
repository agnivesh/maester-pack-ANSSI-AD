function Select-MtAnssiAdKeyCredentialHolder {
    <#
    .SYNOPSIS
    Keeps the holders of key credentials that are privileged accounts or domain controllers.

    .DESCRIPTION
    A holder is a Machine when its distinguished name is that of a domain controller or of a
    privileged computer account, and a User when it is a privileged user. Any other object is
    counted in OutsideCount and not judged: Windows Hello for Business and registered devices
    write the attribute legitimately. Each value is read with ConvertFrom-MtAnssiAdKeyCredential.
    Returns Holder (Name, DistinguishedName, Role, Guid, the objectGUID as text or empty, and
    Value, the parsed values) and OutsideCount.

    .PARAMETER Row
    The rows of Read-MtAnssiAdKeyCredentialHolder.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER DomainController
    The result of Get-MtAnssiAdDomainController.

    .EXAMPLE
    Select-MtAnssiAdKeyCredentialHolder -Row $read.Row -Privileged $p -DomainController $dc
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Privileged,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    $role = @{}
    foreach ($account in @($Privileged.Account)) {
        $role[[string]$account.DistinguishedName] = if ($account.Kind -eq 'User') {
            'User'
        } else { 'Machine' }
    }
    foreach ($controller in $DomainController) {
        $role[[string]$controller.DistinguishedName] = 'Machine'
    }

    $holders = [System.Collections.Generic.List[object]]::new()
    $outside = 0
    foreach ($item in $Row) {
        $dn = [string]$item.DistinguishedName
        if (-not $role.ContainsKey($dn)) {
            $outside++
            continue
        }
        $bytes = @($item.Attribute['objectGUID'])[0]
        $guid = if ($bytes -is [byte[]] -and $bytes.Length -eq 16) {
            ([guid]::new($bytes)).ToString()
        } else { '' }
        $holders.Add([pscustomobject]@{
                Name              = [string]@($item.Attribute['sAMAccountName'])[0]
                DistinguishedName = $dn
                Role              = $role[$dn]
                Guid              = $guid
                Value             = @($item.Attribute['msDS-KeyCredentialLink'] |
                        ForEach-Object { ConvertFrom-MtAnssiAdKeyCredential -Value $_ })
            })
    }
    return [pscustomobject]@{ Holder = $holders.ToArray(); OutsideCount = $outside }
}
