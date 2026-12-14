function Resolve-MtAnssiAdEntraKerberosController {
    <#
    .SYNOPSIS
    Takes the Microsoft Entra Kerberos server object out of a list of domain controllers.

    .DESCRIPTION
    Microsoft Entra Kerberos creates CN=AzureADKerberos,OU=Domain Controllers: a computer object
    that looks like a read-only domain controller and stands for no server (it never logs on, has
    no operating system, no SYSVOL and no entry in the sites). It is recognized by SID, never by
    name, which a rogue controller can bear.

    An account is a candidate only when it is read-only, its userAccountControl was read and has
    PARTIAL_SECRETS_ACCOUNT, and no domain controller entry of the sites points to it. A domain
    without a candidate, or whose only controllers are candidates, makes no search and keeps all
    its controllers. Otherwise the connection point of the Entra Kerberos server is read
    (Get-MtAnssiAdEntraKerberosSid) and a candidate is left out only when its SID is the one the
    connection point names. When the point cannot be read, or the domain SID or the SID of a
    candidate is not known, nothing is left out and Undetermined names the candidates.

    Returns Controller (the controllers to judge), Entra (the object left out, or $null) and
    Undetermined (the names of candidates that could not be told apart, with Reason).

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER State
    The state returned by Get-MtADDomainState: the Domain and ProtocolEvidence properties are used.

    .EXAMPLE
    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $controllers -State $adState

    Returns the controllers without the Entra Kerberos object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [object] $State
    )

    $all = @($Controller)
    $result = [pscustomobject]@{
        Controller = $all; Entra = $null; Undetermined = @(); Reason = ''
    }
    $candidates = @($all | Where-Object {
            $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $_.Computer.UserAccountControl
            $_.Type -eq 'ReadOnly' -and -not $_.EntryType -and ($flags -band 0x04000000) -ne 0
        })
    if ($candidates.Count -in 0, $all.Count) { return $result }

    $names = @($candidates | ForEach-Object { [string]$_.Computer.Name })
    $domainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    $domainDn = [string]$State.ProtocolEvidence.DefaultNamingContext
    $point = Get-MtAnssiAdEntraKerberosSid -Evidence $State.ProtocolEvidence `
        -DomainDn $domainDn -DomainSid $domainSid
    if ($point.Status -eq 'Failed') {
        $result.Undetermined = $names
        $result.Reason = $point.Reason
        return $result
    }
    if ($point.Status -eq 'NotRecognized') { return $result }

    $match = @($candidates | Where-Object {
            (ConvertFrom-MtAnssiAdSidValue -Value $_.Computer.Sid) -ieq $point.Sid
        })
    $other = $candidates
    if ($match.Count -eq 1) {
        $result.Entra = $match[0]
        $result.Controller = @($all | Where-Object { $_ -ne $match[0] })
        $other = @($candidates | Where-Object { $_ -ne $match[0] })
    }
    $unread = @($other | Where-Object { -not (ConvertFrom-MtAnssiAdSidValue `
                    -Value $_.Computer.Sid) })
    if ($unread.Count -gt 0) {
        $result.Undetermined = @($unread | ForEach-Object { [string]$_.Computer.Name })
        $result.Reason = 'the SID of the account was not read'
    }
    return $result
}
