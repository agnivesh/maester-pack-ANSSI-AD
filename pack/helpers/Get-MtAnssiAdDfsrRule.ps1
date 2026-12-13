function Get-MtAnssiAdDfsrRule {
    <#
    .SYNOPSIS
    Returns the rights to change one setting that controls how SYSVOL is replicated.

    .DESCRIPTION
    ANSSI names the danger as a new member of the replication group, which can then change SYSVOL
    everywhere. Writing a single attribute can lead to the same or stop the replication of
    policies: which computer a member is, which member a subscriber is, which folder and content
    set a subscription replicates, whether it is enabled, read-only or authoritative
    (msDFSR-Options; Microsoft documents msDFSR-Enabled and msDFSR-Options as the way to make one
    copy of SYSVOL the authoritative one), what is filtered out, and from whom and when a
    connection replicates. Each of them needs more than the write itself to be of use, so they
    have level 2, like adding a member.

    The GUIDs are the schemaIDGUIDs of Microsoft's schema (MS-ADA2, and MS-ADA1 for fromServer),
    and each row names the classes that have the attribute. Sizes, staging, compression, names and
    the attributes reserved for future use are left out. msDFSR-DisablePacketPrivacy is one of
    these: MS-ADA2 reserves it, and Microsoft's DFS Replication FAQ says that the service always
    encrypts its traffic and that this cannot be turned off.

    .EXAMPLE
    Get-MtAnssiAdDfsrRule

    Returns the rows in the form of Get-MtAnssiAdAceRule.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $subscription = 'msDFSR-Subscription'
    $filtered = 'msDFSR-ReplicationGroup', 'msDFSR-ContentSet'
    $setting = @(
        @{ Type = '6c7b5785-3d21-41bf-8a8a-627941544d5a'; Class = 'msDFSR-Member' }
        @{ Type = '261337aa-f1c3-44b2-bbea-c88d49e6f0c7'; Class = 'msDFSR-Subscriber' }
        @{ Type = '2dad8796-7619-4ff8-966e-0a5cc67b287f'
            Class = 'msDFSR-Subscriber', $subscription }
        @{ Type = '1035a8e1-67a8-4c21-b7bb-031cdf99d7a0'; Class = $subscription }
        @{ Type = 'd7d5e8c1-e61f-464f-9fcf-20bbe0a2ec54'; Class = $subscription }
        @{ Type = '5ac48021-e447-46e7-9d23-92c0c6a90dfb'; Class = $subscription }
        @{ Type = '03726ae7-8e7d-4446-8aae-a91657c00993'
            Class = $subscription, 'msDFSR-Connection' }
        @{ Type = 'd6d67084-c720-417d-8647-b696237a114c'
            Class = $filtered + $subscription + 'msDFSR-Connection' }
        @{ Type = 'd68270ac-a5dc-4841-a6ac-cd68be38c181'; Class = $filtered }
        @{ Type = '93c7b477-1f2e-4b40-b7bf-007e8d038ccf'; Class = $filtered }
        @{ Type = '4699f15f-a71f-48e2-9ff5-5897c0759205'
            Class = 'msDFSR-ReplicationGroup', 'msDFSR-Connection' }
        @{ Type = 'bf967979-0de6-11d0-a285-00aa003049e2'; Class = 'msDFSR-Connection' }
    )
    foreach ($item in $setting) {
        [PSCustomObject]@{
            Control = 'WriteReplicationSetting'; Level = 2; Mask = [uint32]0x20
            ObjectType = $item.Type; IgnoreType = $null
            Class = [System.Collections.Generic.HashSet[string]]::new([string[]]$item.Class,
                [System.StringComparer]::OrdinalIgnoreCase)
        }
    }
}
