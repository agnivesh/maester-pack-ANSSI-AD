This test checks that the Active Directory consoles are not set up to run programs stored on ordinary file servers.

Display specifiers are forest-wide objects that tell the Active Directory consoles what to show, including extra entries in the right-click menu of users, groups and other objects. Such an entry can start any program or script, by path. When that path points to a share on an ordinary file server, whoever can write to that share can replace the script, and it then runs with the rights of the administrator who clicks the menu entry. That turns a file server, usually much less protected than the domain controllers, into a way to take over administrator accounts.

#### Remediation action

ANSSI recommends that scripts referenced by display specifiers be deleted or moved to the SYSVOL share of a domain controller. For each entry listed in the results with the location "File server", remove it from the display specifier if it is no longer used. If it is still needed, move the program to the SYSVOL share of the domain, which by default only administrators can change, and update the entry. Then check who can write to the old share and to the program, in case it was already tampered with.

Entries that point to SYSVOL or NETLOGON do not fail the test, but each should still be needed: remove the ones that are not.

#### How the test works

Maester does not collect display specifiers, so the pack reads them itself with one read-only LDAP
search: filter `(objectClass=*)` under `CN=DisplaySpecifiers` of the configuration partition (every
language container), attributes `name`, `adminContextMenu`, `shellContextMenu` and `objectClass`.
It keeps the objects of the class `displaySpecifier`. A filter on the class would miss an object
that hides its class: Active Directory treats a value the identity cannot read as absent, in the
filter too, while `(objectClass=*)` is true for every object. A static entry has the form `<order>,<menu text>,<command>`. The test fails for
each entry whose command holds a network path (`\\server\share\...` or `//server/share/...`)
on a share other than SYSVOL or NETLOGON, wherever the path stands: alone, in quotes, or as the
argument of an interpreter such as `wscript.exe`, `cmd /c` or `powershell -File`. Microsoft says
the command is run with ShellExecute, which also opens `file:` URLs and long UNC paths, so
`file://server/share/...`, `file:\\server\share\...`, `\\?\UNC\server\share\...` and
`\\.\UNC\server\share\...` are network paths too. `http:` and `https:` addresses, local paths and
the device paths `\\?\C:\` and `\\.\pipe` are not. A SYSVOL or NETLOGON share counts as
SYSVOL only on a server of the forest that Maester read: the DNS name of the domain or of the
forest root domain, the NetBIOS name of the domain, or the host name or short name of a domain
controller. The same share name on any other server is an ordinary file share and fails the test.
A share name may hold spaces, so it is read up to the next `\` or `/`, in quotes or not: Microsoft
says the command takes no parameters and may hold spaces, so `\\dc1\SYSVOL tools\run.cmd` is one
path on the share `SYSVOL tools`, and `"\\dc1\SYSVOL backup\x.vbs"` is on `SYSVOL backup`. Both
fail, and so does a share name followed by a space and more text. Outside double quotes, the share
name also ends at a space that comes before the end of the command, a character that a share name
cannot hold (`" / [ ] : | < > + = ; , * ?`, MS-FSCC 2.1.6) or `&`: `pushd \\dc1\NETLOGON && run.cmd`
and `\\dc1\NETLOGON /x` are on NETLOGON. A share name can hold `&`, so in a command that starts with
the path, such as `\\dc1\SYSVOL & tools\run.cmd`, it is part of the name. A single quote is a valid
character of a server or share name, so it does not end one: `'\\dc1\SYSVOL\x.ps1'` is on SYSVOL,
but `'\\dc1\SYSVOL'`, in single quotes and without a file, is read as another share and fails.
Only the exact names SYSVOL and NETLOGON count. Entries on SYSVOL or NETLOGON are listed but do
not fail. The
result shows the display specifier with its language code, the attribute, the program and its
location.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds
with no credential, as the identity that runs Maester. The result names that identity. When Maester
was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose
read access can differ, and the result says so.

Some things are not checked:

- entries that load a COM component (`<order>,{class ID}`): the component is installed on each
  administrator's computer, not stored in the directory;
- programs on a local drive or at an `http:` or `https:` address;
- the SYSVOL of another domain of the forest reached by that domain's name: only the scanned
  domain, the forest root domain and the domain controllers are known, so such an entry is
  reported as a file server;
- who can actually write to the shares.

The test does not pass on data it could not read: if the domain or the domain controllers were not
read (every domain has some), or the search fails, or finds no display specifier (every forest
holds them, so an empty answer points to missing read access), the test is skipped and gives the
error or the reason.

Two more cases prevent a pass. The test is skipped when it finds nothing else; when it finds an entry
anyway, it fails and gives them in the result:

- An object below `CN=DisplaySpecifiers` that hides its class may be a display specifier. It is
  counted, not judged. By default every authenticated user can read the display specifiers, so a
  default installation has none.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. The mode is unknown when Maester did not return the configuration, which prevents a pass
  too. When `dSHeuristics` returns no value, as by default, the result says so: an attribute
  that is not readable looks the same.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous Display Specifiers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_display_specifier)
- [Microsoft Learn: Display specifiers](https://learn.microsoft.com/windows/win32/ad/display-specifiers)
- [Microsoft Learn: MS-ADTS, Access Checks](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft Learn: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft Learn: MS-FSCC, Share name](https://learn.microsoft.com/openspecs/windows_protocols/ms-fscc/dc9978d7-6299-4c5a-a22d-a039cdc716ea)
- [Microsoft Learn: Registering a static context menu item](https://learn.microsoft.com/windows/win32/ad/registering-a-static-context-menu-item)

<!--- Results --->

%TestResult%
