# Additional Local or Domain Groups (Active Directory)

## Metadata

| Key          | Value                             |
|--------------|-----------------------------------|
| ID           | TRR0000                           |
| External IDs | [T1098.007]                       |
| Tactics      | Persistence, Privilege Escalation |
| Platforms    | Active Directory                  |
| Contributors | John McGuinness                   |

### Scope Statement

This TRR covers adding a principal to a domain security group in Active
Directory Domain Services through an originating write of the group object's
`member` attribute on a writable domain controller.

A group created by a request that carries its `member` values is in scope.
A domain's Builtin container includes groups that are defined with the Domain
Local scope,[^1] and they are in scope; local groups in the Security Accounts
Manager database of a member server or workstation are not.[^2] A requested
`primaryGroupID` write is out of scope because, before that update, the object
must already be in the new group's `member` attribute.[^3] Setting the
`UF_SERVER_TRUST_ACCOUNT` bit in a computer account's `userAccountControl` is
out of scope: the account's primary group must become Domain
Controllers,[^4][^5] and on Windows Server 2025 that group gains no `member`
value.

## Technique Overview

An adversary adds an account they control to a domain group to maintain
persistent access to the domain.[^6] The adversary, who must already hold
sufficient permissions on the domain,[^7] has a domain controller write the
account into the group object's `member` attribute. Machine accounts may also
be added, which allows the local SYSTEM account of the computer to gain
privileges on the domain.[^6]

## Technical Background

### Groups and the `member` Attribute

A group object's `groupType` attribute specifies its type, security or
distribution, and its scope: global, domain local, or universal.[^8] Its
`member` attribute contains the distinguished names of the objects that are
members of the group,[^9] which can be users, computers, or other groups.[^10]
`member` is a forward link attribute[^10] that is updated whenever a user is
added to or removed from a group.[^11]

The back link attribute `memberOf` enables navigation from a member to the
groups that contain it.[^10] `memberOf` is computed and is not stored,[^12] and
a Modify of a user object or a group object may not carry it.[^13]

### Directory Interfaces

The directory system agent runs on each domain controller, provides access to
the data store, and is part of the LSA subsystem.[^14] An originating Modify
succeeds only when the object resides in a writable naming-context replica, a
constraint that is not enforced for replicated updates,[^13] and a read-only
domain controller does not accept originating updates.[^10]

LDAP is the primary access protocol for Active Directory,[^10] served on port
389 and, as LDAP SSL, on port 636.[^15] An LDAP Modify request with an `add`
change adds the listed values to the named attribute,[^16] and the LDAP API
adds members to a group through its `ldap_modify*` functions.[^9]

Active Directory Web Services (ADWS) permits access to Active Directory
through SOAP-based web service protocols such as WS-Transfer,[^17] and its
endpoints listen on TCP port 9389.[^18] The cmdlets of the Active Directory
PowerShell module connect to ADWS on that port, and ADWS connects to the local
Active Directory instance on behalf of the cmdlet.[^19] `Add-ADGroupMember`
adds users, groups, service accounts, or computers as members of a
group.[^20] An MS-WSTIM Put performs each requested change against the named
attribute of the targeted object;[^21] this TRR derives that a Put adding a
`member` value reaches the same directory write as an LDAP Modify.

The SAM remote protocol, MS-SAMR, runs over RPC over SMB on the `\PIPE\samr`
named pipe, or over RPC over TCP with dynamic endpoints.[^22] Its
`SamrAddMemberToGroup` and `SamrAddMemberToAlias` methods must each update the
`member` attribute of the group or alias they are called on.[^23][^24]
`NetGroupAddUser` gives an existing user account membership in an existing
global group, in Active Directory when the server is a domain controller,[^25]
and `net group` with `/domain` performs its operation on the domain controller
of the current domain.[^26] On Windows Server 2025, `net localgroup` run on a
domain controller adds a member to a domain local security group, as does a
`NetLocalGroupAddMembers` call sent from another computer to the domain
controller.

Members can be specified when a group is created through the ADSI method
`IDirectoryObject::CreateDSObject`.[^9] The Add operation that creates an
object takes a requester-supplied distinguished name and the set of attributes
that define the new object,[^27] and an MS-WSTIM Create assigns the new object
the attribute values named in the request.[^28]

### Access Checks

An access check compares the permissions an operation requires with those
granted to the requestor's security identifier.[^29] For an originating Modify
the requester needs `RIGHT_DS_WRITE_PROPERTY` on every attribute the operation
directly affects.[^30] In some cases a requester who lacks that right and
holds `RIGHT_DS_WRITE_PROPERTY_EXTENDED`, the validated write right, is
allowed the write, subject to additional constraints on the attribute
value.[^31] Self-Membership is the validated write right for the `member`
attribute,[^32] and it allows only the caller's own account to be added to or
removed from the group.[^33]

MS-SAMR maps the add-member access of a group handle and of an alias handle to
the directory's write-property right on the `member` attribute.[^34][^35] SAMR
substitutes, in full or in part, its own access-check methodology for the
MS-ADTS checks that LDAP and WS-Transfer perform.[^29]

For regular object creation the requester must hold `RIGHT_DS_CREATE_CHILD` on
the parent object for the class of the object being added.[^36]

### Telemetry

Win 4662 (SACL), an event of the Audit Directory Service Access subcategory,
generates when an operation is performed on an Active Directory object, only
if an appropriate SACL is set on the object and the operation meets it.[^37]
Its access rights include Create Child, Write Property, and SELF, the right to
perform an operation controlled by a validated write access right.[^37]

Win 5136 (SACL) generates when an Active Directory object is modified, only if
the object's SACL audits the Write action for the modified attributes.[^38]
Win 5137 (SACL) generates when an object is created, only if the parent
object's SACL has a Create auditing entry for specific classes or objects, and
it records the class of the created object.[^39] Both are events of the Audit
Directory Service Changes subcategory, which logs events only on domain
controllers.[^40]

Win 4732 (Security Group Management) generates when a new member is added to a
security-enabled local group, one event for each added member.[^41] The event
records the account that requested the add and the added member's SID and
distinguished name.[^41] Win 4735 (Security Group Management) generates when
such a group is changed,[^42] and Win 4731 (Security Group Management) when
one is created.[^43] Each has a global and a universal counterpart, the same
event generated for a global or a universal security group.[^44] On Windows
Server 2025, with Security Group Management audited for success, a domain
controller writes the nine records by group scope as follows.

| Group scope | Member added | Group changed | Group created |
|---|---|---|---|
| Domain local | Win 4732 (Security Group Management) | Win 4735 (Security Group Management) | Win 4731 (Security Group Management) |
| Global | Win 4728 (Security Group Management) | Win 4737 (Security Group Management) | Win 4727 (Security Group Management) |
| Universal | Win 4756 (Security Group Management) | Win 4755 (Security Group Management) | Win 4754 (Security Group Management) |

A 4732 for a built-in group carries `Builtin` as its Group Domain value;[^41]
it follows from that value and the scope of the Builtin container's groups
that an add to a Builtin group is the domain local case.

> [!NOTE]
>
> Domain Admins is a global group, and Enterprise Admins is a universal group
> if its domain is in native mode.[^1]

Win 4624 (Logon) generates when a logon session is created, on the computer
that was accessed, and its Logon Type 3 is a user or computer logged on to
that computer from the network.[^45] Which of its address, port, and
workstation fields are populated depends on the authentication context and
protocol.[^45] Win 5145 (Detailed File Share) generates on each access to a
network share object.[^46]

On Windows Server 2025 the 5136 and 5137 records of a request can carry
timestamps seconds later than its 4662 and group management records, and the
gap can be nearly ten seconds.

On Windows Server 2025, the records of an LDAP member add to a global group are
written on the domain controller that performs the write; one that receives the
value by replication, with the same audit settings, writes none.

Where a procedure names a record for an operation without a footnote, this
TRR derives that placement from the facts stated in [Technical Background] and
in that procedure.

## Procedures

| ID | Title | Tactic |
|---|---|---|
| TRR0000.AD.A | Add Member to Existing Group | Persistence, Privilege Escalation |
| TRR0000.AD.B | Create Group with Members | Persistence, Privilege Escalation |

### Procedure A: Add Member to Existing Group

A requester asks a writable domain controller to add a value to the `member`
attribute of an existing group (`Receive Directory Request`). The domain
controller checks the requester's right to write that attribute
(`Access AD Object`) and writes the value (`Write AD Attribute`). The right is
the write-property or Self-Membership right described in [Access Checks]. This
TRR treats a request over LDAP, ADWS, or SAMR, and the addition of a user,
computer, service account, or group, as instances of this procedure: by the
facts in [Directory Interfaces], each passes through the same three
operations.

This TRR also treats as an instance a write that a service makes in its own
context for a caller. Exchange Server performs an action that its role-based
access control allows in the context of the Exchange Trusted Subsystem and not
the user's,[^47] and its `Add-DistributionGroupMember` cmdlet adds a recipient
to a mail-enabled security group.[^48] Microsoft Entra Cloud Sync can provision
groups and group memberships from Microsoft Entra ID to on-premises Active
Directory Domain Services.[^49] The Cloud Sync provisioning agent must be able
to communicate with domain controllers over LDAP[^50] and runs under a group
managed service account.[^51]

The record and access statements in this procedure are for Windows Server 2025
with each record's audit subcategory audited for success. At
`Receive Directory Request`, a member-add request sent with NTLM from a
computer not joined to the domain, over LDAP, `NetGroupAddUser`, or
`Add-ADGroupMember`, can create a session that the domain controller records
as Win 4624 (Logon) with Logon Type 3. For an LDAP or `NetGroupAddUser`
request that record carries the requesting computer's address, and its logon
ID is the subject logon ID of the request's member-added record. For an
`Add-ADGroupMember` request there are two records, each with `-` as the
address and the computer's name as the workstation name. A later request can
reuse that session and write no 4624 of its own, and an LDAP Modify made on
the domain controller itself, in the requester's existing logon session,
writes none. A request sent with Kerberos from another domain controller of the
domain can write Win 4624 (Logon) records with Logon Type 3, the Kerberos
package, no workstation name, no address over `Add-ADGroupMember`, and the
requester's address over LDAP or `NetGroupAddUser`. An LDAP simple bind over
TLS from a computer not joined to the domain can write a Win 4624 (Logon)
record with Logon Type 3, logon process `Advapi`, the domain controller's own
name as workstation name, and the requester's address.

At the same operation, a `NetGroupAddUser` or `NetLocalGroupAddMembers`
call sent from another computer writes a Win 5145 (Detailed File Share) record
with share name `\\*\IPC$`, relative target name `samr`, and the caller's
address, including a `NetGroupAddUser` call that is refused. This TRR derives
from that target name and the MS-SAMR endpoint in [Directory Interfaces] that
the two calls reach the domain controller as MS-SAMR over SMB. `net group` and
`net localgroup` commands run on the domain controller write no 5145.

At `Access AD Object`, an LDAP or `Add-ADGroupMember` request writes a
Win 4662 (SACL) record when the group's SACL audits the access: Write
Property, or SELF for a self-add under Self-Membership. An account whose one
access-control entry on a group grants Self-Membership can add itself by
either request; the same self-add through `NetGroupAddUser` is refused and
writes no member-added record. An LDAP or `Add-ADGroupMember` request under
Self-Membership that names another account is refused and still writes a
Win 4662 (SACL) record.

At `Write AD Attribute`, an add over LDAP, `Add-ADGroupMember`, `net group`,
`net localgroup`, `NetGroupAddUser`, or `NetLocalGroupAddMembers` writes the
member-added record and the group-changed record that the table in [Telemetry]
gives for the group's scope. The records of an `Add-ADGroupMember` add name
the requesting account as their subject. An LDAP or `Add-ADGroupMember`
request also writes a Win 5136 (SACL) record that names `member` and the added
value when the group's SACL audits the write, self-adds under Self-Membership
included. Under an inherited auditing entry that audits Write Property for
Everyone, the two `net` commands and the `NetGroupAddUser` and
`NetLocalGroupAddMembers` calls write neither a 4662 nor a 5136. An LDAP Modify
that adds a member to a global group while the group's `groupType` makes it a
distribution group writes neither the member-added nor the group-changed
record of that table. When the group is changed back to a security group, it
keeps the member, and the change writes no member-added record. Each change of
`groupType` between security and distribution writes a
Win 4764 (Security Group Management) record.[^52]

#### Detection Data Model

![DDM - Add Member to Existing Group](ddms/trr0000_ad_a.png)

The red arrows trace `Receive Directory Request`, `Access AD Object`, and
`Write AD Attribute`.

### Procedure B: Create Group with Members

This procedure follows Procedure A through `Access AD Object` and diverges
there. The request creates the group and carries its `member` values, and the
domain controller creates the group object (`Add Directory Object`) and writes
the supplied values to its `member` attribute (`Write AD Attribute`). The
check at `Access AD Object` includes the create-child right in [Access Checks].
On Windows Server 2025, a requester holding that right and no write-property
right on `member` can supply the values in an LDAP Add. Such a requester can be
the new group's owner and, as owner, can grant itself the write-property right
on `member` and then add members, each add an instance of Procedure A. A
created group can confer access through its name: VMware ESXi hypervisors
joined to an Active Directory domain can consider any member of a domain group
named `ESX Admins` to have full administrative access by default.[^53] The
vulnerability described for that group, CVE-2024-37085,[^54] is resolved in
VMware ESXi 8.0 Update 3.[^55]

On Windows Server 2025, an LDAP Add that carries `member` values and a
`New-ADGroup`[^56] request that carries them in `-OtherAttributes`, each made
on the domain controller, create a group that holds those values. The MS-SAMR
create methods, `SamrCreateGroupInDomain` and `SamrCreateAliasInDomain`, take
a domain handle, a name, and a desired access as input.[^57][^58] It follows
that over SAMR a group's members arrive in add-member calls after the create,
each an instance of Procedure A, and that the 5145 record of that procedure
has no case here. On Windows Server 2025, an LDAP create sent with NTLM from a
computer not joined to the domain can write, at `Receive Directory Request`,
the Win 4624 (Logon) record described in Procedure A for an LDAP member add.
It follows from the 4624 definition in [Telemetry] and the session facts
of Procedure A that an ADWS create sent the same way can also be recorded
there as Win 4624 (Logon) with Logon Type 3.

The record statements below are for the release and audit settings
of Procedure A, with an auditing entry on the parent that audits Create Child
and Write Property for Everyone and applies to the parent and its descendants.
At `Access AD Object`, each of the two creates made on the domain controller,
when made by a creator that also holds the write-property right on `member`,
writes two Win 4662 (SACL) records. This TRR reads them as Create Child on the
parent and Write Property on the new group. `Add Directory Object` writes the
group-created record that the table in [Telemetry] gives for the group's scope,
and a Win 5137 (SACL) record whose object class is `group`.
`Write AD Attribute` writes one member-added record for each supplied value and
no group-changed record, and, for a creator that holds the write-property right
on `member`, one Win 5136 (SACL) record for each value. An LDAP Add by a
creator that holds the create-child right and no write-property right on
`member` writes one Win 4662 (SACL) record, with the Create Child access, and
no Win 5136 (SACL) record for a supplied value. The 4731 record of the LDAP Add
has no field that holds a member value.

#### Detection Data Model

![DDM - Create Group with Members](ddms/trr0000_ad_b.png)

The red arrows trace `Receive Directory Request`, `Access AD Object`,
`Add Directory Object`, and `Write AD Attribute`.

## Available Emulation Tests

| ID | Link |
|---|---|
| TRR0000.AD.A | [Atomic Test 1], [Atomic Test 2] |
| TRR0000.AD.B | |

## References

- [MITRE ATT&CK T1098.007 - Additional Local or Domain Groups]
- [Adding Members to Groups in a Domain - Microsoft Learn]
- [MS-ADTS Add Operation - Microsoft Learn]
- [MS-SAMR SamrAddMemberToGroup - Microsoft Learn]
- [MS-SAMR SamrAddMemberToAlias - Microsoft Learn]
- [Add-ADGroupMember - Microsoft Learn]
- [NetLocalGroupAddMembers - Microsoft Learn]
- [How to add special groups to built-in groups - Microsoft Learn]
- [Audit Security Group Management - Microsoft Learn]
- [Event 4624 - Microsoft Learn]
- [Event 4662 - Microsoft Learn]
- [Event 4731 - Microsoft Learn]
- [Event 4732 - Microsoft Learn]
- [Event 4735 - Microsoft Learn]
- [Event 4764 - Microsoft Learn]
- [Event 5136 - Microsoft Learn]
- [Event 5137 - Microsoft Learn]
- [Event 5145 - Microsoft Learn]
- [Microsoft - Ransomware Operators Exploit ESXi Hypervisor Vulnerability]
- [Atomic Red Team T1098]
- [Atomic Red Team T1136.002]

[T1098.007]: https://attack.mitre.org/techniques/T1098/007/

[Technical Background]: #technical-background
[Directory Interfaces]: #directory-interfaces
[Access Checks]: #access-checks
[Telemetry]: #telemetry

[MITRE ATT&CK T1098.007 - Additional Local or Domain Groups]: https://attack.mitre.org/techniques/T1098/007/
[Adding Members to Groups in a Domain - Microsoft Learn]: https://learn.microsoft.com/en-us/windows/win32/ad/adding-members-to-groups-in-a-domain
[MS-ADTS Add Operation - Microsoft Learn]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/17bfad30-9fcf-4597-94d4-c7af76e688e5
[MS-SAMR SamrAddMemberToGroup - Microsoft Learn]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/3c70fec3-6a2e-48ef-bd4e-aa2b3a1cd96a
[MS-SAMR SamrAddMemberToAlias - Microsoft Learn]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/9a5d2c35-e84b-4e59-b7b0-96c6fa0fc8d7
[Add-ADGroupMember - Microsoft Learn]: https://learn.microsoft.com/powershell/module/activedirectory/add-adgroupmember
[NetLocalGroupAddMembers - Microsoft Learn]: https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupaddmembers
[How to add special groups to built-in groups - Microsoft Learn]: https://learn.microsoft.com/troubleshoot/windows-server/active-directory/add-special-groups-to-built-in-groups
[Audit Security Group Management - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management
[Event 4624 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
[Event 4662 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662
[Event 4731 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4731
[Event 4732 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732
[Event 4735 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4735
[Event 4764 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4764
[Event 5136 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136
[Event 5137 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5137
[Event 5145 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145
[Microsoft - Ransomware Operators Exploit ESXi Hypervisor Vulnerability]: https://www.microsoft.com/en-us/security/blog/2024/07/29/ransomware-operators-exploit-esxi-hypervisor-vulnerability-for-mass-encryption/
[Atomic Red Team T1098]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1098/T1098.md
[Atomic Red Team T1136.002]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1136.002/T1136.002.md
[Atomic Test 1]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1136.002/T1136.002.md#atomic-test-1-create-a-new-windows-domain-admin-user
[Atomic Test 2]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1098/T1098.md#atomic-test-2-domain-account-and-group-manipulate

[^1]: [Active Directory Security Groups - Microsoft Learn](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)
[^2]: [NetLocalGroupAdd function (lmaccess.h) - Microsoft Learn](https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupadd)
[^3]: [MS-SAMR primaryGroupID - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/0fa91bfb-3199-4b45-99fb-18ac836fc444)
[^4]: [MS-SAMR userAccountControl - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/a2ad3e15-b839-49dc-9fa2-ee81b85bdcb1)
[^5]: [Security Identifiers - Microsoft Learn](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers)
[^6]: [MITRE ATT&CK T1098.007 - Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
[^7]: [MITRE ATT&CK T1098 - Account Manipulation](https://attack.mitre.org/techniques/T1098/)
[^8]: [Group-Type Attribute - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/adschema/a-grouptype)
[^9]: [Adding Members to Groups in a Domain - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/ad/adding-members-to-groups-in-a-domain)
[^10]: [MS-SAMR Glossary - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/7b2aeb27-92fc-41f6-8437-deb65d950921)
[^11]: [Member Attribute - Microsoft Learn](https://learn.microsoft.com/windows/win32/adschema/a-member)
[^12]: [Security Properties - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/ad/security-properties)
[^13]: [MS-ADTS Modify Operation Constraints - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/76df255d-dc67-4c1f-adc6-1e5b60021304)
[^14]: [Directory System Agent - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/ad/directory-system-agent)
[^15]: [Configure a Firewall for Active Directory Domains and Trusts - Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/config-firewall-for-ad-domains-and-trusts)
[^16]: [RFC 4511 - Lightweight Directory Access Protocol: The Protocol](https://www.rfc-editor.org/rfc/rfc4511.html)
[^17]: [MS-ADDM Active Directory Web Services Access - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-addm/b510d35c-27e3-4811-acff-a59d29c33a71)
[^18]: [MS-ADDM Active Directory Web Services Endpoints - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-addm/59205cf6-aa8e-4f7e-be57-8b63640bf9a4)
[^19]: [Specify a Server and Port for Active Directory PowerShell Cmdlets - Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/specify-server-port-active-directory-powershell-cmdlet)
[^20]: [Add-ADGroupMember - Microsoft Learn](https://learn.microsoft.com/powershell/module/activedirectory/add-adgroupmember)
[^21]: [MS-WSTIM Put - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstim/d621d2d0-b3c9-417a-8f56-65c1cb06899b)
[^22]: [MS-SAMR Transport - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/084da2e7-0ba0-44fc-8f17-e8a200c69eb5)
[^23]: [MS-SAMR SamrAddMemberToGroup - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/3c70fec3-6a2e-48ef-bd4e-aa2b3a1cd96a)
[^24]: [MS-SAMR SamrAddMemberToAlias - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/9a5d2c35-e84b-4e59-b7b0-96c6fa0fc8d7)
[^25]: [NetGroupAddUser Function - Microsoft Learn](https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netgroupadduser)
[^26]: [Net Group - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc754051%28v=ws.11%29)
[^27]: [MS-ADTS Add Operation - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/17bfad30-9fcf-4597-94d4-c7af76e688e5)
[^28]: [MS-WSTIM Create - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstim/8ce0ee1d-1204-4ad7-a200-3cab91186972)
[^29]: [MS-ADOD Security Elements - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adod/110cf106-f8c1-450f-b79c-e5ba80d59a88)
[^30]: [MS-ADTS Modify Operation Security Considerations - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c714e48c-ea21-48b0-913d-fc065ab3dda3)
[^31]: [MS-ADTS Validated Writes - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b2e5d03c-ae3b-4dab-8441-388789dd2438)
[^32]: [MS-ADTS Validated Write Rights - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/20504d60-43ec-458f-bc7a-754eb64446df)
[^33]: [Control Access Rights - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/ad/control-access-rights)
[^34]: [MS-SAMR SamrOpenGroup - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/d396e6c9-d04a-4729-b0d8-f50f2748f3c8)
[^35]: [MS-SAMR SamrOpenAlias - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/c3696b76-2005-4eba-820d-91fdded3422d)
[^36]: [MS-ADTS Add Operation Security Considerations - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/af608d52-1427-4dbc-aa74-dd51b33ae46b)
[^37]: [Event 4662 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662)
[^38]: [Event 5136 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
[^39]: [Event 5137 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5137)
[^40]: [Audit Directory Service Changes - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes)
[^41]: [Event 4732 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732)
[^42]: [Event 4735 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4735)
[^43]: [Event 4731 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4731)
[^44]: [Audit Security Group Management - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
[^45]: [Event 4624 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
[^46]: [Event 5145 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
[^47]: [Split Permissions in Exchange Server - Microsoft Learn](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)
[^48]: [Add-DistributionGroupMember - Microsoft Learn](https://learn.microsoft.com/powershell/module/exchangepowershell/add-distributiongroupmember?view=exchange-ps)
[^49]: [Provision Microsoft Entra ID Objects to AD - Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/cloud-sync/overview-provision-entra-id-to-active-directory)
[^50]: [Group Writeback with Microsoft Entra Cloud Sync - Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/group-writeback-cloud-sync)
[^51]: [Govern Cloud Users and Groups with Provisioning from On-Premises and Entra Connect Cloud Sync - Microsoft Learn](https://learn.microsoft.com/entra/id-governance/scenarios/provision-active-directory-to-entra-cloud-sync)
[^52]: [Event 4764 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4764)
[^53]: [Ransomware Operators Exploit ESXi Hypervisor Vulnerability for Mass Encryption - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2024/07/29/ransomware-operators-exploit-esxi-hypervisor-vulnerability-for-mass-encryption/)
[^54]: [VMSA-2024-0013: VMware ESXi and vCenter Server Updates Address Multiple Security Vulnerabilities - Broadcom](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24505)
[^55]: [VMware ESXi 8.0 Update 3 Release Notes - Broadcom](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/release-notes/esxi-update-and-patch-release-notes/vsphere-esxi-803-release-notes.html)
[^56]: [New-ADGroup - Microsoft Learn](https://learn.microsoft.com/powershell/module/activedirectory/new-adgroup)
[^57]: [MS-SAMR SamrCreateGroupInDomain - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/175c1cf9-4fa2-4837-9e5b-bb1f0f950bee)
[^58]: [MS-SAMR SamrCreateAliasInDomain - Microsoft Learn](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/7e505875-e44f-4f9d-922b-7ff3871c752d)
