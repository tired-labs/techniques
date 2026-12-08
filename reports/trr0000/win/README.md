# Credentials from Web Browsers

## Metadata

| Key          | Value                        |
|--------------|------------------------------|
| ID           | TRR0000                      |
| External IDs | [T1555.003]                  |
| Tactics      | Credential Access            |
| Platforms    | Windows                      |
| Contributors | John McGuinness              |

### Scope Statement

This TRR covers reading and decrypting locally stored saved usernames and
passwords from Chrome, Edge, Brave, Opera, Vivaldi, and Firefox on Windows,
across the three cryptographic paths those browsers use to protect the stored
credential rows.

Browser session cookies map to T1539 (Steal Web Session Cookie).[^1] This TRR
does not model three reads from a running browser, treating none as reading the
credential store or unwrapping a key: the memory search ATT&CK lists under
T1555.003,[^2] a memory read of decrypted passwords,[^3] and a DevTools autofill
read.[^4] Opera and Vivaldi are built on the Chromium engine,[^5][^6] and this
TRR folds them, with Edge and Brave, into the Chromium procedures.

## Technique Overview

Web browsers can save website usernames and passwords so they need not be
entered again, and can store them in an encrypted form within a credential
store.[^2] An attacker reads the encrypted store, obtains the key material that
protects it, and runs the browser-specific decryption to recover the plaintext
credentials. Adversaries may then attempt to recycle the recovered credentials
across different systems and accounts to expand access.[^2]

## Technical Background

### Chromium Credential Storage

Google Chrome stores its profiles by default under
`%LOCALAPPDATA%\Google\Chrome\User Data`, each profile a subdirectory of that
user data directory.[^7] Edge's default profile path is
`C:\Users\<Current-user>\AppData\Local\Microsoft\Edge\User Data\Default`.[^8]

`Login Data` is the per-profile password database,[^9] a SQLite database whose
`logins` table stores each password as an encrypted blob in `password_value`,
with the site and username in plain text.[^10] Chromium's password manager
constants define `Login Data For Account` beside `Login Data` for the account
store.[^9]

Chromium's SQLite wrapper opens a database in exclusive locking mode by default,
an OS-level advisory lock that does not protect the file from uncooperative
processes.[^11] With Chrome 156 or Edge 156 running, a byte read of `Login Data`
and a read-only SQLite connection to it can both succeed.

`Local State` is a file at the User Data root.[^12] Its `os_crypt` object
carries two Base64-encoded fields.[^13][^14] `os_crypt.encrypted_key` holds the
classic key, a random key encrypted with DPAPI.[^14] After Base64 decoding, the
buffer begins with the marker `DPAPI`,[^15] followed by the output of
`CryptProtectData` on the key, which Chromium calls without
`CRYPTPROTECT_LOCAL_MACHINE`.[^14] It follows from the flag rule in [DPAPI]
that the key is bound to the user's DPAPI context.

`os_crypt.app_bound_encrypted_key` holds the key managed by App-Bound
Encryption: after Base64 decoding the buffer begins with the marker `APPB`,[^16]
followed by the doubly-wrapped ciphertext that the elevation service in
[App-Bound Encryption] returns.[^17]

A version prefix on a `password_value` blob names its key: `v10` marks data
encrypted with the classic key[^14] and `v20` marks data encrypted with the
App-Bound key.[^16] This TRR derives from the AES-256-GCM key type each provider
assigns[^13][^15] that both row formats are decrypted with AES-256-GCM.

### App-Bound Encryption

Google introduced App-Bound Encryption on Windows in Chrome 127.[^18] Unlike
user DPAPI under the same-user rule in [DPAPI], App-Bound Encryption relies on a
privileged service that encodes the requesting application's identity into the
encrypted data and verifies it when decryption is attempted.[^18]

Chromium turned its new encryption method for saved passwords, OSCrypt Async, on
by default for new passwords and for re-encrypting existing ones in a change
first shipped to Stable in 137.0.7151.44.[^19][^20] With that method on, the
password store no longer requests output compatible with the classic
method,[^21] and the App-Bound provider has been used for encryption by default
since M130.[^22] It follows that on a supported install the rows Chrome 137 and
later write by default carry the `v20` prefix.

App-Bound operations are available only on a system-level install; on a per-user
install every call fails.[^23] Support further requires the default user data
directory, local disks for the browser and that directory, and no disabling
policy.[^24] A roaming Chrome or Windows profile also fails the check, and an
`FSLogix` registry key counts as a roaming Windows profile.[^24] At Chromium
tag 158.0.8127.38, the check calls `GetProfileType` and counts any reported
profile type greater than zero as a roaming Windows profile.[^25] The provider
encrypts only when every one of these checks passes.[^13]

The service is a Chromium-maintained COM server compiled into the standalone
executable `elevation_service.exe`,[^26] running with system privileges.[^18]
The browser instantiates the elevator CLSID as a COM local server and calls
`IElevator::EncryptData` and `IElevator::DecryptData` on it.[^24] Brave
registers its own elevator CLSID and IID,[^27] and its service compiles
Chromium's `Elevator` implementation, `DecryptData` included.[^28]

Chrome's installer registers its elevation service with start type
`SERVICE_DEMAND_START`, which the SCM starts when a process calls
`StartService`.[^29][^30] On Windows 11 Pro 25H2, the Edge 156 and Brave
elevation services can have the same start type. The SCM spawns the service
process when it starts a service, if necessary.[^31] The service process
signals exit when the last reference to its COM module is released, after which
the SCM launches a new process for inbound requests.[^32]

The browser generates a random key.[^13] The service generates `validation_data`
from the calling process, the executable's path with the executable name removed
and a final `Temp`, `Application`, or version directory trimmed.[^33][^34] It
wraps that data and the key twice with `CryptProtectData`,[^33] once inside
client impersonation and once in its own SYSTEM context.[^35]

On `DecryptData` the service unprotects the SYSTEM layer, then the user layer,
then validates the caller:[^17] it trims the current caller's executable path
the same way and byte-compares it against the stored `validation_data`.[^34] A
mismatch returns the validation failure without the key; a match returns the
decrypted key.[^17]

This TRR derives from `caller_validation.cc` that the service's caller
validation checks no signature or image hash.[^34] From Chrome 148 the browser
encrypts the key by default at a level that also records whether the caller runs
isolated, so a process not running isolated cannot decrypt data an isolated
process encrypted.[^36][^37] The elevation service counts a caller as isolated
when the caller's token holds an isolation security attribute.[^34] This TRR
derives that a Chrome 157 browser process can run without isolation, because the
token of such a process can lack that attribute.

When Chrome is launched with process isolation enabled and is not already
running with `--isolated`, a stub process asks the elevated service over COM to
launch the actual browser process with `--isolated` under a restricted
token.[^38] This TRR treats that service as the elevation service: Chrome's
launch code for the isolated browser calls `RunIsolatedChrome` on an object of
the same elevator CLSID.[^39][^24] Standard Medium integrity desktop processes
cannot open full-access handles (`PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`,
`PROCESS_CREATE_THREAD`) to the isolated browser process, due to its restricted
token and security descriptor constraints.[^38] Attacks executed with
Administrator, SYSTEM, or kernel privileges are outside the threat model of
process isolation.[^38]

Disabling process isolation in a Chrome setting re-encrypts the stored secrets
with a key that is not isolation-bound.[^38] Chrome supports a
`ProcessIsolationEnabled` policy from version 151 that turns process isolation
on or off.[^40] With the policy unset, Chrome follows the default rollout for
process isolation, under which the feature is gradually rolled out to an
increasing number of users.[^40] Edge supports a `ProcessIsolationEnabled`
policy from version 151.[^41] When it is enabled, Edge uses Process Isolation to
help improve browser security by preventing authorized applications on the
device from reading or modifying the contents of Edge's running processes.[^41]

The policy value `ApplicationBoundEncryptionEnabled` is a `REG_DWORD` under
`SOFTWARE\Policies\Microsoft\Edge`, where `0` disables it.[^42] Google's
`chrome.reg` policy file saves Chrome's policy keys under `HKEY_LOCAL_MACHINE`,
at `SOFTWARE\Policies\Google\Chrome`,[^43] and this TRR treats the Chrome value
there as the same `REG_DWORD`, with `0` disabling it. The Edge policy, enabled
or unset, binds the encryption keys used for local data storage to Microsoft
Edge whenever possible.[^42]

Disabling the Edge policy takes effect after a browser restart;[^42] this TRR
treats Chrome as needing the same restart. New data is then not encrypted with
App-Bound Encryption, and old data remains accessible.[^44]

> [!NOTE]
>
> In Chrome 137 and later the AES key in the DPAPI-decrypted blob can require
> decryption with CNG using a key from a Key Storage Provider.[^45]

### DPAPI

The Data Protection API consists of two functions, `CryptProtectData` and
`CryptUnprotectData`,[^46] whose public interfaces are part of
`crypt32.dll`.[^47] It associates data with an individual user, or with the
computer when the caller sets `CRYPTPROTECT_LOCAL_MACHINE`.[^48] This TRR treats
the DPAPI descriptions it takes from the October 2001 whitepaper on DPAPI in
Windows XP as current.[^47]

DPAPI generates a master key protected by the user's password.[^47] The
encrypted master key is stored in a master-key file in the user's profile
directory.[^47] The files sit under
`%APPDATA%\Microsoft\Protect\<SID>\<GUID>`.[^49][^50]

When the computer is a domain member, the client also encrypts the master key
with the domain controller's public key and stores that backup copy with the
password-protected one.[^47] Anyone who holds a domain's DPAPI backup keys can
decrypt DPAPI data for any domain user, even after the user's password
changes.[^51]

At runtime the DPAPI functions make a local RPC call to the Local Security
Authority (LSA).[^47] `CryptUnprotectData` decrypts with a session key it
creates from the user's logon credentials.[^52] All applications running under
the same user can access any protected data they know about.[^47]

Data protected with optional entropy can be unprotected only by a call that
supplies the same entropy.[^52] This TRR derives from the arguments of
Chromium's classic-key protect and unwrap calls that the key is protected with
no prompt structure and unwrapped with no entropy.[^14][^15][^52] It follows
that a same-user call needs only its logon session to unwrap the classic key.

### Firefox and NSS

NSS (Network Security Services) implements PKCS #11 on top of its existing
security modules.[^53] Firefox's package manifest lists the `nss3` library,[^54]
which this TRR treats as `nss3.dll` in the Firefox install directory.

Profile root directories are by default under
`%APPDATA%\Mozilla\Firefox\Profiles`, where `%APPDATA%` is the roaming
application data folder.[^55][^50] The login store builds the `logins.json` path
inside the profile directory and, when login backups are enabled, a
`logins-backup.json` backup path beside it.[^56] The NSS component takes the
profile directory as its database location and names its key database
`key4.db`.[^57]

`logins.json` holds one record per saved login, with the username and password
each encrypted.[^58] This TRR treats `key4.db` as holding the encrypted master
key.[^53][^59]

NSS turns the password into a key that depends on a global salt read from the
database and feeds the salted value to a PKCS #5 password-based encryption
function.[^60] Mozilla calls the password the primary (formerly master)
password.[^61] NSS selects the key database's encryption scheme by a database
property.[^60] Login entries are encrypted separately by the Secret Decoder
Ring.[^62]

It follows from the derivation's inputs, the password and the global salt,[^60]
that no Windows user secret enters it. A standalone process loads `nss3.dll`,
initializes NSS on the profile path, and decrypts saved logins with no prompt
when no primary password is set.[^63][^64] `PK11SDR_Decrypt` authenticates to
the NSS internal key slot before it finds the key its input names.[^65] The
authentication asks for the password only when the slot's token needs login and
is not logged in.[^66]

### Telemetry

This TRR derives from Sysmon's event list that Sysmon has no event for a read of
a file's contents.[^67] Sysmon 11 (FileCreate) logs a file being created or
overwritten,[^67] and a copy creates a new file at the destination.[^68]

Win 4663 (SACL), "An attempt was made to access an object", generates only if
the object's SACL has an ACE for the access right used[^69] and the Audit File
System subcategory is configured.[^70] The default file-system SACLs generate no
audit events,[^71] and the subcategory is off by default.[^70]

Win 5145 (Detailed File Share), "A network share object was checked to see
whether client can be granted desired access", is an event of the Audit Detailed
File Share subcategory.[^72] It generates on each access to a network share
object (file or folder).[^72] The event records the accessed file's path
relative to the network share.[^72]

The Windows 10 1803 manifest of the Microsoft-Windows-Kernel-File provider
defines event 15 with symbol `Read`,[^73] as does a manifest set[^74] collected
across mainline Windows 10 and 11 client releases from 1511 to 26H2.[^75] A
controller enables or disables event tracing in a provider, and the provider
defines what being enabled means;[^76] it follows that
Microsoft-Windows-Kernel-File ETW 15 (Read) reaches only a trace session for
which a controller has enabled the provider.

Win 4695 (DPAPI Activity), "Unprotection of auditable protected data was
attempted", generates when `CryptUnprotectData` unprotects data protected with
`CRYPTPROTECT_AUDIT`,[^77] a flag that generates an audit on protect and
unprotect when the data description is non-empty.[^48] The event's Audit DPAPI
Activity subcategory is off by default,[^77][^70] and its schema lists the
subject account and no process field.[^77] Chromium protects the classic key
with that flag and the product name as data description,[^14][^78] and both of
the elevation service's `CryptProtectData` calls pass it with a product-name
description.[^33]

A Microsoft-Windows-Crypto-DPAPI manifest defines event 16385
(`DPAPIDefInformationTaskMessage`) with a `CallerProcessID` field and assigns
the event to the provider's Debug channel.[^79] With that channel enabled on
Windows 11 Pro 25H2, Microsoft-Windows-Crypto-DPAPI ETW 16385
(DPAPIDefInformationTaskMessage) fires once per `CryptUnprotectData` call,
including Chrome 156's and Brave 156's classic-key unwraps and each of their
elevation services' two unwraps, and carries the caller's process ID.

Sysmon 1 (ProcessCreate) records a newly created process, and Sysmon 10
(ProcessAccess) reports a process opening another process.[^67] Sysmon 7
(ImageLoaded) logs a module loading into a process and is disabled by
default.[^67]

Win 4688 (Process Creation), "A new process has been created", generates
whenever a new process starts.[^80] The event's Audit Process Creation
subcategory is off by default.[^80][^70]

For the policy value in [App-Bound Encryption], Sysmon 13 (RegistryValueSet)
records registry value modifications and the DWORD value written.[^67] Win 4657
(SACL), "A registry value was modified", generates only if Set Value auditing is
in the key's SACL[^81] and the Audit Registry subcategory is configured, whose
default is off.[^81][^70]

Whether the final decryption of the credential rows is recorded is not
established.

Where a procedure names a record for an operation without a footnote, this TRR
derives that placement from the facts stated in [Technical Background] and in
that procedure.

## Procedures

| ID            | Title                             | Tactic            |
|---------------|-----------------------------------|-------------------|
| TRR0000.WIN.A | Chromium Classic DPAPI            | Credential Access |
| TRR0000.WIN.B | Chromium App-Bound Encryption     | Credential Access |
| TRR0000.WIN.C | Firefox NSS                       | Credential Access |

### Procedure A: Chromium Classic DPAPI (TRR0000.WIN.A)

This procedure decrypts saved credentials whose `password_value` prefix is
`v10`.[^14] It unwraps `os_crypt.encrypted_key` with one user-context
`CryptUnprotectData` call on the blob after the `DPAPI` marker is stripped,[^15]
a call any process running as the user can make under the rule in [DPAPI]. The
decrypted classic key can be extracted once and reused to decrypt login data
later.[^82] System-level installs of Opera 139 and Vivaldi 8.3 save `v10` rows.

This TRR derives from the `Read` symbol and `KERNEL_FILE_KEYWORD_READ` keyword
of Kernel-File event 15[^73] that the reads of `Login Data` and `Local State`
produce Microsoft-Windows-Kernel-File ETW 15 (Read) records in a trace session
that enables the provider with that keyword. Under the conditions in
[Telemetry], they can also produce Win 4663 (SACL) records.[^69] A copy of
either file produces a Sysmon 11 (FileCreate) record at the destination path.
The unwrap call produces a Win 4695 (DPAPI Activity) record when the Audit
DPAPI Activity subcategory is audited, and a
Microsoft-Windows-Crypto-DPAPI ETW 16385 (DPAPIDefInformationTaskMessage)
record under the channel condition in [Telemetry].

With administrative access to the victim, files under the browser profile paths
can be read over SMB from another host.[^82] It follows that a copy made that
way onto the reading host produces no Sysmon 11 (FileCreate) record on the
victim. With the Audit Detailed File Share subcategory audited for success,
reading either file through a share produces a Win 5145 (Detailed File Share)
record on the victim. On Windows 11 Pro 25H2 and 26H2, under the conditions in
[Telemetry] and with that subcategory audited for success, a share read from the
victim itself produces no Win 4663 (SACL) record. Under the same settings on
26H2, a share read from another host produces one, with process ID 4 (the System
process) and the remote logon's account as subject, and the read's
Microsoft-Windows-Kernel-File ETW 15 (Read) records carry that ID.

A variant reaches the same unwrap offline. The attacker copies `Local State` and
the user's master-key file and decrypts the master key offline with the user's
password or the domain backup key[^49][^83] before unwrapping
`os_crypt.encrypted_key`. Access to the domain backup keys is restricted to
domain administrators by default.[^51] It follows from working on copied files
that the variant makes no `CryptUnprotectData` call on the victim and needs no
code in the user's session. It follows from the LSA call in [DPAPI] that neither
DPAPI record in [Telemetry] arises on the victim at that unwrap. The master-key
file is an ordinary file in the user profile;[^49] this TRR treats a read of
that file as subject to the same records as the two shared reads.

Roaming profiles are stored on a server,[^84] and a Volume Shadow Copy snapshot
duplicates all of the data on the volume at one instant.[^85] This TRR derives
from those two facts that the master-key file is reachable without in-session
code from a file server share when the profile roams, or from a snapshot of the
profile volume. A client running as the owning user can also have a domain
controller decrypt the master key over RPC without elevated
privileges.[^49][^86] A user's master keys can also be decrypted with the user's
NTLM hash.[^86] On-host, with administrative access, the DPAPI keys of logged-on
users can be extracted from memory.[^49] This TRR derives that the owning user's
key, extracted that way, unwraps `os_crypt.encrypted_key` with no
`CryptUnprotectData` call, so that neither DPAPI record in [Telemetry] arises
for that unwrap.

A second variant begins with a registry write of the policy value in [App-Bound
Encryption]: setting `ApplicationBoundEncryptionEnabled` to `0` under
`HKEY_LOCAL_MACHINE`, where Edge also stores its Group Policy settings.[^87] A
write that changes an existing value produces a Sysmon 13 (RegistryValueSet)
record,[^67] as does the write that creates the value under Sysmon
version 15.15. Under the conditions in [Telemetry], either write produces a Win
4657 (SACL) record.[^81] A standard user has write access only under
`HKEY_CURRENT_USER`,[^88] which Chromium's policy loader reads as user
scope.[^89] Chrome 156 can honor the value set there, and Edge 156 can list it
as applied.

On Windows 11 Pro 25H2, the `Policies` key in that hive can be owned by SYSTEM
with an ACL, inherited by its subkeys, that grants write access to
Administrators and SYSTEM only. It follows that under that owner and ACL, the
write requires administrative privileges in either hive.

After the restart described in [App-Bound Encryption], Chrome 156 can save a new
row as `v10` while an existing `v20` row stays `v20`. This TRR derives from the
DPAPI key provider's `v10` data tag[^15] that rows saved while any support
condition in [App-Bound Encryption] fails are classic-key rows.

A third variant begins with a file write: a single user can place a prepared
hive as `NTUSER.MAN` in their home directory, and after a sign-out and sign-in
the mandatory-profile functionality prioritizes it over `NTUSER.DAT` as the
user hive.[^90] On Windows 11 Pro 26H2, a local account whose only group is
`Users` can copy a prepared hive file to `NTUSER.MAN` in its own profile root,
and the file can load as that account's hive at its next sign-in. How an account
without administrative rights comes to hold a loadable hive file is not
established. Placing the file by a copy produces a Sysmon 11 (FileCreate)
record.

In the session that follows, `GetProfileType`, the call named in [App-Bound
Encryption], can report a profile type greater than zero. With no policy value,
Chrome 158 can then save a new row as `v10` while an earlier row stays `v20`. It
follows from the check in [App-Bound Encryption] and from `GetProfileType`
retrieving the type of profile loaded for the current user[^91] that in such a
session Chrome 158.0.8127.38 does not use the App-Bound provider for new rows.

#### Detection Data Model

![TRR0000.WIN.A DDM](ddms/trr0000_win_a.png)

### Procedure B: Chromium App-Bound Encryption (TRR0000.WIN.B)

This procedure shares the same pipeline as TRR0000.WIN.A through Read Wrapped
Key Material. It decrypts saved credentials whose `password_value` prefix is
`v20`,[^16] the format Chrome's rows take under the conditions in [App-Bound
Encryption]. Edge 156 and Brave 156 can also save new rows in that format.

Under the SYSTEM layer described in [App-Bound Encryption], it follows from
DPAPI's per-user association in [DPAPI] that a user-context DPAPI call does not
unwrap the key in `os_crypt.app_bound_encrypted_key`; the operation is obtaining
the unwrapped App-Bound key, by whichever mechanism. The browser's own mechanism
is the `IElevator::DecryptData` call described in [App-Bound Encryption], with
the blob passed after the `APPB` marker is stripped.[^13]

Each start of `elevation_service.exe` to serve a `DecryptData` request produces
a Sysmon 1 (ProcessCreate) record, and the exit-and-relaunch behavior in
[App-Bound Encryption] lets that occur more than once per boot. It follows from
the SCM spawning the service process that the SCM's process is the parent. The
service's two unprotect calls produce Win 4695 (DPAPI Activity) records when the
Audit DPAPI Activity subcategory is audited, and Microsoft-Windows-Crypto-DPAPI
ETW 16385 (DPAPIDefInformationTaskMessage) records under the channel condition
in [Telemetry].

Where the browser runs isolated, [App-Bound Encryption] states what process
isolation prevents. This TRR describes four families of mechanisms that reach
the key. The first calls `DecryptData` from a payload in the browser's install
directory: the attacker first acquires local administrator privileges and places
the payload in `%PROGRAMFILES%\Google\Chrome\Application`, so the caller path
matches.[^92] The payload's creation at that path produces a Sysmon 11
(FileCreate) record. Under Sysmon version 15.15, a same-volume rename or a hard
link into the Chrome 157 install directory produces no such record. Under the
same Sysmon version, starting a file placed there by either route, or by a copy,
produces a Sysmon 1 (ProcessCreate) record whose image path is under the
directory.

The second calls `DecryptData` from inside a browser process. The attacker
injects code into a Chrome process (`chrome.exe`), launched or already
running;[^93][^18] this TRR treats the call from the injected process as passing
the path check. Or the attacker creates a suspended browser process and calls
`DecryptData` from a payload hollowed into it;[^94] this TRR treats that call,
made from a process created from the installed `chrome.exe`, as passing the path
check too. The hollowing works on Chrome, Brave, and Edge,[^94] and Brave's
browser image is `brave.exe`.[^95] This TRR treats the process created for Brave
as running `brave.exe`.

A browser process that the attacker's process creates produces a Sysmon 1
(ProcessCreate) record, and the handle `CreateProcess` returns has
`PROCESS_ALL_ACCESS` to the new process.[^96] Under Sysmon version 15.15, the
process that creates a Chrome 157 browser process can also be the source of a
Sysmon 10 (ProcessAccess) record at that creation. `WriteProcessMemory`
requires a handle with write access to the target process.[^97] Where the
attacker's process opens a running browser process to obtain that handle, the
open produces a Sysmon 10 (ProcessAccess) record.

The third issues no COM call from the attacker's process. A debugger attached
with `DebugActiveProcess` to a browser process it spawned suspended reads the
key from the browser's memory with `ReadProcessMemory` after the browser's own
call that decrypts the App-Bound key.[^98] This TRR derives from the key being
present after that call that the browser's own `DecryptData` call ran and passed
validation as the browser process, and that the attacker presents no caller
path. It follows that on this family the `Local State` read is the browser's
own.

The browser image is `chrome.exe`[^93] or `msedge.exe`,[^99] and its creation
produces the Sysmon 1 (ProcessCreate) record named above. The caller of
`DebugActiveProcess` must be able to open the target for
`PROCESS_ALL_ACCESS`.[^100] The open for that attach produces a Sysmon 10
(ProcessAccess) record. Under Sysmon version 15.15, a debugger that receives a
Chrome 157 browser process through a process-creation debug event can also be
the source of a Sysmon 10 (ProcessAccess) record. The same holds for a browser
started by a launcher the debugger created, where the browser's Sysmon 1
(ProcessCreate) record names the launcher as parent.

With the Audit Process Creation subcategory audited, the service's start, the
start of a file placed in the install directory, and the creation of a browser
process by the attacker's process each produce a Win 4688 (Process Creation)
record.

The fourth gains system privileges[^18] and replicates the service's two
unwraps, decrypting the key with the SYSTEM DPAPI, followed by the user
DPAPI.[^45] This TRR derives from the two DPAPI contexts in [App-Bound
Encryption] that a process holding the SYSTEM context and the user's token can
make both `CryptUnprotectData` calls itself without calling `DecryptData`. This
TRR derives that those two calls meet the generating condition of Win 4695
(DPAPI Activity) with that process as the caller.[^77] It follows from the
per-call firing in [Telemetry] that, under the channel condition there, each
also produces a Microsoft-Windows-Crypto-DPAPI ETW 16385
(DPAPIDefInformationTaskMessage) record carrying that process's ID. The blob
those two calls yield can still require the CNG step in the note under
[App-Bound Encryption].[^45]

The same two unwraps can run off the host, from files alone and with no code
execution on the victim.[^101] The file set is `Login Data`, `Local State`, the
user's master key, the SYSTEM master key, and the `Google Chromekey1` CNG key
file.[^101] The SYSTEM master keys sit under
`C:\Windows\System32\Microsoft\Protect\S-1-5-18\User\` and are encrypted with
the `DPAPI_SYSTEM` LSA secret, which can be extracted from offline copies of the
SYSTEM and SECURITY hives.[^101] It follows from the LSA call in [DPAPI] and the
service's two calls in [App-Bound Encryption] that none of the service's four
records above arises on the victim for that unwrap. Where the Key Storage
Provider uses software-based storage, the private keys in the CNG key file are
protected with a SYSTEM DPAPI master key.[^101] In that case, with the proper
keys, the file can be decrypted, its key extracted, and the App-Bound key
decrypted.[^101]

#### Detection Data Model

![TRR0000.WIN.B DDM](ddms/trr0000_win_b.png)

### Procedure C: Firefox NSS (TRR0000.WIN.C)

This procedure shares the same pipeline as TRR0000.WIN.A through Read Wrapped
Key Material, reading `logins.json` and `key4.db` from the Firefox profile
directory. Those reads can produce the records named for the two shared reads in
TRR0000.WIN.A, under the same conditions. This procedure's unwrap operation is
obtaining the unwrapped NSS master key, by whichever mechanism.

The browser's own mechanism is a `PK11SDR_Decrypt` call in a process that has
loaded `nss3.dll`, as described in [Firefox and NSS], and, where Sysmon is
configured to log image loads, that load produces a Sysmon 7 (ImageLoaded)
record. A variant re-implements the key derivation and the decryption in the
attacker's own runtime without NSS and runs it against copied profile files
with the primary password as input where one is set.[^102] Because it works
on copies, and the profile root sits by default in the roaming folder named
in [Firefox and NSS],[^50] this TRR treats it as able to run off-host. No NSS
library loads on the victim, so it follows that Sysmon 7 (ImageLoaded) has no
`nss3.dll` load to record.

When a primary password is set, which the `PrimaryPassword` policy can
require,[^61] it follows from the slot authentication in [Firefox and NSS] that
`PK11SDR_Decrypt` fails without the password in a process whose internal key
slot is not already logged in. This TRR treats two ways of obtaining the
password as instances: capturing the password as the user types it,[^103] and
guessing it offline against `key4.db`, for which a cracking mode
exists.[^104][^105] This TRR derives from the same authentication that, after
one entry of the primary password in a Firefox 160.0.1 process, code in that
process can call `PK11SDR_Decrypt` and receive plaintext without supplying the
password while the token stays logged in. This TRR treats a set primary
password as changing neither the key material nor the encryption scheme,[^60]
and so does not treat the set-password case as a separate procedure.

#### Detection Data Model

![TRR0000.WIN.C DDM](ddms/trr0000_win_c.png)

## Available Emulation Tests

| ID            | Link |
|---------------|------|
| TRR0000.WIN.A | [Atomic Test 1], [Atomic Test 3], [Atomic Test 4], [Atomic Test 5], [Atomic Test 7], [Atomic Test 10], [Atomic Test 11], [Atomic Test 13], [Atomic Test 15], [Atomic Test 16], [Atomic Test 17] |
| TRR0000.WIN.B |      |
| TRR0000.WIN.C | [Atomic Test 6], [Atomic Test 8], [Atomic Test 10], [Atomic Test 16] |

## References

- [MITRE ATT&CK T1555.003 - Credentials from Web Browsers]
- [MITRE ATT&CK T1539 - Steal Web Session Cookie]
- [CryptUnprotectData - Microsoft Learn]
- [CryptProtectData - Microsoft Learn]
- [Event 4663 - Microsoft Learn]
- [Event 4657 - Microsoft Learn]
- [Event 4695 - Microsoft Learn]
- [Event 5145 - Microsoft Learn]
- [Event 4688 - Microsoft Learn]
- [Sysmon - Microsoft Learn]
- [Microsoft-Windows-Kernel-File ETW Manifest - repnz]
- [Microsoft-Windows-Crypto-DPAPI ETW Manifest - jdu2600]
- [Improving the security of Chrome cookies on Windows - Google Security Blog]
- [Windows Isolated Browser Security and Architecture - Chromium]
- [Chrome App-Bound Encryption Decryption - xaitax]
- [Katz and Mouse Game - Elastic Security Labs]
- [Glove Stealer leveraging IElevator - Gen Digital]
- [VoidStealer debugger-based ABE bypass - Gen Digital]
- [Operational Guidance for Offensive User DPAPI Abuse - SpecterOps]
- [Offensive DPAPI with Nemesis - SpecterOps]
- [firepwd - lclevy]
- [Atomic Red Team T1555.003]

[T1555.003]: https://attack.mitre.org/techniques/T1555/003/
[Technical Background]: #technical-background
[DPAPI]: #dpapi
[App-Bound Encryption]: #app-bound-encryption
[Firefox and NSS]: #firefox-and-nss
[Telemetry]: #telemetry
[MITRE ATT&CK T1555.003 - Credentials from Web Browsers]: https://attack.mitre.org/techniques/T1555/003/
[MITRE ATT&CK T1539 - Steal Web Session Cookie]: https://attack.mitre.org/techniques/T1539/
[CryptUnprotectData - Microsoft Learn]: https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata
[CryptProtectData - Microsoft Learn]: https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
[Event 4663 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663
[Event 4657 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657
[Event 4695 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4695
[Event 5145 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145
[Event 4688 - Microsoft Learn]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
[Sysmon - Microsoft Learn]: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
[Microsoft-Windows-Kernel-File ETW Manifest - repnz]: https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-17134/Microsoft-Windows-Kernel-File.xml
[Microsoft-Windows-Crypto-DPAPI ETW Manifest - jdu2600]: https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/manifest/Microsoft-Windows-Crypto-DPAPI.tsv
[Improving the security of Chrome cookies on Windows - Google Security Blog]: https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html
[Windows Isolated Browser Security and Architecture - Chromium]: https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/win/isolated_browser/SECURITY.md
[Chrome App-Bound Encryption Decryption - xaitax]: https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption
[Katz and Mouse Game - Elastic Security Labs]: https://www.elastic.co/security-labs/threat-command/katz-and-mouse-game
[Glove Stealer leveraging IElevator - Gen Digital]: https://www.gendigital.com/blog/insights/research/glove-stealer
[VoidStealer debugger-based ABE bypass - Gen Digital]: https://www.gendigital.com/blog/insights/research/voidstealer-abe-bypass
[Operational Guidance for Offensive User DPAPI Abuse - SpecterOps]: https://specterops.io/blog/2018/08/22/operational-guidance-for-offensive-user-dpapi-abuse/
[Offensive DPAPI with Nemesis - SpecterOps]: https://specterops.io/blog/2026/03/04/offensive-dpapi-with-nemesis/
[firepwd - lclevy]: https://github.com/lclevy/firepwd
[Atomic Red Team T1555.003]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md
[Atomic Test 1]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-1-run-chrome-password-collector
[Atomic Test 3]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-3-lazagne---credentials-from-browser
[Atomic Test 4]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-4-simulating-access-to-chrome-login-data
[Atomic Test 5]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-5-simulating-access-to-opera-login-data
[Atomic Test 6]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-6-simulating-access-to-windows-firefox-login-data
[Atomic Test 7]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-7-simulating-access-to-windows-edge-login-data
[Atomic Test 8]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-8-decrypt-mozilla-passwords-with-firepwdpy
[Atomic Test 10]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-10-stage-popular-credential-files-for-exfiltration
[Atomic Test 11]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-11-winpwn---browserpwn
[Atomic Test 13]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-13-winpwn---powersharppack---sharpweb-for-browser-credentials
[Atomic Test 15]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-15-webbrowserpassview---credentials-from-browser
[Atomic Test 16]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-16-browserstealer-chrome--firefox--microsoft-edge
[Atomic Test 17]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1555.003/T1555.003.md#atomic-test-17-dump-chrome-login-data-with-esentutl

[^1]: [MITRE ATT&CK T1539 - Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
[^2]: [MITRE ATT&CK T1555.003 - Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/)
[^3]: [Microsoft Edge password manager security - Microsoft Learn](https://learn.microsoft.com/deployedge/microsoft-edge-security-password-manager-security)
[^4]: [Chrome DevTools Protocol cookie theft - SpecterOps](https://specterops.io/blog/2026/08/13/chrome-devtools-protocol-cookie-theft/)
[^5]: [Built using Chromium, but different from Chrome - Vivaldi](https://vivaldi.com/blog/vivaldi-different-from-chrome/)
[^6]: [Opera 112.0.5197.25 Stable update - Opera Desktop Blog](https://blogs.opera.com/desktop/2024/07/opera-112-0-5197-25-stable-update)
[^7]: [User Data Directory - Chromium docs](https://raw.githubusercontent.com/chromium/chromium/main/docs/user_data_dir.md)
[^8]: [Create user directory variables - Microsoft Edge](https://learn.microsoft.com/deployedge/edge-learnmore-create-user-directory-vars)
[^9]: [password_manager_constants.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/components/password_manager/core/browser/password_manager_constants.cc)
[^10]: [login_database.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/components/password_manager/core/browser/password_store/login_database.cc)
[^11]: [sql/database.h - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/sql/database.h)
[^12]: [chrome_paths.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/common/chrome_paths.cc)
[^13]: [app_bound_encryption_provider_win.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/os_crypt/app_bound_encryption_provider_win.cc)
[^14]: [Chromium os_crypt sync source (tag 130)](https://raw.githubusercontent.com/chromium/chromium/130.0.6723.58/components/os_crypt/sync/os_crypt_win.cc)
[^15]: [dpapi_key_provider.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/components/os_crypt/async/browser/dpapi_key_provider.cc)
[^16]: [app_bound_encryption_provider_win.h - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/os_crypt/app_bound_encryption_provider_win.h)
[^17]: [elevator.cc (tag 144) - Chromium](https://raw.githubusercontent.com/chromium/chromium/144.0.7559.0/chrome/elevation_service/elevator.cc)
[^18]: [Improving the security of Chrome cookies on Windows - Google Security Blog](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html)
[^19]: [Enable Async OSCrypt API for passwords by default - Chromium commit 6a47333](https://github.com/chromium/chromium/commit/6a4733347644b1f0704d07d1c5129f2f47a97e60.patch)
[^20]: [Chromium Dash commit 6a47333](https://chromiumdash.appspot.com/fetch_commit?commit=6a4733347644b1f0704d07d1c5129f2f47a97e60)
[^21]: [password_store_built_in_backend.cc (tag 133) - Chromium](https://raw.githubusercontent.com/chromium/chromium/133.0.6943.0/components/password_manager/core/browser/password_store/password_store_built_in_backend.cc)
[^22]: [Remove UseAppBoundEncryptionProviderForEncryption feature - Chromium commit b7d1333](https://github.com/chromium/chromium/commit/b7d1333af2abedce195f371c1951597c97d48e57.patch)
[^23]: [app_bound_encryption_win.h - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/os_crypt/app_bound_encryption_win.h)
[^24]: [Chromium App-Bound Encryption source](https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/os_crypt/app_bound_encryption_win.cc)
[^25]: [app_bound_encryption_win.cc (tag 158) - Chromium](https://chromium.googlesource.com/chromium/src/+/refs/tags/158.0.8127.38/chrome/browser/os_crypt/app_bound_encryption_win.cc)
[^26]: [Elevation service README - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/elevation_service/README.md)
[^27]: [Brave chromium_install_modes.h - brave-core](https://raw.githubusercontent.com/brave/brave-core/master/chromium_src/chrome/install_static/chromium_install_modes.h)
[^28]: [Brave elevation service elevator.cc - brave-core](https://raw.githubusercontent.com/brave/brave-core/master/chromium_src/chrome/elevation_service/elevator.cc)
[^29]: [install_worker.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/installer/setup/install_worker.cc)
[^30]: [CreateServiceW - Microsoft Learn](https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-createservicew)
[^31]: [StartServiceA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicea)
[^32]: [service_program service.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/windows_services/service_program/service.cc)
[^33]: [elevator.cc (main) - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/elevation_service/elevator.cc)
[^34]: [caller_validation.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/elevation_service/caller_validation.cc)
[^35]: [Chromium elevation service IDL (tag 144)](https://raw.githubusercontent.com/chromium/chromium/144.0.7559.0/chrome/elevation_service/elevation_service_idl.idl)
[^36]: [app_bound_encryption_provider_win.cc (tag 148) - Chromium](https://raw.githubusercontent.com/chromium/chromium/148.0.7778.49/chrome/browser/os_crypt/app_bound_encryption_provider_win.cc)
[^37]: [Add new app-bound validation type for isolated data - Chromium commit 0fdbaef](https://github.com/chromium/chromium/commit/0fdbaef65b9ade5730c98d5af4fe57ece28f3341.patch)
[^38]: [Windows Isolated Browser Security and Architecture - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/win/isolated_browser/SECURITY.md)
[^39]: [isolated_browser_support.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/chrome/browser/win/isolated_browser/isolated_browser_support.cc)
[^40]: [ProcessIsolationEnabled policy definition - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/components/policy/resources/templates/policy_definitions/Miscellaneous/ProcessIsolationEnabled.yaml)
[^41]: [ProcessIsolationEnabled policy - Microsoft Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/processisolationenabled)
[^42]: [ApplicationBoundEncryptionEnabled policy - Microsoft Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/applicationboundencryptionenabled)
[^43]: [Set Chrome policies for managed PCs - Google Chrome Enterprise Help](https://support.google.com/chrome/a/answer/9131254?hl=en)
[^44]: [Never encrypt with app-bound if not fully supported - Chromium commit 5c5e9f8](https://chromium.googlesource.com/chromium/src/+/5c5e9f87a6c742fa5a137cdcbeeb13b4d9531cca)
[^45]: [chrome_v20_decryption - runassu](https://github.com/runassu/chrome_v20_decryption)
[^46]: [CNG DPAPI - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi)
[^47]: [Windows Data Protection - Microsoft Learn (NAI Labs whitepaper)](https://learn.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10))
[^48]: [CryptProtectData - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
[^49]: [Operational Guidance for Offensive User DPAPI Abuse - SpecterOps](https://specterops.io/blog/2018/08/22/operational-guidance-for-offensive-user-dpapi-abuse/)
[^50]: [KNOWNFOLDERID - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid)
[^51]: [CNG DPAPI backup keys on AD domain controllers - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi-backup-keys-on-ad-domain-controllers)
[^52]: [CryptUnprotectData - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata)
[^53]: [NSS sdb.c - softoken SQLite database](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/softoken/sdb.c)
[^54]: [package-manifest.in - Firefox](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/browser/installer/package-manifest.in)
[^55]: [Toolkit profile documentation - Firefox Source Docs](https://source.firefox.dev/docs/toolkit/profile/index.html)
[^56]: [storage-json.sys.mjs - Firefox](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/toolkit/components/passwordmgr/storage-json.sys.mjs)
[^57]: [nsNSSComponent.cpp - Firefox](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/manager/ssl/nsNSSComponent.cpp)
[^58]: [LoginStore.sys.mjs - Firefox](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/toolkit/components/passwordmgr/LoginStore.sys.mjs)
[^59]: [firepwd.py - lclevy](https://raw.githubusercontent.com/lclevy/firepwd/master/firepwd.py)
[^60]: [NSS sftkpwd.c - key database password handling](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/softoken/sftkpwd.c)
[^61]: [PrimaryPassword policy - Firefox Enterprise](https://firefox-admin-docs.mozilla.org/reference/policies/primarypassword/)
[^62]: [SecretDecoderRing.cpp - Firefox](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/manager/ssl/SecretDecoderRing.cpp)
[^63]: [firefox_decrypt README - unode](https://raw.githubusercontent.com/unode/firefox_decrypt/main/README.md)
[^64]: [firefox_decrypt.py - unode](https://raw.githubusercontent.com/unode/firefox_decrypt/main/firefox_decrypt.py)
[^65]: [NSS pk11sdr.c - PK11SDR_Decrypt](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/pk11wrap/pk11sdr.c)
[^66]: [NSS pk11auth.c - PK11_Authenticate](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/pk11wrap/pk11auth.c)
[^67]: [Sysmon - Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
[^68]: [CopyFile - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-copyfile)
[^69]: [Event 4663 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
[^70]: [Policy CSP - Audit - Microsoft Learn](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-audit)
[^71]: [Audit File System - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-file-system)
[^72]: [Event 5145 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
[^73]: [Microsoft-Windows-Kernel-File ETW Manifest - repnz](https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-17134/Microsoft-Windows-Kernel-File.xml)
[^74]: [Microsoft-Windows-Kernel-File ETW Manifest - jdu2600](https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/manifest/Microsoft-Windows-Kernel-File.tsv)
[^75]: [Windows10EtwEvents README - jdu2600](https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/README.md)
[^76]: [About Event Tracing - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing)
[^77]: [Event 4695 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4695)
[^78]: [os_crypt async browser os_crypt_win.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/components/os_crypt/async/browser/os_crypt_win.cc)
[^79]: [Microsoft-Windows-Crypto-DPAPI ETW Manifest - jdu2600](https://raw.githubusercontent.com/jdu2600/Windows10EtwEvents/main/manifest/Microsoft-Windows-Crypto-DPAPI.tsv)
[^80]: [Event 4688 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
[^81]: [Event 4657 - Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657)
[^82]: [SharpChrome state keys - SpecterOps GhostPack documentation](https://docs.specterops.io/ghostpack-docs/SharpDPAPI-mdx/sharpchrome-statekeys)
[^83]: [Windows Data Protection API - TierZero Security](https://tierzerosecurity.co.nz/2024/01/22/data-protection-windows-api.html)
[^84]: [Roaming User Profiles - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/shell/roaming-user-profiles)
[^85]: [Shadow Copies and Shadow Copy Sets - Microsoft Learn](https://learn.microsoft.com/windows/win32/vss/shadow-copies-and-shadow-copy-sets)
[^86]: [SharpDPAPI README - GhostPack](https://raw.githubusercontent.com/GhostPack/SharpDPAPI/master/README.md)
[^87]: [Configure Microsoft Edge policy settings on Windows devices - Microsoft Learn](https://learn.microsoft.com/deployedge/configure-microsoft-edge)
[^88]: [User Account Control for Game Developers - Microsoft Learn](https://learn.microsoft.com/windows/win32/dxtecharts/user-account-control-for-game-developers#file-access-as-a-standard-user)
[^89]: [policy_loader_win.cc - Chromium](https://raw.githubusercontent.com/chromium/chromium/main/components/policy/core/common/policy_loader_win.cc)
[^90]: [The Windows Registry Adventure #7: Attack surface analysis - Google Project Zero](https://projectzero.google/2025/05/the-windows-registry-adventure-7-attack-surface.html)
[^91]: [GetProfileType - Microsoft Learn](https://learn.microsoft.com/windows/win32/api/userenv/nf-userenv-getprofiletype)
[^92]: [Glove Stealer leveraging IElevator - Gen Digital](https://www.gendigital.com/blog/insights/research/glove-stealer)
[^93]: [Katz and Mouse Game - Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/katz-and-mouse-game)
[^94]: [Chrome App-Bound Encryption Decryption - xaitax](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
[^95]: [Brave chrome_constants.cc - brave-core](https://raw.githubusercontent.com/brave/brave-core/master/chromium_src/chrome/common/chrome_constants.cc)
[^96]: [Process Security and Access Rights - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
[^97]: [WriteProcessMemory - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-writeprocessmemory)
[^98]: [VoidStealer debugger-based ABE bypass - Gen Digital](https://www.gendigital.com/blog/insights/research/voidstealer-abe-bypass)
[^99]: [Microsoft Edge crashes or fails to launch - Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/microsoft-edge/performance/edge-crashes-fails-to-launch)
[^100]: [DebugActiveProcess - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-debugactiveprocess)
[^101]: [Offensive DPAPI with Nemesis - SpecterOps](https://specterops.io/blog/2026/03/04/offensive-dpapi-with-nemesis/)
[^102]: [firepwd readme - lclevy](https://raw.githubusercontent.com/lclevy/firepwd/master/readme.md)
[^103]: [MITRE ATT&CK T1056.001 - Keylogging](https://attack.mitre.org/techniques/T1056/001/)
[^104]: [Example hashes - hashcat wiki](https://hashcat.net/wiki/doku.php?id=example_hashes)
[^105]: [Bug 524403 - softtoken's master password KDF process should be stronger - Mozilla Bugzilla](https://bugzilla.mozilla.org/show_bug.cgi?id=524403)
