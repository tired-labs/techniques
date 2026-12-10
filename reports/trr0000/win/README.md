# Clickfix

## Metadata

| Key          | Value           |
|--------------|-----------------|
| ID           | TRR0000         |
| External IDs | [T1204.004]     |
| Tactics      | Execution       |
| Platforms    | Windows         |
| Contributors | Logan Darger    |

## Technique Overview

Clickfix does not refer to a single attack, but rather to an evolving family of 
social engineering mechanisms in which a user is lured into initiating malicious
code through a copy and paste action disguised as a "quick fix" to common 
computer issues. This style of attack has undergone numerous and continued 
iterations, morphing into variants that target alternate execution vectors, such
as using the explorer address bar to launch cmd in the case of the FileFix 
variant. While the specifics regarding the social engineering lure and 
underlying execution method vary by chosen variant and threat actor, they all 
rely on the underlying copy/paste operations. Though an attempt has been made to
procedurally cover the currently use variants it should be noted that this form 
of social engineering is in widespread use and new execution methods may still 
emerge. While originally a Windows attack, variants exist that target MacOS and 
Linux [^1]. This TRR is scoped to the Windows platform.

## Technical Background

The defining mechanic of the ClickFix family of attacks is the abuse of the 
clipboard. Instead of simply dropping a malicious file, ClickFix style campaigns
utilize JavaScript payloads on fake or cloned web pages to silently copy a 
highly obfuscated command, often Base64 encoded PowerShell script or shell 
commands, directly into the user's system clipboard without the user's 
knowledge. This covert action provides the raw payload necessary for execution. 

The attack necessitates that the victim manually moves from a deceptive webpage 
interface to a legitimate OS command prompt and pastes the content of the 
clipboard into this console, thereby initiating the malicious payload. 
The resultant action appears as standard user-initiated activity.

Modern advanced phishing techniques like ClickFix are specifically engineered 
with detection evasion techniques (e.g., obfuscation, domain rotation) that 
bypass traditional security tools, including email scanners and network proxies.
Because the malicious code execution is copied inside the browser's controlled 
sandbox, typical perimeter defenses lose visibility. Consequently, the only 
viable "last resort" opportunity for mitigation is on the endpoint, after the 
user has interacted with the phishing content [^2], [^3].

### Phishing Lures

Every ClickFix attack depends on the victim voluntarily performing the copy and 
paste action, so the success of the technique rests almost entirely on the 
phishing lure. The lure's purpose is to make a malicious action feel 
legitimate, harmless, or urgent. It presents a believable problem or prompt and 
frames the clipboard paste as the natural "fix," so that the user's own intent 
provides the execution the attack needs [^2], [^4].

A lure is effective in this context when it is specific enough to feel real, 
timed to create urgency or anxiety, and visually indistinguishable from 
genuine system or vendor content. It must also match the execution vector the 
campaign is driving: a Run dialog campaign pairs its lure with a prompt that 
leads the user toward `Win+R`, while a Terminal or FileFix campaign leads the 
user toward a terminal or the File Explorer address bar.

Commonly observed lure types include:

- Fake browser crash or "glitch" pages that frame the paste as a fix for an 
  unstable browser. The CrashFix variant relies on this exact framing, 
  presenting a fake browser crash dialog to make the remedial action seem 
  necessary for system stabilization [^4].
  
  ![CrashFix Lure](images/crashfix.png)
  
- Fake verification, CAPTCHA, or "unblock" pages impersonating trusted vendors 
  such as Google and Cloudflare, which are widely used to spread multiple 
  malware families [^2].
  
  ![CAPTCHA Lure](images/fake-captcha.png)
  
- Fake software update or security alert prompts that claim the user must run 
  a command to patch, update, or protect the machine.
  
  ![Update Lure](images/fake-update.png)

### Payloads

The string copied to the clipboard is the actual malicious payload of a ClickFix
attack. In most campaigns this is a highly obfuscated PowerShell script, 
frequently delivered as a Base64-encoded one-liner. Payloads of this type share 
a number of typical characteristics. Encoded execution is common, using `-enc` 
(or `-EncodedCommand`) paired with an execution policy override such as `-ep 
Bypass` (or `-ExecutionPolicy Bypass`) so the command runs regardless of the 
host's policy. Other forms of obfuscation are also typical such as string 
concatenation and variable assembly so that the decoded behavior is not visible 
in the raw clipboard string. Furthermore, it is common for payloads to act as a 
"download cradle": a small first stage that fetches and executes a second-stage 
implant from an attacker-controlled location, rather than carrying the full 
payload itself. Finally, execution frequently rides through common, trusted 
binaries such as `powershell.exe`, `mshta.exe`, or `rundll32.exe`, which lends 
the activity the appearance of legitimate use.

In more advanced campaigns, such as the staged TerminalFix payload, the payload 
goes further, employing DLL sideloading and steganographic extraction to 
achieve initial access [^5]. At its simplest, the payload may be a single 
reverse shell; at its most complex it is a multi-stage implant delivery chain, 
but in every case the clipboard string is the vector that hands the code to a 
trusted interpreter.

### ClickFix Variants

Because the ClickFix technique is used so widely, it has spawned a large number
of evolutions of the original attack [^6]. There is no authoritative standard
for distinguishing the members of this "ClickFix family of attacks," but their
execution vectors fall into a small number of broad groups [^7]. These groupings
tend to categorize variants by the type of lure used and where the victim is 
ultimately steered to paste the copied payload but the clipboard mechanic itself
remains constant across all forms of ClickFix attacks. [^6], [^7]. This TRR will
not focus on the exploration of all variants as the definitions tend to be 
superficial and prone to becoming outdated. The Procedures found in this TRR 
broadly cover the most common variants as defined by their execution methods.

### RunMRU and TypedPaths Registry Keys

While both the Run dialog and the File Explorer address bar are common locations
for ClickFix payloads to be pasted, they also both leave [Most Recently Used] 
(MRU) artifacts in the registry. Each of these MRU registry keys provides a 
unique detection opportunity for the ClickFix variant that drives that surface.

For the Run dialog, the MRU key located at 
`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` within a user's
`NTUSER.DAT` file. This artifact records the full command history as input by 
the user storing the last 26 strings entered. These values are stored as 
sequential lowercase letters; the first value added is named “a”, the second 
value is named “b”, then, “c” and so on. Deleting a value from RunMRU key will 
cause that entry to be removed from the history list of the Run utility. 
However, deleting the RunMRU key or any of its values does not remove the 
history list in Run utility immediately. The user has to close the Run window 
for the action to be effective. [^8]

The parallel artifact for the FileFix variant is the TypedPaths key, located at 
`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths` within a 
user's `NTUSER.DAT` file. This key records the last 25 paths typed or pasted 
into the File Explorer address bar as plain strings, storing the most recent 
path in the value named `url1`, the next in `url2`, and so on [^9]. As new 
paths are entered, they are applied to the `url1` value and all existing values 
are incremented (i.e. `url1` will always be the most recently entered path).

### Clipboard Data

The core functionality of the entire ClickFix attack family is the use of the
clipboard as a means of payload delivery. The clipboard in this context revolves
around two Win32 API calls, [SetClipboardData] and [GetClipboardData], which are
used to copy and paste, respectively. In a classic ClickFix attack, a payload is
silently copied with Javascript using the `navigator.clipboard.writeText()`
function. As of [Sysmon 12], these types of `SetClipboardData` events are logged
with an [EventID 24]. Additionally, this data being retrieved from the clipboard
is logged within Microsoft Defender XDR as `GetClipboardData` [ActionTypes].
Beyond this, there are a number of other methods for monitoring clipboard
activity, such as
`%LOCALAPPDATA%\ConnectedDevicesPlatform<SID>\ActivitiesCache.db`, though they
can be dependent on environmental configurations [^10]

## Procedures

| ID | Title | Tactic |
|----|----|----|
| TRR0000.WIN.A | ClickFix: Run Dialog | Execution |
| TRR0000.WIN.B | ClickFix: Terminal   | Execution |
| TRR0000.WIN.C | ClickFix: FileFix    | Execution |

### Procedure A: ClickFix: Run Dialog

![Procedure A DDM](ddms/trr0000_win_a.png)

All ClickFix variants whose execution is performed by leveraging the Run dialog
fall under this category regardless of the executable being called. Monitoring
changes to the RunMRU registry values at
`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` (Windows
Security Log [EventID 4657] and Sysmon [EventID 13]) can be used to identify
this activity in almost all circumstances with one notable exception: if the
exact string has already been entered into the Run dialog and has not been
cleared from the registry, a new key will not be created. Due to the very
specific nature of the executing strings used to achieve initial access in
ClickFix campaigns, this is an extremely unlikely situation. Changes made to the
registry this way are always done by the `explorer.exe` process.

### Procedure B: ClickFix: Terminal

![Procedure B DDM](ddms/trr0000_win_b.png)

A ClickFix variant whose clipboard content is pasted directly into its executing
program falls under this category. At a fundamental level, this activity is 
harder to detect as running benign system binaries and accessing clipboard 
contents are both expected and frequent end user behavior. There are also as 
many ways for this variant to transition from phishing lure to executing 
application as there are ways to execute the program itself. This high level of 
customization makes detecting on application execution unreliable. Sysmon 
EventID 24 and Microsoft Defender XDR `GetClipboardData` Actions can be used to 
monitor for malicious content being written to and read from the clipboard, 
respectively. While the final `Create New Process` process event of this DDM is 
technically optional, attackers frequently do spawn a child process from the one
that read the clipboard.

### Procedure C: ClickFix: FileFix

![Procedure C DDM](ddms/trr0000_win_c.png)

This variant of ClickFix describes attacks in which the victim is guided to the 
File Explorer address bar and pastes a crafted file path or command string 
[^11]. When the crafted string is entered, Windows interprets and executes the 
malicious code associated with it, for example through `mshta.exe` or other 
advanced scripting constructs. [^12] Any path pasted into the File Explorer 
address bar is recorded in the TypedPaths key at 
`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`. Monitoring
changes to this key (Windows Security Log [EventID 4657] and Sysmon [EventID 
13]) for the addition of unusual, command-like, or remote paths can therefore 
identify FileFix activity directly, without relying on clipboard events. [^9].

## Available Emulation Tests
| ID       | Link     |
|----------|----------|
|          |          |

## References

- [Think before you Click(Fix)]
- [ClickFix Attack: Variants, Detection & How It Works]
- [Threats based on Clipboards actions (+ KQL Query)]
- [The One Chokepoint to Rule Them All]
- [Fake Google and Cloudflare Verification Pages]
- [Detecting and Stopping ClickFix Attacks Before They Reach Your Endpoints]
- [ClickFix: Technique Overview]
- [How to Investigate RunMRU 2026]
- [Potential ClickFix Execution Pattern - Registry]
- ['TerminalFix' Campaign Weaponizes PowerShell for Enterprise Attacks]
- [TerminalFix looks like ClickFix, but delivers a very different payload]
- [What is a FileFix Attack?]

[Think before you Click(Fix)]: https://www.microsoft.com/en-us/security/blog/2025-08-21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/
[ClickFix Attack: Variants, Detection & How It Works]: https://www.huntress.com/blog/dont-sweat-clickfix-techniques
[Threats based on Clipboards actions (+ KQL Query)]: https://medium.com/@sergio.albea/threats-based-on-clipboards-actions-kql-query-93615eef79b7
[The One Chokepoint to Rule Them All]: https://ddosier-disects.medium.com/the-one-chokepoint-to-rule-them-all-why-i-deleted-50-clickfix-detection-rules-and-replaced-them-7c532206d32d
[Fake Google and Cloudflare Verification Pages]: https://www.malwarebytes.com/blog/threat-intel/2026/07/fake-google-and-cloudflare-verification-pages-spread-multiple-malware-families
[Detecting and Stopping ClickFix Attacks Before They Reach Your Endpoints]: https://www.opswat.com/blog/detecting-and-stopping-clickfix-attacks-before-they-reach-your-endpoints
[ClickFix: Technique Overview]: https://medium.com/@anyrun/clickfix-technique-overview-89977d1882b4
[How to Investigate RunMRU 2026]: https://www.cybertriage.com/blog/how-to-investigate-runmru-2026/
[Potential ClickFix Execution Pattern - Registry]: https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_potential_clickfix_execution
['TerminalFix' Campaign Weaponizes PowerShell for Enterprise Attacks]: https://www.darkreading.com/threat-intelligence/terminalfix-campaign-weaponizes-powershell-enterprise-attacks
[TerminalFix looks like ClickFix, but delivers a very different payload]: https://www.malwarebytes.com/blog/news/2026/09/terminalfix-looks-like-clickfix-but-delivers-a-very-different-payload
[What is a FileFix Attack?]: https://phishcare.com/what-is-a-filefix-attack-the-clickfix-variant-that-fakes-a-file-explorer-window

[T1204.004]: https://attack.mitre.org/techniques/T1204/004/
[Most Recently Used]: https://forensafe.com/blogs/runmrukey.html
[SetClipboardData]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setclipboarddata
[GetClipboardData]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getclipboarddata
[Sysmon 12]: https://www.bleepingcomputer.com/news/microsoft/microsoft-sysmon-now-logs-data-copied-to-the-windows-clipboard/
[EventID 24]: https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventid=90024
[EventID 4657]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657
[EventID 13]: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
[ActionTypes]: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table

[^1]: https://hunt.io/blog/macos-clickfix-applescript-terminal-phishing
[^2]: https://pushsecurity.com/blog/the-most-advanced-clickfix-yet
[^3]: https://www.huntress.com/blog/dont-sweat-clickfix-techniques
[^4]: https://twit.tv/posts/tech/how-latest-clickfix-exploit-targets-windows-users
[^5]: https://www.microsoft.com/en-us/security/blog/2026-08-28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/
[^6]: https://blog.polyswarm.io/the-evolution-of-clickfix-mapping-the-growing-fix-family
[^7]: https://unit42.paloaltonetworks.com/preventing-clickfix-attack-vector/
[^8]: https://www.cybertriage.com/blog/how-to-investigate-runmru-2026/
[^9]: https://forensafe.com/blogs/typedpaths.html
[^10]: https://www.inversecos.com/2022/05/how-to-perform-clipboard-forensics.html
[^11]: https://www.bridewell.com/insights/blogs/detail/filefix-the-evolved-clickfix
[^12]: https://mrd0x.com/filefix-clickfix-alternative/
