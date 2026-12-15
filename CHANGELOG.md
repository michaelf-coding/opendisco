# Changelog

Installers for 1.1.0 to 1.3.2 were rebuilt in October 2026 from each version's own source, under
the current name, license and app ID. No fixes were back-ported, so each one behaves as it did
when it came out. The Linux packages of 1.1.0 to 1.3.1 were added then too; those versions were
never released for Linux. README.md's "Versions and platforms" lists each version's platforms
and known issues.

## 2.1.1 (2026-12-15)

- **Mac:** the Passwords pop-up no longer opens over a password box and hides the dots as you
  type. 2.0.1's fix didn't stop it in Add saved login or other windows with two password
  boxes.
- The search box at the top of the main window takes the free room in the bar, up to a set
  width, so more of what you type shows. It still narrows for a small window.

## 2.1.0 (2026-12-14)

- **Tunnel mode**: scan a remote site's network from one device there that you reach over SSH,
  for example through a router's port forward. Pick Tunnel as the Mode and press Scan: the Tunnel
  window asks for the device's address, port, admin username and password, with Test to check the
  connection first. It's an ordinary window, so the main window stays usable beside it. Tunnel
  mode works only through a Ubiquiti jump device.
  - The device pings its subnets and reads its ARP and bridge tables, so gear that took an
    address the router doesn't know still shows. It can also look for factory-reset gear in
    192.168.1.0/24 through a temporary address that is always removed afterwards, and skipped
    when the device's own traffic uses that subnet.
  - **Connect to device** opens HTTPS (in the browser, through an SSH port forward) or SSH (in
    the Terminal tab) to any address the device reaches, adding a temporary address there only
    when the device can't otherwise reach it. Open Web UI and Open SSH on the devices found go the
    same way. Each connection is listed with Open, Copy and Close; closing the window or
    Disconnect ends them all and removes the temporary addresses.
  - A temporary address goes only in a private or shared network, never in the subnet of the
    jump device's default gateway, and never on an alias interface the device already uses. If
    adding one can't be confirmed (the connection drops, or the answer can't be read), OpenDisco
    removes any address it may have added.
  - The tunnel's password is kept only while the app is open.
  - On the command line: `--tunnel HOST:PORT --tunnel-user USER`. The password is typed at a
    terminal only; it isn't read from an environment variable.
- **Login limits**: OpenDisco stops trying to log in to a device that rejected 3 logins in 15
  minutes, and to any device after 10 rejected logins in 15 minutes, and says how long to wait.
  The default-login check has a separate limit of 6 rejected logins per device a day, so it
  can't lock you out of a device. The limits hold across restarts and the command line.
- **Default-login check**: it checks only devices at private addresses (10.x, 172.16-31.x,
  192.168.x), shared addresses (100.64-127.x) and link-local addresses (169.254.x); devices at
  public addresses are never checked. It sends one login per device, Ubiquiti's factory login,
  over SSH only; the web-UI fallback and the other factory logins are removed. A saved login is
  tried only on a device rechecked from its own menu, never across a scan or Recheck all.
- **Public networks**: a scan, a sweep subnet or a temporary-address network at a public address
  needs that network listed in the networks file (Settings > Networks) as one of yours. Private,
  shared and link-local networks need no listing. When a scan can't start because of its
  settings, the message says why instead of showing an exit code.
- **Apply**: before a config is applied, the device keeps a copy of the config it runs (airOS,
  airFiber, LTU) or boots (EdgeOS) and a 10-minute timer. If OpenDisco can't reach the device
  again after the change, the device puts that config back and restarts. If applying fails
  another way after the timer is set (the device stops taking the login, for example), the
  timer stays set and the message says so. OpenDisco confirms the timer is gone before it says
  the change is kept.
- **Change login**: on EdgeOS a new password gets the same 10-minute timer, so if the new
  password doesn't work, the router goes back to its earlier login and restarts. On airMAX,
  while the new login is applied, OpenDisco checks progress with the login that works, instead
  of sending the new password before the device takes it.
- **Activity log**: OpenDisco keeps `activity.log` in its data folder: rejected logins, logins
  refused by a limit, working logins (once per device every 10 minutes) and every change it
  makes to a device (config, login, firmware, restart, Locate), never a password. The Full
  Export includes it.
- **Full Export**: config backups in it have their passwords, password hashes, Wi-Fi and RADIUS
  keys and SNMP communities replaced by `REMOVED`. Export > Config backups still saves them
  whole, for restoring.
- **Terms of Use**: the authorized-use section adds that the app's safeguards are not to be
  removed or bypassed to use it on equipment you aren't authorized to manage. Everyone accepts
  the updated terms at the next start.
- **Data folder**: a new data folder holding only Finder's or Explorer's own files (a
  `.DS_Store`, `Thumbs.db` or `desktop.ini`) no longer counts as in use, so the earlier
  version's settings, backups and logins are brought over. For data that 2.0.0 and 2.0.1
  skipped this way, the next start adds the earlier folder's data to what's there, once, and
  never replaces anything: each file the new folder doesn't have, each setting it doesn't have
  (or has empty, apart from logins and hidden devices, which may have been cleared), and the
  networks list if it's still the default. The earlier folder stays as it was.
- **Settings**: when `settings.json` can't be written (no permission, a full disk), Save keeps
  the Settings window open with what you picked and says why. The settings stay as they were,
  instead of looking saved until the next start. A `settings.json` edited by hand with a
  `"language"` that isn't a language code (a list, say) no longer stops OpenDisco from opening:
  it uses the system's language, and other settings are kept.

## 2.0.1 (2026-12-08)

- **Security fixes**:
  - A username can no longer add its own options to the SSH settings OpenDisco writes for a
    hop through another device, and the SSH and ping commands quote what they're given.
  - The SSH password typer no longer types the password a second time after the login has
    succeeded (desktops and phones).
  - Update firmware refuses a firmware file it can't check, instead of installing it unchecked,
    and only downloads releases over HTTPS. Temporary files on the device get unpredictable names.
  - A device's web page can no longer redirect OpenDisco's own requests to another address.
  - On phones, sharing a config backup stays inside the backups folder.
  - Exports no longer carry a password, and a CSV cell can't start a spreadsheet formula.
  - Moving the data folder doesn't follow links out of it.
- **Updates**: a release is signed together with a small manifest that names its version, so
  an older release's signed files can't be passed off as a newer one's. Updates check both
  sources at once, handle IPv6 addresses, pick the right Linux package, and relaunch only once.
  On Windows, a silent update no longer overwrites a running OpenDisco.
- **Default-login check**: Demo Mode never sends a real login attempt, Listen mode never logs
  in, and the check runs before temporary addresses and VLANs are removed. A failed connection
  or a cancelled check no longer clears a FACTORY-LOGIN warning, and a device that couldn't be
  checked is checked again next time. Recheck credentials keeps the window responsive.
- **Scanning**: a second round on discovered VLANs works again; on Windows, a port scan no
  longer waits out its timeout on every closed port; half-duplex links on Windows are shown;
  CVE matching understands Ubiquiti's four-part and `+build` firmware versions; the Site Report
  lists Ethernet link issues again; a packet capture that reaches its 64 MiB limit says so in
  the Log instead of stopping quietly.
- **Desktops**: leaving Demo Mode closes its tool windows; the config editor's Close works on
  Windows; a `settings.json` that isn't UTF-8 no longer stops the app opening; tool windows no
  longer get in each other's way when several run at once.
- **Phones**: closing an SSH session no longer hangs; Full Export on Android no longer freezes
  the app and the Export page scrolls; a very long line in the console no longer crashes it;
  the red buttons keep their colour in Spanish, Portuguese and Japanese.
- **On a Mac, "Deep checks" shows in full** in the options row, in English too. Text that
  measures in half points lost its last letters to "…"; switch and button widths are now rounded
  up in every language, not only Japanese.
- **Speed**: large networks list, sort and measure latency faster, and the app's log is
  written in batches.
- **Logins that work are remembered**: a new Settings option, **Remember working logins** (under
  Saved logins, on unless turned off), replaces each login window's "Remember for this device"
  switch. Every login that works on a device (the device tools, Open SSH, Scan from a device and
  the default-login check) is kept for it by MAC, the password in the system's credential store
  and never in a file, and filled in the next time, Open SSH included. Factory logins are never
  kept.
- **Open SSH logs in before the terminal opens** (Mac and Linux, and Windows with its own SSH
  client): the login window checks the login first and says "Login failed" there, with the
  reason, so another username or password can be tried. Only a login that works opens a session in
  the Terminal tab. If ssh asks for the password again later (it was changed on the device), the
  session closes and the login window opens again, instead of a password prompt in the terminal.
- **No Passwords pop-up over password boxes on macOS**: clicking into one of the app's password
  boxes no longer opens macOS's Passwords AutoFill list on top of it.
- **Found in review before release**: starting a scan from the Demo network no longer uses the
  demo's saved logins and host keys, or saves the demo's devices as checked; a device is no
  longer taken for Ubiquiti gear because of its mDNS name alone; typing in a Terminal session
  is no longer late after a pause; the command line runs on Python 3.8 again; a stopped scan
  remembers which devices it checked.

- **Default-login check, hardened**: a scan tries Ubiquiti's family factory login pairs
  (`ubnt / ubnt`, `ui / ui`, `root / ubnt`, `root / ui`) plus any selected saved login, probes SSH
  via targeted banner checks even when Deep checks are off, and falls back to fingerprinted
  HTTPS/HTTP web logins for SSH-disabled gear (factory logins only: saved logins go over SSH
  alone). A device gets each login at most once per check, over all its addresses, and never more
  than five factory logins in one scan, and once a login was sent its MAC is remembered, with the
  address and the logins sent, across scans and restarts: it isn't checked again unless it answers
  at a new address or shows signs of a factory reset. One that couldn't be reached is tried next
  time. **Recheck credentials** (desktop device menu, toolbar, and mobile Tools tab) checks again
  on demand and clears the `FACTORY-LOGIN` warning only on confirmed credential rejection.
  `FACTORY-LOGIN` is flagged at error severity (❗) and included in Security Reports (HTML and
  CSV). Probe host keys go to their own `probe_known_hosts` in the app's data folder, apart from
  the app's `known_hosts`; factory logins are never saved to the credential store, and non-factory
  passwords only ever go to the system's credential store.
- **README and the GitHub page show 2.0**: new pictures of the main window (light and dark),
  Search, Settings and a tool's login window, all on the Demo network, and the main window's
  description brought up to date. The copyright reads "© 2026 Michael Froehlke" in the docs
  and the Mac app's About box.
- **The source moves to `michaelf-coding/opendisco` on the Git Box (Forgejo)**, beside the GitHub
  repository of the same name; the old address redirects there.
- **The Terms of Use name the GitHub account by its new name**, michaelf-coding, in English,
  Spanish, Portuguese and Japanese. Nothing else in them changed, but since their text did, the
  app asks everyone to agree to them again once, after updating.

- **The device page runs the full height of the window** (Mac, Windows and Linux). The drawer
  (Terminal, On the wire, Scan notes and Log) now sits under the device list in the left column,
  instead of under both, so the device page on the right has room for more of its cards. Its
  divider and the one beside the device page are remembered as before; a place saved by 2.0.0
  is used for the new layout.
  - **Arrows to fold parts away**, beside Hidden devices: ▾ folds the drawer down so the list has
    the whole column, ▸ folds the device page away to the right. Both start open; the arrow turns
    round to bring its part back, and the choice is remembered.
  - **One outline for all three parts** on the Mac: the device list, the drawer and the device
    page each have the same thin, rounded outline, light or dark, in place of three different
    borders.

- **Updates and links use the GitHub account's new name**, michaelf-coding. The old address still
  redirects, so earlier versions keep finding their updates.

- **The window's dividers stay where you left them.** A divider you hadn't dragged moved a pixel
  or so each time the app was closed, for the first few times. It now keeps its saved place.

- **On a Mac, remembered passwords are OpenDisco's own in the Keychain.** They used to be filed
  through macOS's security tool, which let any program you run read them without the Keychain
  asking you. OpenDisco now files them itself, so another program that wants one makes the Keychain
  ask first. Passwords remembered by an earlier version are moved over the first time they're used.

- **Running from source on Linux with an older Toga: the list keeps up when a device's dot changes
  colour.** With Toga's GTK backend before 0.5.7 (what Debian 13's own PyGObject allows), a device
  whose status changed level, after Rescan device say, stopped the list being brought up to date,
  with "'Icon' object has no attribute 'path'" in the Log. The installers carry Toga 0.5.7 and
  weren't affected.
- **A page for each device, beside the list** (Mac, Windows and Linux; phones are as before). It
  takes the place of the Details and Packets tabs that 2.0.0 put there.
  - **At the top, always in view**: the device's status dot and name, its model, what it is and
    who makes it ("Rocket Prism 5AC · airMAX AC access point · Ubiquiti"), its address and MAC,
    and the buttons used most: Open Web UI, SSH…, Ping, Rescan and Note…. They do what the
    right-click menu does, and are greyed out when the menu's are.
  - **Overview**: what's wrong in a sentence ("5 issues: 1 CVE, 2 warnings, 2 notices.") with the
    most serious issue under it and Show all for the rest, or "No issues found". Then a card
    each, where the device has something for it, for its firmware (the version, "↑ 8.7.25" when
    a newer release is out, and Update…), its network (VLAN, how it was seen, Ethernet speed and
    duplex, latency, uptime, open ports), its radio, each radio link (signal, SNR and CINR, and
    the capacity beside what was expected, with a bar) and its note. Everything else Details
    showed is under More details: nothing was dropped.
  - **Issues**: each finding by itself, the most serious first, with its tag coloured by how
    serious it is. The count is on the tab ("Issues (5)"). A CVE's name opens its NVD page.
  - **Tools**: everything the right-click menu offers, as buttons under Connect, Diagnose, Firmware
    and config, and Record, named and greyed out exactly as the menu has them.
  - **Packets**: the decoded packets, as before.
  - The page follows the selected device and keeps its tab and place as a scan or a tool changes
    what it shows. Its text wraps to the pane's width, narrow or wide, and can be selected and
    copied. It turns light and dark with the app.
- **The device tools' windows all look the same** (Mac, Windows and Linux). Update firmware, the
  config editor, config backups and their comparison, uploading a config, changing the login,
  rebooting, the login window and Scan from a device now share one layout. What each of them does,
  asks and warns about is unchanged; only where things sit has changed.
  - **At the top**: the device's status dot and name, and under it its model and address.
  - **In the middle**: what's about to happen in one line (for firmware: "8.7.11 → 8.7.25
    (released 2026-08-06)"), then, where the device goes offline or the change can't be undone,
    the warning the window already had, now in a band of its own.
  - **A job's steps by name**: a firmware update shows Download, Copy to the device, Check the
    copy, Install and Restart, each marked done (✓), in progress (▸) or still to do (○); a
    reboot, a config upload and a login change show theirs. The log under them still has every
    line the tool says.
  - **At the bottom**: what's happening now on the left ("Copying the firmware… 46%"), and the
    buttons on the right, in the same place in every window, the main one last.
  - The login windows' field names are no longer cut short where they're long (Spanish's
    "Nombre de usuario", Japanese's "保存したログイン").
- **Settings is in sections** (Mac, Windows and Linux; phones keep their one page). General,
  Scanning, Networks, Saved logins and Updates are listed on the left; the one picked shows
  beside the list. Every setting the one long window had is in one of them, worded as before.
  - **Cancel and Save**: nothing changes until Save, which applies what was changed in every
    section at once. If one of the two lists has a mistake, Save shows that section, says what's
    wrong and saves nothing yet. Cancel leaves everything as it was. Before, switches took effect
    the moment they were flipped and the lists had Save buttons of their own.
  - Saved logins is the exception, as before: adding, editing and removing a login take effect
    straight away, each through its own window.
  - Closing the window from its title bar is the same as Cancel: nothing is saved.

## 2.0.0 (2026-11-26)

- **Product names instead of model codes.** Ubiquiti gear often reports a short code (US24PRO,
  NBE-5AC-Gen2, ER-X, UISP-S-Pro, AFi-R); the Model column, the reports and the search now show the
  product name from Ubiquiti's device list ("Switch Pro 24 PoE", "AmpliFi HD Router"), and the
  search finds the code too. That covers every product line in the list: UniFi, AmpliFi, UISP,
  airMAX, LTU, airFiber, EdgeMAX, UFiber, airCube and more. AmpliFi firmware shows as its version
  ("4.0.0.0") rather than the whole build string. And the Site Report's summary counts AmpliFi
  gear, and airMAX radios known only by their model (seen through LLDP, say), under their family
  instead of "not known".
- **Network lists no longer repeat a subnet or name 169.254.x.x.** A subnet given in Settings or
  on the command line that is also an interface's own network was listed twice in the Site
  Report's "Networks" line; it's now listed once. And "Not on your subnet" no longer names
  169.254.0.0/16 among this computer's subnets.
- **No more "Every discovery broadcast failed to send" note when devices answered.** On a Mac
  some broadcasts can fail on one interface while devices still answer discovery (from the
  others, or the one-by-one probes). The note blamed Local Network access anyway; it now only
  shows when nothing answered.
- **Windows: pressing Ctrl+C in the Terminal tab no longer closes OpenDisco.** Stopping a ping
  (or ssh) with Ctrl+C could close the whole app. Now only the program in the session stops, and
  Enter starts it again.
- **Terminal: a saved device password is now only typed for SSH's own login prompt.** Before, if
  SSH got in with a key, the password could be typed into the next password prompt on the device,
  such as sudo or an SSH connection from there to another device. Once you've typed anything in a
  session, the app types no password for you until you connect again.
- **Terminal: links printed by a device can no longer be clicked.**
- **Windows fit on small laptop screens.** On a short screen (such as 1920×1080 at 150%
  scaling), the main window was taller than the screen, so the Terms of Use page's I agree and
  Quit buttons were under the taskbar and couldn't be clicked. The main window and every other
  window (Settings, Log in, Config, Config backups and the rest) are now never bigger than the
  screen leaves free, and open fully on it. Where a window's fields don't fit, they scroll and
  its buttons stay in view.
- **Export > Full Export… saves everything from a scan in one .zip**: every device (hidden ones too)
  with its report, data, decoded packets and a pcapng file for Wireshark, plus the site and security
  reports, notes, the Log, config backups, downloaded firmware and what each device tool did.
  index.html links it all; it holds the config backups, so keep it private.
- **airMAX radios no longer show false "Self-assigned IP" and "IP conflict" issues.** airOS keeps
  a 169.254.x.x address next to the one DHCP gave it, so Self-assigned IP now only shows when a
  device has no other address. And airMAX AC radios all announce 192.168.172.1 for their built-in
  management Wi-Fi, so that address no longer counts as a conflict between radios.
- **Two devices on the same IP are both listed, each flagged "IP conflict".** A device seen only
  through ARP, mDNS, SSDP or listening (one with discovery off, say) at the address of a device
  already found was folded into it as one of its "Other MACs", so it never showed. A MAC is now
  taken as the same device's only when it's one of its own (listed for its interfaces or LLDP
  chassis, or a few numbers away on the same OUI); any other is a device of its own.
- **More Ubiquiti gear answers on very wide subnets.** On a subnet too wide to sweep (a /8, say),
  Ubiquiti gear seen in the ARP table or on the wire that didn't answer the broadcasts is now
  probed one address at a time, as on a smaller subnet. When it still doesn't answer, "No
  discovery reply" says why that may be: the device is probably set up with a smaller subnet
  this computer's address isn't in, and newer firmware ignores discovery from outside its own.
- **"Wrong subnet" is now "Not on your subnet", a notice rather than a warning.** A device set up
  for another subnet isn't a fault. It's no longer flagged at all when the scan reached it
  through a temporary address in its subnet.
- **"MAC only" instead of "OK".** Gear heard on the wire by its MAC address alone (no ARP or IPv4)
  was listed as OK although nothing about it had been checked. It now says so, and names the
  listed device it's probably another interface of when their MACs are close.
- **Direct to a device lists less noise.** On a port that turns out to be a shared network, gear
  heard only in other subnets or only by its MAC is left out of the device list (the port's own
  section still names it). Sniff the wire lists it as before. "Other subnet" no longer says a
  temporary address was tried when none was.
- **Probe discovered networks.** A new switch next to Probe listed networks (`--discovered` on
  the command line) probes the subnets of the devices a scan finds outside this computer's own:
  a device at 192.168.5.23 while the computer is on 192.168.1.0/24 gets 192.168.5.0/24 probed
  through a temporary address, with no networks file to edit. Gear found there that is in yet
  another subnet gets one more round. A device whose only address is self-assigned (169.254.x.x,
  no DHCP) is probed there too. airMAX's 192.168.172.x wireless management address, the extra
  169.254 address radios with a lease report, public addresses and the subnets you scan as
  targets are left out.
- **Trunk VLANs probes a tagged native VLAN.** When the switch reports VLAN 1 (say) as the port's
  native VLAN but frames also arrive tagged with VLAN 1, a second network is sharing that VLAN id.
  Trunk VLANs used to skip it; it now probes it through a tagged interface like any other VLAN.
- **Sort the device list by any column.** Click a column's heading (IP, MAC, Name, Model,
  Firmware, Status and the rest) to sort by it, and click it again for the other way round. IPs
  and MACs sort as addresses (10.0.0.9 before 10.0.0.10), firmware versions and ports by their
  numbers, latency and uptime by time, and Status by how serious it is. Devices found through
  another one stay listed under it. Empty cells go last, and the list remembers the column you
  picked. On a Mac, Windows and Linux.
- **Windows: the app's data folder is now `%LOCALAPPDATA%\Michael-Froehlke\OpenDisco`** (it was
  `%LOCALAPPDATA%\Nekobyte-Coding\OpenDisco`). The first time the new version opens, it copies
  everything over (settings, the networks file, hidden devices, notes, config backups, SSH host
  keys) and checks the copy before using it. If the copy can't finish, the app keeps using the old
  folder and tries again the next time it opens. The old folder is left as it was. Saved logins
  are in Windows Credential Manager and aren't affected.
- **Probe discovered networks uses the right VLAN.** With Trunk VLANs or Direct, a discovered
  subnet is probed on the VLAN its device was heard on (a switch heard on VLAN 30 is probed
  through VLAN 30).
- **Subnets probed per VLAN** is a new setting (`--max-subnets`, default 16). Trunk VLANs and
  Direct probe up to that many of the subnets heard on each VLAN (6 before), and Probe
  discovered networks up to that many discovered ones on each VLAN.
- **Settings: "Subnets probed per VLAN" is now remembered after you close the app.**
- **Saved logins (macOS, Windows and Linux).** Settings has a new Saved logins list: add a username
  and password under a label, such as "Office radios", as many as you need. In the login windows (the
  device tools, Open SSH… and Scan from device), a Saved login list above Username fills both fields
  with the one you pick. Mark one as the default and it fills the login fields of every device that
  has no login of its own remembered. Passwords are kept encrypted in the macOS Keychain, Windows
  Credential Manager or the desktop keyring, never in a file; settings.json keeps only the labels and
  usernames.
- **New Ethernet column: each device's wired link speed and duplex, with a ⚠ when the link looks
  like a bad cable.** It reads like "1G full" or "100M full ⚠". A device's link speed can't be seen
  from the network by itself, so it's filled in only when something reports it: what the device
  announces over LLDP or CDP while OpenDisco listens (Trunk VLANs, Direct to a device), what Scan from
  device reads on a device you log in to (its ports' speed and duplex, link drops and CRC errors,
  and the LLDP neighbours plugged into it), or this computer's own port when it's wired straight to
  the device. Otherwise it's left blank. New issues flag a port that advertises gigabit but runs
  at 100 Mb/s (usually a broken pair), 10 Mb/s links, half duplex, a duplex mismatch between the
  two ends, auto-negotiation turned off, repeated link drops and CRC errors. Details shows each
  port and the other end, and the Site Report gets an Ethernet links section.
- **A scan notes when this computer's own wired port is at 100 Mb/s, 10 Mb/s or half duplex**: the
  quickest bad-cable check there is.
- **A new main window on a Mac, Windows and Linux.** Phones are as before.
  - **One bar at the top**: the mode, the interface, Scan (it was Start) and Stop, the search with
    its count ("3 of 10"), Export…, Settings, and a button that switches between light and dark.
  - **Only the options a mode uses** show under it (Quick has no networks to probe, so those
    switches aren't there), with what the mode does on a line of its own under them. Two of them
    have shorter names: Probe listed networks and Deep checks.
  - **Filters over the list**: All, Needs attention, CVE risk, Firmware updates and Factory login,
    each with its count. A filter works together with the search: the counts are of the devices
    that match both, and a device found through another still shows under it.
  - **A coloured dot beside each name**: red for an error or a known CVE, amber for warnings, blue
    for notices only, green when nothing was found. The Status column still says what it is.
  - **The device list on the left, the device on the right** (Details and Packets), and a drawer
    along the bottom with the Terminal, On the wire, Scan notes (it was Notes) and the Log. Drag
    either divider to resize; View > Show or hide the device pane, and the drawer, hide them. The
    sizes and what's hidden are remembered.
  - **A shorter Firmware column**: "8.7.11 ↑ 8.7.25" when a newer release is out (it was
    "8.7.11 (latest: 8.7.25)"). Details and the exports say it as before. Where the dot shows,
    the Status column no longer starts with the red exclamation mark for a known CVE.
  - **A narrow list stays readable**: names keep their width, addresses stay whole, and the list
    scrolls sideways (on Windows and Linux, where its scroll bar stays in view) before the other
    columns are cut to nothing.
  - **Fewer columns to start with**: Name, IP, Model, Firmware, Latency, Ethernet and Status. View >
    Columns… switches on the others (VLAN, Vendor, MAC, HTTP, HTTPS, SSH, Uptime, Via) and
    remembers the choice. Every column still sorts by clicking its heading, and exports always
    have every column. The Name column, which always shows, says a device's MAC (or its address)
    when it gave no name, and carries the "└" of a device found through another, which the IP
    column carried before.
  - **A start screen** before the first scan, with Quick scan, Full scan and Try the demo.
  - **Light and dark**: the sun-and-moon button, or Settings > Appearance (System, Light, Dark),
    switches the whole app, the Terminal included. On a Mac and on Linux it starts as the system
    is set, and the system's own dark look is used. Windows has none for these controls, so there
    the app paints its own dark colours, only when Dark is picked (System is light there), and a
    few parts stay light: column headings, the tabs' strip, tick boxes, drop-down arrows and
    lists, opened menus and the system's dialogs.

## 1.8.3 (2026-11-18)

The app is the same as 1.8.2. This release only changes how OpenDisco's installers are built and
checked before they're released; nothing changes in how you install or use it.

## 1.8.2 (2026-11-18)

1.8.1 was tagged but never released: its Windows installer couldn't close a running OpenDisco.
1.8.2 includes everything in 1.8.1 below.

- **Windows: the installer and uninstaller now really close a running OpenDisco.** 1.8.1's check
  never saw it: setup.exe is 32-bit, so it ran the 32-bit PowerShell, which can't see the 64-bit
  app, and it read PowerShell's one-digit answer as a UTF-16 character, so it always got 0. The
  install then stopped at "Error opening file for writing" (a silent install skipped the files in
  use). They now use the native PowerShell and take its answer from the exit code, and if the check
  can't run they ask you to close OpenDisco instead of carrying on. Uninstalling right after closing
  the app no longer leaves a DLL or two behind.

## 1.8.1 (2026-11-18)

- **Updates check both OpenDisco's update server and GitHub, and install the newest verified
  release:** the app asks both every time and offers the higher version; on a tie, the update
  server's. A source that doesn't answer, or whose newer release doesn't pass the app's checks, is
  left out; when both fail, the update server's error is shown. A release from either source is
  checked the same way before it's installed. Downloads from GitHub may be redirected only to
  GitHub's own download servers (https); any other redirect to another server is still refused.
  The Log says what each source had. A custom update source (`update_source`,
  `OPENDISCO_UPDATE_URL`) is still asked alone.
- Fixed an issue with release signing, so the app auto updates properly.
- Windows: the installer can be built on Windows again.
- Windows: the installer and uninstaller close a running OpenDisco first (they ask; a silent
  install, as the app's updater runs it, closes it without asking), instead of failing with
  "Error opening file for writing" on a file under `python\` the running app had open.

## 1.8.0 (2026-11-09)

- **Updates come from OpenDisco's own update server** instead of GitHub, from any network, and
  every release is signed: the app checks a release before installing it and refuses the update
  if anything doesn't match. Redirects to another server are refused. If the update server turns
  an install away, the app says so and asks you to install the latest release once by hand.
- **One step by hand for existing installs:** 1.7.2 and earlier checked GitHub, which is gone, so
  they can't update themselves any more. Install 1.8.0 or later once by hand; it updates itself
  after that.

- Temporary addresses stay while OpenDisco is open, so right-click › Open Web UI reaches gear
  on another subnet without setting an address on the network adapter by hand. After a scan
  that reached gear through one, the app keeps an address in each of those subnets (Settings:
  "Keep temporary addresses while OpenDisco is open", on by default); the next scan, and the
  demo network, leave them in place (1.7.2 removed them). Open Web UI, SSH and Ping put the
  address back first when it isn't there.
- The kept addresses are checked every minute: one that went (sleep, a cable unplugged, DHCP
  renewing) is put back, one a device turns out to use moves to a free address, and one whose
  subnet another adapter has an address in now is removed. Release addresses and quitting
  remove them; a scan no longer takes the app's own kept addresses for a crashed run's
  leftovers.
- Phones: Open Web UI on gear outside the phone's subnet says which manual address to give the
  phone (with no router) to reach it, and where iOS and Android set it. A computer that
  couldn't add the address says the same for its network adapter.

Fixes from a review of 1.7.2's Direct to a device.

- Stop (or Ctrl+C) while listening keeps the device: one OpenDisco doesn't recognise, on a
  port with an address of its own, was printed as found and then missing from the results. A
  shared network is still told apart from the device's wire when listening is stopped.
- Listening ends a few seconds after the device uses an address again when another wired port
  has link but nothing on it does (a quiet dock or switch): 1.7.2 listened the full 45 seconds.
- A switch between the computer and the device no longer makes its port a shared network: MACs
  that only send STP, LLDP or CDP aren't counted as devices, and one recognised device's MACs
  count once.
- Gear OpenDisco recognises is still logged as it's heard on a port judged a shared network.
- `--direct -i` takes an interface's address too (such as `-i 192.168.1.100`), as `-i` does
  without `--direct`: 1.7.2 said no wired interface matched.
- A port with an address of its own that couldn't be listened to (tcpdump or Npcap failed on
  it) gets no temporary addresses unless it's named with `-i`, since nothing shows the device
  is on it, and the log says listening failed there. 1.7.2 probed it as if the device were
  plugged in, even on an office network.

Fixes from a second review of all the code.

- Ping on phones and tablets: a damaged ICMP error no longer ends the ping with an error, and an
  "unreachable" for another ping isn't counted against this one.
- The Site Report lists the networks a scan really reached through temporary addresses: not the
  networks file's when none was added (every port a shared network, Stop before probing, no free
  address), and with the subnets Direct to a device inferred from what it heard.
- Change login points to the device's web UI for a password hash that would take minutes to
  check (a million rounds or more) or that it can't hash, instead of freezing the window or
  doing nothing.
- An NVD record the CVE list can't read (an odd id, a changed format) no longer stops its daily
  refresh without a word: the Log says why, and the list in use stays.
- Save a copy of a config backup suggests a file name that works everywhere, even when the
  device's name has "/" or ":" in it.
- The app opens even when its data folder can't be written, or when its record of the terms
  isn't one it wrote.
- Windows: the Npcap step runs the installer it downloads only when the certificate it's signed
  with names Nmap Software LLC, Npcap's publisher, exactly. A valid signature from any company
  whose name merely contained "Nmap Software" passed before. Each download goes in a folder of its
  own, removed afterwards, even when the installer is cancelled.
- The Windows build uses python.org's embeddable Python only when it matches the SHA-256 pinned
  for that version in the build script, as xterm.js already had to match its registry's.

## 1.7.2 (2026-11-04)

- Direct to a device scans a wired port that has an address of its own: one set by hand (such
  as 192.168.1.100 for a radio on 192.168.1.20) or handed out by the device's DHCP server. 1.7.1
  refused it ("--direct needs the wired interface that's plugged into the device") unless it was
  chosen under Interface. Every wired port with link is listened to now; one where more than two
  devices talk, such as an office LAN on a dock, is taken as a shared network: only gear
  OpenDisco recognises is listed from it, and no temporary addresses go on it.

## 1.7.1 (2026-10-30)

Fixes from a review of all the code.

**Phones and tablets**
- Android: Settings opens again, and so do the terms of use in Spanish, Portuguese and Japanese
  (1.7.0 stopped at a switch Android has no line-wrapping step for).
- One device job at a time, for real: a second tap during a firmware check could start a second
  install on the same radio. Config Save and Apply and Back up now count as the job too, so
  Reboot and Firmware wait for them.
- An SSH session closed while it was still connecting stays closed (a command typed on another
  device's page went to the first one).
- Stop locating with a login that changed asks for it again instead of staying stuck; Upload a
  file says why a file couldn't be opened; Scan from an address no longer lists the phone itself.

**Device tools**
- Through other devices, a password is typed only for the device that asks for it, in route
  order: a device further along that printed a hop's prompt was typed the hop's password (and on
  the phone console, `passwd` could set a device's password to its hop's).
- The tools log in with the username and password given only: not over a connection shared
  through `~/.ssh/config` (ControlMaster), which skipped the password so a changed one passed
  unchecked, and not with this account's SSH keys, which could use up a device's login attempts.
- A firmware update of a device behind others always ended "hasn't come back after 15 minutes":
  its restart is now read from its uptime, through the devices on the way. An installer still at
  work after 5 minutes is waited for.
- Reboot reported a restart that didn't happen (one lost answer counted as "went down").
- Two radios of one model updated at once could get a damaged firmware copy; a copy that fails is
  removed from the device's memory.
- Through a hop's own SSH client (Dropbear), its messages no longer spoil what a command printed,
  and a changed key, a refused login or a device that's down are told as such.
- An EdgeOS rename could say the config wasn't changed although it was.
- A MAC address a device reports is checked before it names a backup folder or a host key.

**Scans and the command line**
- One malformed SSDP reply on the network ended every Full scan and lost its results; so could
  a crafted discovery reply or frame. Each is now ignored.
- The command line runs on Python 3.8 and 3.9 again (Windows, and `--demo` everywhere).
- Linux: existing VLAN interfaces are found without root; tcpdump stops when a capture ends with
  older sudo.
- Temporary addresses: a clean-up that fails keeps them on record; another running OpenDisco's
  are left alone; the app removes them when told to end; Stop keeps what earlier rounds found.
- Old gear's HTTPS (TLS 1.0) is recognised again.
- Windows: adapters named in other scripts, and Wi-Fi access points when Windows speaks another
  language, are read right.

**Desktop**
- macOS: the selection stays with its device when the list changes (the Device menu could act on
  the device that moved into the selected row).
- The demo network doesn't start while a device tool works on real gear (a Back up all's backups
  went to the demo's folder and were deleted with it); declining Npcap or administrator rights
  no longer leaves the demo's devices on the real network's tools.
- The config editor's Close asks about unsaved edits; Settings… while it's open brings it to the
  front; a port search waits for a scan that started meanwhile, and Stop ends one run from another
  device sooner; a Back up all that finished hidden shows its results.
- settings.json and terms.json can't be left half-written by a crash or a full disk.
- Faster and lighter: the scan's progress, the Terminal tab once its sessions end, the phone
  console's output, and the keychain asked off the window's thread (a locked keychain froze it).

**Reports and exports**
- The CVE fix named for a UniFi console is its firmware's, not the UniFi Network application's;
  the Site Report's CVE table lists each model's fix.
- CSV exports: a device name a spreadsheet would run as a formula starts with '.
- The Site Report's latency note, its file name in other scripts, and the CVE list's refresh
  failures are fixed; the demo's note and store name are translated.

**Installers**
- Windows: installs only into a folder of its own (typed as the Programs folder, it removed other
  programs' `python` and `app` folders). Linux portable version: set up again after the system's
  Python changes version.

## 1.7.0 (2026-10-26)

**Demo network**
- A sixth scan mode lists a made-up WISP tower (the README pictures' one) at once, sending
  nothing on the network, for trying the app without any gear. Help › Try the demo network opens
  it on computers; phones and tablets have Try the demo network over the empty list and in
  Settings, and a scan that finds nothing suggests it. `opendisco --demo` prints it on the
  command line.
- Its device tools work, on simulated devices: firmware check and update (the release and the
  file are simulated too; the EdgeRouter goes from EdgeOS 2.0.9 to 3.0.1), Edit config, Change
  login, Link health (one sector has a weak station), config backups, Back up all, Compare,
  Restore and Upload, Reboot, Scan from device (with a station only its sector reaches), SSH and
  ping, latency, Rescan and the port search. Log in as demo / demo; the bench spare takes its
  factory login (ubnt / ubnt) and shows FACTORY-LOGIN.
- Kept apart and labelled: the demo's notes, backups, SSH host keys, remembered logins, hidden
  devices, link readings and factory-login flags live in a temporary folder and in memory,
  deleted when it ends (a real scan, or quitting), never in the app's data or settings. The
  title says Demo, and every export from it is named opendisco-demo-… and stamped "Demo network:
  made-up devices".

**Site Report and exports**
- **Site Report:** Export's scan report is now the Site Report, one page that opens on any phone
  or computer and prints cleanly (or saves as a PDF): the site's name (typed in Export, kept for
  next time), when and how it was scanned and the networks covered; a summary of issues by level,
  devices by vendor and family and the devices needing attention first; every device with its
  firmware and the latest firmware; then known CVEs with their NVD pages, factory logins and
  factory defaults, firmware updates, latency, airMAX link health, every other issue and the
  devices' notes.
- **Scan data…** saves the device table as CSV or JSON (the scan report's CSV and JSON before).
- Phones ask for the site's name before sharing the Site Report, and offer Scan data (CSV).
- Command line: `--export FILE.html` writes the Site Report; `--site NAME` names the site.

**Config backups**
- **Back up all configs** (Device menu; **Back up all** on the phones' Tools): every device in
  the table that keeps a config (airMAX, airFiber, LTU, GigaBeam, EdgeOS), with its remembered
  login, three at a time in the background and never two SSH sessions on one device; devices
  behind others go through the logins of the devices on the way. Each says backed up, unchanged
  since its last backup (no second copy kept), or failed and why. Devices without a saved login
  are skipped and listed at the end, each with its own Back up… button that asks for the login.
  Stop cancels the rest.
- **Compare** (Config backups) shows what differs, line by line, between two backups or between
  one and the device's config now, which can then be kept as a backup. On desktops select two
  (or one); on phones pick the other from a list.
- Fixed: Config backups' Close button left the window remembered, so the menu item later tried
  to show the closed window.

**Link health (airMAX)**
- Device > **Link health…** (a phone's Tools: **Link health**) logs in to an airMAX radio
  (airOS 8 on AC, airOS 5 and 6 on M) and reads its wireless link from airOS's own `mca-status`
  and `wstalist`. For each link (each station on an access point, the AP on a station) it shows
  the signal at both ends with each chain's, the noise floor, SNR and CINR, the capacity down and
  up against what airOS expects (airOS 8) or the rates with airMAX Quality and Capacity (airMAX
  M), airtime, distance and latency. Details shows it in a Link section, the JSON export as each
  device's `link`, and the Site Report in its airMAX link health section. It lasts while the app
  is open: Rescan device and new scans keep it.
- Weak links are flagged with Ubiquiti's own figures (UISP Help Center): `WEAK-SIGNAL` (weaker
  than −65 dBm), `HOT-SIGNAL` (−40 dBm or stronger) and `CHAIN-IMBALANCE` (chains 4 dB apart) as
  notes; `LOW-SNR` (under 25 dB), `LOW-CAPACITY` (under half the expected capacity, or airMAX
  Capacity under 50%) and `LOW-QUALITY` (airMAX Quality under 80%) as warnings. An access point's
  issue names its stations.

**EdgeRouters**
- **Firmware updates:** Update firmware… (Firmware on phones) installs the latest EdgeOS release
  from Ubiquiti's firmware server the way Ubiquiti's help center gives it for the command line:
  checked (size and SHA-256), copied to the router and added with EdgeOS's `add system image`;
  the router is restarted only once EdgeOS lists the new image as the one it boots. The question
  says which of EdgeOS's two images stays as the backup and which is deleted. An update is
  refused while the router has config changes committed but not saved, which EdgeOS's installer
  would stop for.
- **Change login:** a new password, or a new username and password, through EdgeOS's own config
  commands (`set system login user … plaintext-password`, `commit`, `save`); EdgeOS hashes the
  password itself. A new name is made first, with the old login's level and settings, and the old
  login is deleted only once the app has logged in with the new one. EdgeOS 3's password rules
  are checked before anything is sent.
- Phones keep a config backup before a login change, as desktops do.

**Factory logins**
- When a device tool logs in with a factory login (ubnt/ubnt, ui/ui, root/ubnt or root/ui),
  OpenDisco says so once and flags the device `FACTORY-LOGIN` (Status: Factory login), on
  desktops and phones. The flag is kept by MAC address, so rescans and restarts keep it, until
  the login changes. Change login no longer takes a factory password.
- A device that reports factory defaults over discovery (`DEFAULT`) is a warning now (a note on
  UniFi OS consoles): until it's set up or adopted it takes its factory login, so anyone who can
  reach it can log in.

**Languages**
- The app speaks Spanish, Brazilian Portuguese and Japanese besides English: windows, menus,
  dialogs, the status line, issue messages and Status labels, Details, link health, the device
  tools' confirmations and errors, the Site Report and the demo network. It follows the system's
  language; Settings > Language (System, English, Español, Português (Brasil), 日本語) picks
  another, from the next start. The command line, the Log tab's scan lines, the Packets tab and
  CSV/JSON field names, Status values and tags stay English.
- **Terms of use in each language:** TERMS.es.md, TERMS.pt-BR.md and TERMS.ja.md, each saying
  that the English TERMS.md binds and controls. The terms window shows the app's language with a
  switch to the English original; the English text is still what's accepted and hashed (TERMS.md
  is unchanged).

**Linux**
- On a system without `ssh` and `scp`, the AppImage and the portable version use the app's own
  SSH client (asyncssh, as on phones) for Open SSH… and the device tools, where Open SSH… did
  nothing and the tools said they needed ssh and scp. Sessions stay in the Terminal tab with the
  same host keys; a password not given, or not taken, is asked for in the terminal, as ssh asks.
  SSH, Ping and Open Web UI through other devices work the same way. With no SSH client at all,
  Open SSH… says "(needs ssh)".
- The AppImage brings asyncssh 2.23.1 with cryptography 47.0.0 and cffi 2.1.1 (listed in
  THIRD-PARTY-NOTICES.md), and the portable version's first run installs asyncssh into its
  environment (into an earlier version's too).
- The AppImage updates itself: the new AppImage replaces it under its own name. (1.6.2's
  AppImage can't, and points to the release page.) Its Help > Visit homepage and About work.
- Forget SSH key works where `ssh-keygen` isn't installed.

**Command line**
- The terms message names the command that runs that copy: the AppImage file, the portable
  version's `opendisco` launcher, `opendisco.cmd` on Windows, `opendisco` from the .deb and .rpm;
  on macOS it says to accept them in the app. It always said `opendisco`.
- A target name too long to look up says it can't be resolved, where the command line ended
  with a Python traceback.

## 1.6.2 (2026-10-25)

- Linux: the .deb and the .rpm name the project's homepage,
  https://github.com/michaelf-coding/opendisco, where `apt show` and `dnf info` gave "None".
  Nothing else changes; the terms of use are asked for again, as after every upgrade.
- Linux: an AppImage (`OpenDisco-1.6.2-linux-x86_64.AppImage`), added to the release afterwards
  and built from 1.6.2's source. It brings its own Python and Toga and uses the system's GTK 3
  and WebKitGTK 4.1, saying what to install where they're missing. It runs on Ubuntu 24.04,
  Debian 13, Fedora 40, Linux Mint 22 and later.

## 1.6.1 (2026-10-25)

- **Terms of use:** OpenDisco shows its terms of use (TERMS.md) when it first opens and after
  each upgrade, and they must be accepted before it's used. On macOS, Windows, Linux and Android
  they take the place of the main window, with the app's own menu items and title-bar buttons
  off until **I agree**; Quit, closing the window or Android's Back leaves. iOS shows them over
  everything, with I agree only. **Terms of Use…** shows them again (the OpenDisco menu on a
  Mac, Help on Windows and Linux, Settings on phones).
- The command line asks too, before anything runs: `I agree` typed in a terminal, or
  `--accept-terms` for scripts and other runs without one. `--terms` prints them. One
  acceptance counts for both the app and the command line.
- Each acceptance is kept in `terms.json` in the app's data folder: the version, the time (UTC),
  the SHA-256 of the terms' text, and whether the app or the command line accepted them. Terms
  whose text changes are asked again.
- The confirmations for installing firmware, saving, applying, uploading or restoring a config,
  changing a login and rebooting say what can go wrong, and that the device tools have been
  tested only on simulated devices so far.
- **Open-source licenses…** (beside Terms of Use…) lists the licenses of the components each
  build bundles.
- The update offer says the new version asks for its terms of use, with **Read the terms** on
  desktops.
- macOS and Linux: the app's data folder (config backups hold password hashes and shared
  secrets) is readable by its own account only, whether the app or the command line made it.
- Windows and Linux: the main window starts wider when the screen has room (up to 1500 pixels,
  centred), and each column of the device list gets the width its contents need. Too narrow
  for them all, the widest columns give up width first, and the IP and MAC addresses stay whole.
  At the first size, Linux had cut Name, Model and Via to a few characters, and Windows the
  firmware, names and statuses. On a screen smaller than the window, it opens at the top left.
- Linux: the app no longer hangs when it opens with a page of text to show (the terms of use).
- Android: Quit closes the app.
- iOS (beta): long texts (the terms, the licenses, Details) scroll under a finger.
- Details says "1 packet", not "1 packets", for a device heard once.

## 1.6.0 (2026-10-25)

**Device configs** (airMAX, airFiber, LTU, GigaBeam and EdgeOS; not UniFi, whose controller owns
its config, nor EdgeSwitch, whose web UI does)
- **Back up config** and **Config backups…**: copies of a device's config, kept in the app's
  data folder by MAC address with the date, address, model and firmware, with Restore…, Save a
  copy…, Delete… and Show folder.
- **Upload config…**: a config file from this computer, or a backup, for the same model only.
  What changes is shown line by line first, then Save or Apply now; the device's current config
  is backed up before it's replaced.
- **Edit config…** covers airFiber, LTU, GigaBeam and EdgeOS too. On EdgeOS, Save makes the
  file the boot config once EdgeOS has checked it loads, and Apply loads, commits and saves it.
- **Reboot…** (airMAX, airFiber, LTU, GigaBeam, EdgeOS, UniFi access points and switches, UniFi
  OS consoles), asked first, waiting until the device answers again.
- **Locate (blink LED)** for UniFi access points and switches, until Stop locating.
- **Scan from device…** with no device selected (on phones, the title bar's +): log in to a
  device by its address, one the scan didn't find (over a VPN, say), and list it (Via `ssh`)
  with what it sees under it.

**Firmware and latency**
- The Firmware column names a newer release when Ubiquiti's firmware server lists one:
  "8.7.11 (latest: 8.7.25)". It's looked up during each scan (Settings: **Check firmware
  versions during scans**, on) and kept about a day. Details gives the release's date, and the
  CSV export a Latest firmware column.
- A **Latency** column: every device is pinged when a scan ends, with no administrator rights
  needed. High latency (100 ms or more on average) and packet loss (20% or more) are flagged; a
  device that never answers pings isn't. **Measure latency** (right-click) and **Measure latency
  to all devices** (the Device menu) measure again.
- Command line: `--no-latency` and `--no-firmware-check`; `-v`, `--json` and `--export` show
  the latest release.

**Search, notes and exports**
- **Search** above the device list: IP, MAC (in any spelling), model, name, vendor, firmware,
  Status, Via and note. A device found through another keeps the devices above it in view.
- **Note…**: a note per device, kept by MAC address, shown first in Details and as ✎ after its
  name, searched and exported (the command line's `-v` and exports show it too).
- **Export device…**: one device's report as HTML, or a .zip with its config backups too.
- **Export…** offers, after the scan report, a security report (known CVEs and outdated
  firmware), every config backup (.zip), every device note and the Log.

**The app**
- **Settings** holds the networks probed through temporary addresses (the Networks tab is gone)
  and **Also sweep these subnets**: routed or VPN subnets every scan also probes, on every
  platform, phones included.
- **Tablets and iPads:** the device list and a device's page side by side, in either
  orientation (Android tablets; an iPad full screen or on the larger side of Split View).
- **Phones:** Tools adds Backups, Reboot, Locate, Note and Export device; each row in the list
  shows a newer firmware release and the latency; Export offers the reports above.
- The adapter picker is labelled **Interface**, with "Any interface" ("Port" and "Any port"
  before), and the command line's help and messages say interface for the computer's network
  adapters. "Port" now means only a TCP/UDP port or a switch port.
- Notes the app shows name its controls next to the command-line flags: Probe listed networks
  (-a), Trunk VLANs (--vlans).
- Status says "Self-assigned IP" for a device on a 169.254.x.x address ("No IP address"
  before).
- Fixed: the CVE check didn't recognise EdgeRouters whose firmware string reads
  `EdgeRouter.ER-e50.v…` (the way EdgeOS names its own firmware), so it didn't check them
  (1.5.0). The new firmware check and config tools know them too.

## 1.5.0

**Finding ports**
- **Find HTTP port, Find HTTPS port, Find SSH port** in the right-click and Device menus: the
  deep check first, then every TCP port of that one device, likeliest first (the usual ports,
  the ones the rest of the gear uses and typos of those), until the service answers.
- **Scan all ports** lists every open port and what answers on it: the SSH banner, the web
  page's status, server and title, the TLS certificate's name.
- A warning first that intrusion prevention may take a port search for a port scan.
  Command line: `--all-ports` for the addresses given.
- An **HTTP** column; the columns read HTTP, HTTPS, SSH and show any other port the service was
  found on.

**Status and diagnostics**
- **Status** names the finding in a word or two, or "Multiple issues (N)". Hovering lists the
  issues; double-click or **Show issues…** opens the list with links to each CVE's page.
- **CVE check:** each device's firmware is checked against known CVEs for Ubiquiti gear (84 at
  release, from the NVD and Ubiquiti's security advisories). A match shows a red ❗ and names
  the version that fixes it. The list can refresh itself about once a day (Settings), and
  `--update-cves` refreshes it from the command line.
- **TFTP recovery mode:** gear that's silent to discovery but answers TFTP is reported as
  waiting for firmware.

**Device tools over SSH** (macOS, Windows, Linux and the phones)
- **Check for firmware update** and **Update firmware…** (airMAX, UniFi access points and
  switches, UniFi OS consoles): the download is checked against Ubiquiti's SHA-256, copied to
  the device and installed.
- **Edit config…** (airMAX): `/tmp/system.cfg` in an editor, with Save (to flash) and Apply.
- **Change login…** (airMAX), and logins remembered per device in the system's own credential
  store (Keychain, Credential Manager, Secret Service) when asked.
- **Scan from device…:** what a device sees (its stations, LLDP neighbours, ARP table) is
  added to the list, indented under it, as deep as the chain goes. Devices behind other
  devices get SSH, ping, Web UI, port searches and the device tools through the ones before
  them.

**The app**
- **Settings:** check for OpenDisco updates when opening (download, check and install in the
  app, on macOS, Windows, Linux and Android) and check for new CVEs when opening.
- **Phones:** a new layout shared by Android and iPhone/iPad: Quick Scan, Full Scan and Stop
  above the device list; a page per device with Details, Packets and Tools (ping, SSH, port
  finder, Scan from device, firmware, config, login). Android now also uses mDNS and SSDP.
- The iPhone/iPad app is in the source, with Apple's multicast entitlement for broadcast and
  multicast discovery, but isn't released yet.
- Fixed: on a Mac with an older OpenDisco (another app ID) or another app built with
  Briefcase, macOS's Local Network privacy could mistake OpenDisco for it and block its
  traffic without asking, and a scan found nothing. The app's launcher now has its own ID.
  When nothing answers on a Mac, the scan's note points to the Local Network setting.

## 1.4.2

- Fixed: picking Direct to a device or Trunk VLANs turned on "Probe listed networks", and it
  stayed on after switching back to Full scan or Sniff the wire, so the next scan added
  temporary addresses (and asked for an administrator password) nobody asked for (1.1.0 to
  1.4.1 on macOS and Linux, 1.4.0 and 1.4.1 on Windows; the switch was "Probe my networks"
  before 1.4.1). Leaving those modes now sets the switch back to how it was.
- Fixed: a scan started while Keep addresses was still adding its addresses lost track of them,
  and they stayed until the app quit. Start now waits until they're in place.
- Fixed: on Android, a second export in the same minute was reported under the first one's file
  name; Android had saved it as "… (1).html". The message now names the file that was saved.
- The Networks tab says when a line isn't a network ("unknown option" before).
- The installed command-line tool calls itself `opendisco` in `--help` and `--version`
  (`opendisco.py` before).
- README-LINUX.md lists `ip` (iproute2) with the packages to install.

## 1.4.1

- The Android app is signed with OpenDisco's own release key instead of Android's debug key,
  so later versions install over it. Android won't replace the debug-signed 1.4.0 with it:
  uninstall 1.4.0 first (nothing is lost: the phone app saves nothing).
- Android: the device list shows just IP, Model and Name, in larger text. Its twelve columns
  ran off a phone's screen. Tapping a device shows everything else in Details.
- Fixed: on Android, Export did nothing. It now saves the HTML report to the Downloads folder.
- Fixed: on Windows, Keep addresses failed and stayed greyed out (it looked for sudo).
- Fixed: on Windows, picking a Port whose adapter name has a space ("Ethernet 2", "Wi-Fi 2")
  scanned the adapter named by its first word, or none.
- Fixed: on Windows, the About box showed no version, and saved data went into a folder named
  "Unknown". It's now in `%LOCALAPPDATA%\Nekobyte-Coding\OpenDisco`, and 1.4.1 brings the
  earlier data over.
- Fixed: on Windows 11, the access point a Wi-Fi adapter is joined to wasn't named (Windows 11
  labels its BSSID "AP BSSID").
- Fixed: Excel showed the ✓ and ✗ in CSV exports as garbled characters.
- Fixed: on Debian and openSUSE, Sniff the wire over Wi-Fi didn't name the access point: they
  keep `iw` in an sbin folder, outside an ordinary user's PATH. Tools are now looked for there
  too.
- macOS: an argument Finder can add when it opens an app (`-psn_…`) is ignored rather than
  read as a command-line option.
- The app's messages describe the computer and the gear instead of addressing the reader:
  "Probe my networks" is now "Probe listed networks".

## 1.4.0

- New full name: Open Discovery Tool for Ubiquiti Devices, OpenDisco for short. An independent
  project, not affiliated with Ubiquiti Inc.
- Licensed under the Apache License 2.0 (LICENSE, with NOTICE).
- Saved data (the networks file, hidden devices and SSH host keys) is retained when 1.4.0 is
  installed over an earlier version, and the Windows installer replaces the earlier install.
- Windows can do what the macOS and Linux versions do: the Sniff the wire, Trunk VLANs and
  Direct modes capture packets through Npcap (the installer offers to download it from
  npcap.com), the "Probe my networks" switch adds temporary addresses (as administrator), and
  discovery broadcasts go out of every adapter. Windows can't tag VLANs, so Trunk VLANs finds
  them by listening and probes the untagged network only.
- First Android release, with a layout that fits a phone. Phones can run Quick and Full scans.
- Fixed: the Windows app stopped at startup in 1.3.0 to 1.3.2 (it read a bundled file with
  Windows' default text encoding).
- Fixed: on Windows, the device table's columns opened too narrow to read, with no headings
  (1.1.0 and 1.2.0; the 1.3.x Windows app didn't open).
- Fixed: on Linux, the Listen box's − and + buttons were drawn partly outside it.
- Sniff, Trunk VLANs and Direct report it when there's no wired or Wi-Fi port to listen on.
- Installers are named by system and CPU, e.g. OpenDisco-1.4.0-macos-universal.dmg.

## 1.3.2

- Fixed: a UCG Fiber (and other gear that does the same) showed port 7080 in the HTTPS column,
  with HTTPS-PORT warnings (1.1.0 to 1.3.1). Its discovery reply carries 7080 without the flag
  that marks the web UI port, so that port is no longer used; the HTTPS port comes from the
  device's HTTP redirect instead.
- First Linux release: a .deb for Ubuntu 24.04, an .rpm for Fedora 44 and a portable .tar.gz,
  with the right-click menu and copying working on Linux.
- The default networks list holds only 192.168.1.0/24, Ubiquiti's factory subnet.

## 1.3.1

- Popup windows (SSH login, administrator password, hidden devices) open centred over the
  app's window, on whichever screen it's on.
- Open Web UI uses the port the device reports when a deep check found nothing answering.

## 1.3.0

- A right-click menu for each device (also under the Device menu): Open Web UI, Open SSH,
  Ping, Rescan device, Copy IP/MAC, Forget SSH key, Hide device. On macOS and Windows.
- Terminal tab: SSH and ping sessions that keep running per device. SSH host keys are pinned
  to each device's MAC address, and old airOS ciphers are allowed.
- HTTPS and SSH ports come from what each device reports (discovery, HTTP redirect, mDNS,
  UPnP), with no ports to enter. A port that differs from the rest of the gear in the scan is
  flagged as a likely typo.
- Hidden devices.

## 1.2.0

- Packets tab: each device's discovery packets, decoded and checked for damage.
- Missed-reply counting, and interface and checksum error counters.
- Sharp tab labels after dragging the divider (macOS).
- Fixed: the unicast sweep missed UniFi OS gear, which ignores probes sent from port 10001.

## 1.1.0

- First app release: a macOS and Windows window over the command-line scanner.
- Touch ID for sudo on macOS, and HTTPS/SSH port columns checked against standard ports
  entered in the window.
