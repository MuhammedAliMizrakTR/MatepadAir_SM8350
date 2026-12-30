# Changelog

## 1.20-dby2.3

`versionCode` 40, `versionName` 1.20-dby2.3. The device panic from 1.19-dby2.2 is root-caused
and the fix is validated end to end in an offline lab before touching the device again.

### What panicked 1.19-dby2.2

The carrier blob was 892 B (896 B with its 4-byte length word, plus the 16 B trampoline) but the libc.so slack the carrier page had was
592 B: the final tail of the blob spilled past the page, the write landed half garbage and the
next instruction fetch executed corrupted bytes - hard reset, no log. No amount of in-place
debugging can ever be safe at that size margin, so 1.20-dby2.3 shrinks the blob to **448 B**:
the SELinux attribute/exec-context writes are dropped (init keeps cap_sys_module, and every
failed execve falls through to the next static insmod path), the three insmod candidates are
`exec_try` macro expansions instead of hand-rolled sequences, and the register save area only
keeps x0-x9.

### The chain is now lab-proven (pentest-lab, UML 5.4.86)

All device-risky steps moved to a User-Mode Linux host running the device's exact kernel
version, 5.4.86, with an untouched esp_input. Results (logs in `pentest-lab/logs/`):

- **P1 CANARY PASS** - the ESP decrypt writes a file page in place through the
  cloned=0/nonlinear=1 skip_cow path (the same primitive the carrier write uses).
- **CHAIN COMPLETE** (lab marker text; the lab proves the MECHANISM chain, not an LPE -
  every lab process runs as root) - hook (E9 trampoline over a 5-byte NOP stub) -> payload
  (uid 0 guard, /dev/df mutex) -> fork -> execve insmod-mini -> finit_module loads the module
  (init runs: kallsyms_lookup_name resolved, call_usermodehelper stages the
  /dev/dfm0/1/5/6 bootstrap markers; the module init then returns -ENODEV on purpose =
  self-unload, device parity - so finit_module reports ENODEV, which is the SUCCESS path)
- **sig_enforce negative path** - `module.sig_enforce=1`: "Loading of unsigned module is
  rejected", finit_module returns **EKEYREJECTED** ("Key was rejected by service"), insmod-mini
  writes the /dev/dfie0 fail marker and the init watcher prints "every insmod exec path
  failed"; the primitive and the hook still work. The fail-marker emission was added to
  insmod-mini after the first sig_enforce boot showed the rejection without any marker
  (execve succeeds, so the payload's exec-failed marker never fires - a real design gap this
  release fixes in the lab chain; a device-side blob follow-up is noted in docs/11).
  A second cross-check hardened it: the -ENODEV self-unload exemption is now
  sentinel-gated (the module prints a unique dmesg sentinel on success; ENODEV is only
  exempt when that sentinel is visible in the kernel ring buffer, otherwise it produces
  the fail marker - no silent false-negative), every other errno is a fail-safe marker
  (the dby2.4 rule: exit != 0 -> dfie0), and /dev/dfm* vs /dev/dfie0 are single-writer
  mutually exclusive by construction. Proven as lab43 (clean chain, 0x dfie0) and lab44
  (sig_enforce -> EKEYREJECTED -> dfie0 -> watcher marker).
- The lab caught five classes of bug the device could never have shown a clean diagnostic for
  (zero XFRM lifetimes expire the SA before the first packet; GOT/GLOB_DAT relocs need a
  fully self-contained payload; a MAP_PRIVATE write into the cave hides the patched page from
  the running process; lld merges `.text.cave` into `.text` and -O2 inlines the hook site;
  devtmpfs does not support O_CREAT for the /dev/df mutex). All are fixed in code now, and
  each has a permanent fix note in docs/11.

Device trials stay paused; this release ships the slim blob plus the lab-validated logic.

## 1.19-dby2.2

`versionCode` 39, `versionName` 1.19-dby2.2. The second on-device run got all the way to the
trigger - the carrier write landed (probe-selected libGLESv2_adreno.so, verified), libc++ took
the shellcode and trampoline, the hook was triggered - and then nothing happened: no /dev/df,
timeout, cleanup. This release replaces the trigger.

### The trigger moves to the epoll family in libc.so

The shellcode only acts when `uid == 0 && gettid() == 1` - init's main thread. Upstream's
design assumed OneUI init logs through iostream, so the orphan's exit makes init's main thread
construct `ostream::sentry` through the patched libc++ page and the payload fires there.
HOS init does not log through iostream, and Huawei's init main thread never calls that
symbol at all - the run log proves it: every stage before the trigger verified byte-for-byte,
then no marker appeared in ten seconds.

But a page-cache patch lands in place: the already-running init sees the trampoline the
moment its own instruction page is rewritten. init's main loop calls epoll_wait on every
iteration, through libc.so, so the new hook candidates are `epoll_pwait` and `epoll_wait`
in /system/lib64/libc.so, in that order, followed by the two Samsung candidates. The orphan
exit still wakes init's main thread; its next epoll_wait call hits the trampoline and the
payload fires exactly where it did on Samsung - init, uid 0, thread 1, default namespace.

Two guards come with this. The displaced first instruction is re-executed inside the blob,
so any candidate whose first instruction is PC-relative (a tailcall B, ADRP, literal load)
is refused and the next candidate is tried. And each placed hook keeps its own restore state
(up to 8) so a failed run cleans every trampoline it laid - the /dev/df mutex already makes
multiple hooks safe: first fire wins, the rest return.

### The grandchild no longer assumes Samsung's insmod

Upstream exec'd /vendor/bin/insmod after setting `u:r:vendor_modprobe:s0`. HOS may ship the
toybox insmod applet at /system/bin/insmod instead, or allow module loading from init itself.
The grandchild now tries every (exec context, path) combo - vendor_modprobe/vendor,
init/vendor, init/system, vendor_modprobe/system - and writes a /dev/dfie0 marker when all
execve calls failed, which separates "no insmod binary or no transition allowed" from "the
kernel rejected the module" in the next run log.


## 1.19-dby2.1

`versionCode` 38, `versionName` 1.19-dby2.1. Two fixes from the first on-device run on the
MatePad Air DBY2-W09, plus one fork policy change.

### ko_target selection is probe-based and multi-candidate

The first device run proved the write primitive end to end (crash_dump64 took all 1408
splicehelper bytes, verified) and the 5.4 module row selection (KMI misread as 11 by the
vendor property, still landed on android12-5.4 as designed) - then died on the carrier:
`read_vendor at 0x0 got 0 bytes: open vendor file failed or read returned < 16 bytes`. The
crash_dump64 bridge could not read /vendor/lib64/libbinderdebug.so on HOS - SELinux denial
or an empty shipped stub; the log cannot tell them apart, and neither can this fork without
the device. patch_ko() now builds an ordered candidate list and probes each one before use:

1. the three upstream vendor libraries (kept first - on Samsung they pass and nothing ever
   execs them),
2. every other /vendor/lib64 file >= ko size, largest first,
3. system files the app opens itself (use_helper=0): oatdump64/dexdiag/profman/dexdump in
   the ART and runtime APEXes, then toybox and cat - the class proven working on DBY2-W09.

The probe is a no-op roundtrip: read 16 bytes through the channel the finit_module will
use, write those very bytes back through patch_file_cbc, read again, compare. Identical
content, dirty page, zero change to the carrier. Size filtering (>= padded ko size) also
removes the empty-stub class of failures outright.

### Update pill retargeted, upstream update check removed

checkForAppUpdate() queried mitschud/DirtyFrag releases/latest and pointed the "Update"
pill at the original application; on this fork both are gone. The pill click and the About
card's GitHub row now open MuhammedAliMizrakTR/MatepadAir_SM8350.


## 1.19-dby2

`versionCode` 37, `versionName` 1.19-dby2. This is the MatePad Air fork of upstream 1.19: the
exploit, UI, managers, d2 and bootstrap are untouched - the only functional change is one more
module row for the Huawei MatePad Air DBY2-W09.

### Huawei MatePad Air DBY2-W09 (HOS 4.2, kernel 5.4.86-qgki) gets a module

The device boots `5.4.86-qgki-g34d3f879d760-dirty`, and `read_device_versions()` finds no
`androidNN` token in that string, so the GKI level comes from the properties fallback:
HOS 4.2 reports `ro.build.version.release = 12`. The new row `{12, 5, 4}` therefore matches
exactly, and since 5.4 is a single-candidate line a misread level still lands on the only
module. `dfroot-huawei-5.4.ko` (10,872 bytes) is built offline from upstream `lkm/dfroot.c`
against an android12-5.4 (5.4.300) tree with `UTS_RELEASE` forced to the device string and
the `modversions` vermagic token forced while the module itself carries no `__versions` -
the kernel skips per-symbol CRC checks for version-less modules, so the Huawei
`Module.symvers` (unobtainable) is not needed. The module keeps upstream's runtime shape:
every kernel symbol is resolved through kprobes at init, the Oppo/Defex hardening patches
simply skip when their symbols are missing, and init returns `-ENODEV` so the module unloads
itself after bootstrapping. `tests/ko_select_test.c` gains the 5.4 cases; the offline build
recipe is documented in `docs/10` of the containing repository. Module signature enforcement
(`CONFIG_MODULE_SIG_FORCE=y` on this device) remains an on-device gate - the run log
pinpoints it if it bites.


## 1.19

Everything below landed on `master` since `v1.18` (`3bad3cd`): merged PRs #190, #215 and #274, plus
six cherry-picked commits from upstream DFRoot. `versionCode` 36, `versionName` 1.19.

### Autorun no longer races itself at boot
PR #190 (`@be3uchii`). On One UI, `LOCKED_BOOT_COMPLETED` and `BOOT_COMPLETED` can fire ~30 ms
apart and `BootReceiver` reacted to both: two `ExploitRunner` threads racing over the same
`crash_dump64` patch, the `/dev/df` interlock tripping on the second. The receiver now ignores
every intent except `BOOT_COMPLETED` - one boot, one run.

### Autorun pauses after repeated crash reboots
Issue #235 (`@bygalacos`), PR #274. The receiver's only self-protection was the interlock that
fires when `ExploitRunner.run(...)` *returns* an error - a run that dies mid-way (crash, panic,
watchdog reset: the failure class of #129) never reaches it, so a crash-looping device keeps
rebooting into the exploit with no escape but safe mode. Now one attempt marker is written to the
device-protected prefs before each run, and three *unresolved* attempts - the run never returned,
or su never showed up - inside a five-minute window set a pause flag and disable the receiver.
The Autorun card says why it is paused; toggling the switch on is the resume gesture. Unresolved-
only is the refinement over the issue's spec: a run that returns 0 with su confirmed clears the
marker, so a healthy `auto_soft_reboot` cycle - every successful run ends in a ksud soft reboot by
design - never trips the pause. Built and reviewed here; not yet watched on a device that actually
crash-loops.

### Vietnamese joins the locale list
PR #215 (`@0xTOHO`). `values-vi/strings.xml` translates 87 of the 89 strings; the rest fall back
to English under the same partial-locale convention `values-b+zh+Hans` follows.
`locales_config.xml` registers `vi`.

### The ko always fits its target
Cherry-picked from upstream (`e487f1e7`, PR #231, `@thtro`). `detect_ko_target()` picked the
*first* existing candidate; on the Galaxy Tab S11 (SM-X730) that is `libbinderdebug.so`, 86 KiB -
too small for the ko, and `patch_ko()` died mid-write at EOF (`read_vendor ... got 0 bytes`). It
now picks the *largest* existing candidate and logs its size, which on that device is
`libstagefright_aidl_bufferpool2.so` at 185 KiB. The PR author verified on real hardware; here it
compiles, and the fork has not run on a Tab S11. The "Tested devices" README note that came with
the cherry-pick was dropped again before release (`afc0c97`), so only the `exp.c` behavior ships.

### Upstream reliability fixes land
Five of the seven commits of upstream PR #182 (`@hexlo404`), cherry-picked:

- `exp.c`: the `waitpid` result is checked under `TEMP_FAILURE_RETRY`, so a helper killed by a
  signal no longer reads as success; the dead `eos` macro is gone; sender and encap ports are
  validated to 1-65535 before the chain starts (exit code 2); and the run aborts when the sender
  port cannot be bound instead of continuing on a dead socket.
- `elf_parser.c`: the missing `<stdint.h>` include, and short symbol-name reads are terminated
  instead of running past a truncated name.
- `include.inc`: the push/pop macros were broken; they are fixed.
- `ExploitRunner.java`: IpSec transform resources are closed when setup fails partway, so a failed
  attempt no longer leaks sockets and SAs across retries.

Two commits were deliberately left out because this fork already covers their ground its own way:
the lkm SELinux-enforcement verification (`dfroot.c` already patches the SELinux checks themselves
when the `selinux_state` write is a no-op under `CONFIG_SECURITY_SELINUX_DEVELOP=n`), and the
empty-`objcopy` guard (`lkm/Makefile` already defaults `OBJCOPY ?= llvm-objcopy`, so the recipe can
never expand to an empty command). The getprop-parsing hunk of the `fgets` commit was dropped too:
this fork's `read_device_versions()` already reads the version properties through
`__system_property_get` - the same ground upstream #186 covers - so there was nothing left to
patch.

## 1.18

Based on upstream DFRoot 4.6 - 4.7, plus one commit cherry-picked from upstream master (`7a6513a6`,
PR #185). `versionCode` 35, `versionName` 1.18.

### Simplified Chinese joins, and every UI string had to move for it
PR #145 (`@edgeval`), restored after the branch behind it was deleted - the commits were still reachable
from the PR's own ref, so the change came back whole. It adds `res/values/strings.xml`, the file this app
never had, with `values-b+zh+Hans/strings.xml` beside it: every `android:text` and `contentDescription` in
`activity_main.xml`, and every literal `MainActivity` used to paint with, now resolves through `R.string`.
`res/xml/locales_config.xml` plus `android:localeConfig` names the two locales the app answers in. The
app's own word stays put through it: `android:label` reads `@string/app_name`, marked
`translatable="false"`, so the headline the update pill sizes itself against is the same word in either
locale.

The advanced log is translated at display rather than at source. `ExploitRunner`'s lines are the parse
keys - `"=== SETUP ==="`, `"app version: "` - and the UI reads back what the chain wrote, so translating
where a line is produced leaves the parser staring at text it no longer matches. `localizeLogLine()` runs
inside `styleLogLine()` instead: `logBuffer` and the file `saveLog()` writes stay English, the screen
reads Chinese. Three case-foldings on that path gained `Locale.ROOT` along the way - folding `init`
through a Turkish locale gives `İNİT`, which `isHeader()` no longer matches, and rewriting an older run's
`=== EXPLOIT FAILED ===` marker gives a dotless `ı` the next normalising pass cannot find.

Honest limits. The wording is the contributor's and stays unproofread here. What has been watched since
is the matching itself: on an SM-S931B under One UI 9, putting Simplified Chinese above English in the
system language list brought up Chinese headlines, card titles, switches and log panel on the next launch,
and taking it back out returned English. On this vendor that list is the only lever - One UI 9 offers no
per-app language switch for DirtyFrag, and `android:localeConfig` registers nothing there. The same
matching is what carries Chinese at API 31 and 32, where `localeConfig` (API 33) does not exist and the
app simply follows the system locale. The saved log is the part not re-measured: `saveLog()` writes
`logBuffer`, which the display-time translation never touches, so a Chinese session still saves English.
The three boolean-label helpers in `D2Status` died with the change - yes/no, on/off and
supported/unsupported are chosen from resources now, where the row is built.

### Android 12 can install: `minSdk` 32 -> 31
The floor of 32 came down with upstream's initial commit rather than from anything this fork needs, and
nothing in the app calls an API above 31 - so it kept every Android 12 phone out at install time for no
reason. `IpSecManager` and `UdpEncapsulationSocket` are API 28, the device-protected storage context the
bootstrap reads is 24, and both splash-screen theme attributes arrived in API 31. The only place the old
floor had actually been load-bearing was `readLastLog()`, which 1.17 moved off the API 34 `Matcher`
overloads onto the ones carried since the first API level.

Widening who can *install* is not the same as widening who can root, and this is where the honest limit
sits. The embedded module table still bottoms out at `dfroot-android12-5.10.ko`, and that token is the
kernel's GKI level, not the Android version the user sees: an Android 12 phone on a 4.19 or 5.4 kernel
now installs, runs the chain and stops at `Unsupported kernel 5.4 android 11` in the log - the same
stop issue #113 reports today from the far side of the install gate. The failure is better, not fixed:
it explains itself instead of refusing the APK. The kernel floor is its own problem (#113, #132, #138)
and this does not touch it.

### Falls back to `libbase.so` when the `libc++` hook target is unusable
Cherry-picked from upstream (`7a6513a6`, PR #185) and it applied cleanly, because this fork's `exp.c`
never touched `patch_hook`, `struct PatchRestore` or the tail of `exploit()`. When the hook target's
offsets cannot be located, `patch_hook` returns 1 and the run stopped there; it now retries the same
shellcode against `android::base::LogMessage::~LogMessage()` in `libbase.so`, a destructor that also
runs when `init` reaps an orphan and often sits in a stretch with more executable slack than the
`libc++` ostream constructor. Nothing else in this tree had to follow it: `patch_hook` returns 1 from
`find_hook_target` before it records anything on the `PatchRestore`, and `cleanup()` unwinds whichever
library `g_libcxx_r` ended up holding, so the fallback restores with no second record - and a run
where both targets fail restores nothing at all, `valid` never having been set, which is correct
because nothing was written. `patch_ko` and `helper.c` are untouched by the hunk. It compiles in the
arm64-v8a native build that picked it up; it has not been watched firing on a device that needed it.

### Disabling modules no longer costs the root on a device that has none
`disable_modules()` aborted the bootstrap when `opendir("/data/adb/modules")` failed. A manager that
has never had a module installed has no such directory - the ordinary state of a fresh KernelSU - and
the abort was not a warning: `main()` touched `/dev/dfme1` and returned before ksud was ever started,
so the run ended with no root at all. That made the Modules card's OFF switch unusable on exactly the
devices that reach for it, since disabling modules is what someone whose module is bootlooping the
phone asks for first. ENOENT now reads as "there was nothing to disable", which is what the switch
wants anyway, and the chain continues to ksud; any other errno is still a real failure (permission,
I/O) and still aborts with `dfme1`. The fix says nothing out loud: bootstrap has no stdout channel,
its only voice is the dfm and dfme nodes `exp.c` polls, and a step that succeeded quietly has nothing
to report.

### "Hooked" stopped being reported as "rooted"
`/dev/df` is not a root marker. The shellcode creates it with `O_CREAT|O_EXCL` (`libcxx.S`) as a
one-shot mutex and returns without running its payload on every later hit of the hook, so the node
proves the payload started and says nothing about the stages behind it - module load, bootstrap, ksud,
the su bind - any of which can fail on a boot where the node exists. Such a boot was described as
rooted: `ExploitRunner.run()` returned 0 the moment it saw the node, which wrote `last_run_success`,
which put "Verified" on the two-step bar. `canRun()` blocked the same boot on the same node with no
explanation, so the pill read as "try again" for a retry that cannot work - an unprivileged app cannot
unlink a node in root-owned devtmpfs, and nothing in this tree unlinks it.

`RootState` is now the single reader of the node and states the boot as ROOTED, HOOKED_NO_ROOT or
NOT_HOOKED, and the UI stops collapsing the middle one into either neighbour: the bar draws patch 100%
with root "No su" instead of an empty strip or a false Verified, the Run pill reads Reboot and stays
locked with the reason in the log, and the verdict after a run weighs the return code from `exp.c`
against what the boot can prove instead of trusting one of the two. `BootReceiver` says which half of
"already hooked" it is before spending a wakelock on a payload that will not run.

The reading has a floor worth naming: su presence is checked at the three bind points `D2Writer`
already uses, so a manager that binds su somewhere else reads as HOOKED_NO_ROOT. That is why nothing
in the wording claims the device failed, and why reboot is the right advice under either reading.

### Carries the 1.18 identity

`versionCode` 35, `versionName` 1.18, bumped in `app/build.gradle.kts` and read from there by the version
pill, the `app version:` line `ExploitRunner` writes into every log and the rest of the UI through
`BuildConfig` - so that one file is where the identity lives. What had to change was how a build of this
tree identifies itself: `master` already carried every entry in this section, and the only builds of it
anyone could install were the `DFRoot` artifacts of the `Build` workflow, which up to then announced
themselves as 1.17 and so were tellable apart from the installed release only by their `minSdk`.

Renaming this section from `Unreleased` to `## 1.18` is the release step, and it is load-bearing rather
than cosmetic: the workflow scrapes release notes by matching the heading against the tag (`v1.18` ->
`## 1.18`), which is why the same section could feed the pre-release builds and then the release notes
without being rewritten twice.

## 1.17

Based on upstream DFRoot 4.6 - 4.7, merged into this fork. `versionCode` 34, `versionName` 1.17.

### D2 - the download-mode authorisation byte, read and written from the phone
- The DL/Recovery row is now read from the vault instead of assumed. The record is
  `[lock, maintenance, at_command]`, and the row says **D2 Blocked** on exactly `[1, 0, 0]` - the one
  triple the bootloader refuses Odin on - and **Allowed** otherwise. `Unknown` until the vault answers,
  **Not gated here** where the firmware never gated download mode.
- Byte 2 can be authorised or cleared from the app, behind Expert Mode. Every call is one
  read-modify-verify: read the `DMC` vault, refuse a record whose first three bytes are not each 0 or 1,
  change only byte 2, write it back, re-read it, and report `written` only when it stuck.
  `already-authorized`, `write-failed`, `verify-failed` and `unsupported` stay separate outcomes, and
  nothing retries a blind second time.
- The writer is a one-shot process, not a daemon: a 5.5 kB launcher `execve`s `app_process64` with this
  app's own installed `base.apk` on the classpath, and the harness drops itself to uid 1000. Nothing is
  copied to disk, nothing is injected into `system_server`, no sepolicy rule is added, and nothing stays
  resident - `ps -A` after a run holds none of it. Measured on the SM-S931B. Not watched end to end:
  booting patched firmware into Odin and seeing it accepted. The full write-up, including that gap, is
  [docs/d2-download-mode-writer.md](https://github.com/mitschud/DirtyFrag/blob/v1.17/docs/d2-download-mode-writer.md).

### Autorun Writer honours its word while the app is running
- A reboot clears the vendor byte, and DirtyFrag's root is a page-cache patch, so with the switch on and
  Expert Mode armed the app re-reads the vault and writes the byte again at each reroot - once per root,
  because a refused `su` is a state and not a retry cue. The boot path stays, but on this vendor it
  cannot be the only one.
- A write the switch makes on its own is reported in the run log, not only in logcat.
- The recovery reading now follows root: the card repaints when `su` appears or leaves the path, instead
  of going on showing the answer it computed before a reboot.

### UI
- One verdict row, **DL/Recovery**, replaces "Download Mode", "Recovery Mode" and "Last Check"; the
  writer switch's thumb *is* the authorisation byte, so that byte has no row of its own; the recovery
  card is two switches at one fixed width; and switches are only offered where there is a gate to write
  behind.
- The app carries no androidx at all, and the pill paints its own fill - which also brings the share
  circle back on screen, where it had been laid out past the left edge.

### Engine - upstream 4.6 - 4.7
- The instruction patch stopped guessing prologues: it writes `BTI C`, `MOV x0, #0`, `RET` at the
  function entry instead of decoding preambles and picking `retaa`/`retab` per SoC.
- On kernels built without `CONFIG_SECURITY_SELINUX_DEVELOP`, the module reads `selinux_state` back and
  patches `avc_has_perm` and `avc_has_perm_noaudit` to return 0 (upstream #172).
- A Log buffer size of Off in Developer Options is now reported up front instead of turning up later as
  an unexplained timeout (upstream #173).

### Fixed - the Android version that picks the LKM (issue #73)
- The kernel's GKI level picks the module, read from `uname -r` and `ro.vendor.build.version.release`
  rather than the marketing version - which on an `android15-6.6` phone reports `17`. Where a level has
  no exact row the nearest one is taken, ties broken downward, and the run log says which module was
  guessed. Kernels with no row are still refused, not guessed at.

### Fixed - opening a saved log crashed below Android 14
- `readLastLog()` used `Matcher` overloads that only exist from API 34 while `minSdk` is 32, so Android
  12L and 13 threw `NoSuchMethodError` as soon as a log file was read. The overloads that have existed
  since the first API level do the same job.

### LKM - all eight modules ship in the APK
- The eight tracked `app/src/main/jni/ko/dfroot-<KMI>.ko` are rebuilt from the merged source of this
  tree, not the 1.16-era binaries.
- They reach a phone embedded in `lib/arm64-v8a/libdfroot.so` through the `.incbin` block in `exp.c`, so
  there is no `ko/` entry in the APK to look at. This release's APK was checked file by file: its
  `libdfroot.so` holds all eight byte for byte, 97,280 of its 124,568 bytes, and they are the tracked
  copies from this tree.

### Upstream
- Watching [chisewaguri/DFRoot](https://github.com/chisewaguri/DFRoot/tree/upstream-standalone), which
  drops the separate bootstrap binary and has the module exec the manager's own `libksud.so`. Worth
  taking once it is rebased onto upstream 4.5 and lands upstream.

## 1.16

Based on upstream DFRoot 4.5 (upstream 4.2 - 4.5 merged into this fork).

### Engine - vendor hardening is patched in place instead of removed (issue #21)
- The kernel module no longer runs `rmmod oplus_secure_harden`, `rmmod oplus_security_keventupload` and
  `rmmod oplus_security_guard`. Removing those modules on an Oppo/OnePlus kernel tripped the vendor
  security anti-tamper path and the device rebooted to a black screen on every run - reported on a OnePlus
  Ace6 (VT0X5AOWUU7U/ocloud-cn, N123, ColorOS 16.0.7.101).
- A new `patch_fn_ret_zero()` writes `mov w0, #0; ret` over the first two instructions of the handlers
  that were causing the trouble, so the modules stay loaded and their checks simply return allowed. It is
  applied to `oplus_exe_block_ret_handler` and `oplus_root_check_post_handler`, found through
  `module_kallsyms_lookup_name`, and to Samsung's `task_defex_enforce` and `task_defex_user_exec`, which
  in 1.15 were kprobes that rewrote `x0` on every hit. The patcher skips a `BTI`/`PACIASP`/`PACIBSP`
  preamble and emits `retaa`/`retab` only when the SoC really has pointer authentication.
- `call_usermodehelper_exec` is called with `UMH_WAIT_EXEC` instead of `UMH_WAIT_PROC`, so the module no
  longer waits for the helper's exit status. That wait is the other half of the MTK reboot, and the status
  it reported is what a Samsung saw as `returned 256` in 1.15 (issue #5). The helper command is now simply
  `touch /dev/dfm0; exec /data/user_de/0/df.root/bootstrap`, so the `exit 0` workaround from 1.15 is gone:
  there is no longer a failing command at the end of the chain to mask.
- Housekeeping around the module: it now fails its own init with `-ENODEV` to get itself unloaded, and
  bootstrap runs `rmmod dfroot` once late-load has finished and before a soft-reboot, rather than only at
  the very end where a reboot skipped it.
- The `.ko` keep their `.note.gnu.build-id` section. Upstream stopped stripping it, which is what kept a
  Galaxy A34 (SM-A346M, kernel 6.6.92) from loading the module at all.

### Engine - the payload gets a place to live on more devices
- The loader used to put the shellcode straight after the end of the executable `PT_LOAD` segment and give
  up if the remaining slack in that page was too small, with a bare `[-] Failed to find a suitable code
  cave`. It now scans the executable segment for a run of zero bytes - the alignment padding between
  functions - that is big enough, prints the offset it chose, and reports the largest run it found when
  there is none, so a log says something useful instead of nothing.
- The hook site preamble is now recognised properly: `PACIASP`, `PACIBSP`, `BTI`, `BTI c`, `BTI j` and
  `BTI jc`, up to two words deep, where before only `PACIASP` and one form of `BTI` were handled once.
- With the shellcode no longer always at the end of the segment, the branch back to the hook and the saved
  first instruction were being written into the wrong buffer, which produced a patch that crashed instead
  of hopping. Both are now written into the padded buffer that is actually placed in the cave.

### App
- The run banner in the advanced log opens with `app version:`, so a pasted log says which build produced
  it; it reads the same `BuildConfig.VERSION_NAME` the header used to carry.
- `run()` is `synchronized` and returns early when `/dev/df` already exists, so the boot autorun racing a
  manual tap no longer re-hooks over the first run and corrupts it.
- The manager check became a `hasKsud()` helper, which tests `nativeLibraryDir` for null first.
- The interface keeps its own scale. Every measurement in it belongs to one screen width in dp - the Run
  pill is 48% of its parent minus a fixed 66dp, the toolbar and the 54dp circles are fixed dp holding sp
  text - so a single One UI screen zoom step throws the pill allowance off and clips the title, and default
  zoom breaks it outright. `MainActivity` now wraps its base context through `ScaleFix`, which derives a
  density from the real pixel width so the app always lays out at 384dp, the width of a Galaxy S25 at
  450dpi, and pins `fontScale` to 1.0 because the Font size slider breaks those same containers on its own
  account. The correction is capped at 30% either side of what the device reports, and it returns the base
  context untouched at the calibration width, so a device already there pays nothing. Verified on a Galaxy
  S25 (SM-S931B): identical at every screen zoom and font size step. The price is that the system's own
  Screen zoom and Font size no longer apply inside the app.
- Wide screens are the known gap in that lock, not a solved case. The correction is capped at 30% either
  side of the density the device reports, and a foldable opened flat, or a tablet, needs more than that to
  reach 384dp from its pixel width, so there the canvas settles wider than the layout expects instead of
  exactly on it. Phone widths are what was measured and verified; a foldable or tablet runs, but the pill
  allowance and the toolbar alignment are not guaranteed to hold there.
- An **Odin** pill sits left of the menu button in the toolbar, cut from the same cloth as that button - the
  same 44dp height and the same #1C1C1C capsule - and its dot says whether this firmware will let the device
  into Odin. Galaxy firmwares from around April 2026 answer download mode with a D2 error while the device
  has a lock-screen credential, because `DmcService` in `system_server` writes `[lock, maintenance,
  at_command]` into a vaultkeeper trustlet in the TEE and the bootloader refuses Odin on `[1, 0, 0]`. That
  vault is behind a signature-or-privileged permission, and DirtyFrag is deliberately not a root client - it
  is the tool that gets you root, so it has to work on a device that has none - which is why reading the
  vault, as an earlier attempt at this feature did, could only ever answer "unsupported" on a real Galaxy.
  Instead it reads the two inputs the vault is built from, both public API: the lock-screen credential
  through `KeyguardManager`, and Samsung's maintenance mode through the Settings provider. Green means
  download mode is not gated, red means it is, and grey means this device does not gate download mode at all
  - which is also what a non-Samsung device now gets instead of a pill that vanished, so the control is
  always there to explain itself. Tapping it opens a submenu of the three facts behind the dot - Lockscreen
  Yes/No, Maintenance Mode On/Off, Device Supported/Unsupported - in the same card as the overflow menu,
  which beats a coloured dot you have to argue with by cable; the same line still goes to logcat.
  `at_command` is the one input an app cannot read; it is assumed cleared, which is what it is after every
  boot unless a service tool has just authorised the device, and that can only make the dot too pessimistic,
  never too optimistic.
- No more toasts. Nothing in this app should be announced over the bottom of the screen for a second and
  then vanish: resetting the layout, flipping the KSU modules switch, tapping a manager that cannot be
  launched. The modules switch already says what it did in its own subtitle, the reset is visible in the
  stack itself, and the two that looked like errors cannot strand the user - the manager launcher is only lit
  when there is something to launch, and a manager with no launchable activity goes to logcat.
- The version number is out of the header and the update announcement has taken its place. The header is the
  app's name, the **Odin** control and the menu button; when the release check comes back with something newer,
  a lime capsule wipes in from the left edge over the word **DirtyFrag** and reads **Update**, one tap from the
  release page. What it replaces is a small pill over the version digits, drawn inside the title's own text
  line: 10.8sp next to a 24sp word is not readable at arm's length, and it reserved its width from the first
  frame whether or not an update was flagged, which with the wider Odin pill beside it left the title ellipsized
  - "DirtyFrag…", version pill and all. A span cannot be the 44dp module everything else in the header is, so
  the announcement is a View now, with 24dp of air on each side of its word: 158.9dp measured on a Galaxy S25
  (SM-S931B), left edge on the headline's own, 54dp still clear of the Odin pill. An up to date header pays
  nothing for it - the pill does not exist until the check answers, and the title no longer shares its line with
  anything it has to make room for. The version is not lost, only relocated: `version <x>` to logcat on every
  start, `app version: <x>` in the run log.

### Managers
- zandatsu07's KernelSU-Next is no longer listed as a Samsung manager, following upstream: it only
  worked on S23 and below with kernel 5.15, so it is dropped from the list until it works on every
  Samsung device. diabl0w's KernelSU stays the Samsung manager and the non-Samsung list is unchanged.

### Fixed - unsafe getprop fallback
Upstream added a fallback for kernels that leave the Android version out of `uname -r`, reading
`ro.vendor.build.version.release`. It never checked the `popen()` result and rebuilt the version string
with `sprintf` into a 15 byte stack buffer from a 5 byte read, so a long or non-numeric property
overflowed it. The property is now read into a zero-initialised buffer and only a leading integer is
accepted, which is all the caller wants. The same hardening shipped in
[k10halifa/Dslice](https://github.com/k10halifa/Dslice).

### Built
- The eight embedded kernel modules are rebuilt by CI from this source and committed, so the APK carries
  exactly this engine.
- The bundled Inter variable font is subset down to the glyphs the app can render: 2,937 glyphs and 2,852
  codepoints become 829 and 427, 879,708 bytes become 239,308, and that takes **332,804 bytes out of the
  APK** - 2.26 MB down to 1.93 MB, about a seventh of the download. It is the same font: Inter carries no
  hinting tables at all, so a subset cannot change how a surviving glyph rasterises, and that was checked
  rather than assumed - both fonts were instantiated at the two weights `res/font/inter.xml` declares and
  every contour coordinate and advance width compared over 86 characters, which is every character the app
  can put on screen, at zero differences. Both variation axes and all nine named instances are kept, and the
  only OpenType features dropped are the ones that are off unless something asks for them (stylistic sets,
  `cv01`-`cv14`, `ss01`-`ss08`, `dlig`, `frac`, `aalt`, ...). What is left covers Basic Latin, Latin-1,
  combining marks, general punctuation, arrows, geometric shapes and dingbats. Anything outside that is not
  lost: Android falls back per character, so a Cyrillic module description renders in the system font the
  way emoji already did. `tools/subset_font.py` regenerates it, with `--latin-only` and `--wide` presets if
  the coverage needs to move either way.
- `android:debuggable="true"` is gone from the manifest, where upstream has carried it since its first
  commit. It is not free: a debuggable APK can be `run-as` and ptraced by anything that has adb, which for
  this app means readable preferences - the chosen SU manager, the module and autorun switches - and an
  injectable process sitting next to an exploit. Nothing in the app needs it and no code path reaches for a
  hidden API, so removing it changes no behaviour. Debug builds are still debuggable, because the debug
  build type does that on its own.

## 1.15

### Movable card UI
- The four cards are a stack you can rearrange. Hold one and it snaps under your finger, drop it where
  you want it and the rest settle around it. The order is kept, so it survives a reboot and a re-run
  of the exploit.
- Every card except SU Manager can be hidden with the minus chip on its edge - the SU Manager card
  refuses to be hidden so the stack can never be emptied by mistake - and **Menu -> Reset layout**
  brings the whole stack back.
- The advanced log belongs to the "Show advanced log" card: it hangs off that card's bottom edge,
  travels with it, and takes its room with it the moment the card is lifted or hidden.

### Engine - the run no longer dies at the verify stage (issue #5)
- The kernel module's usermodehelper command is a `sh -c` chain that ended in
  `rmmod oplus_security_guard`. Those three `rmmod` calls are Oppo/OnePlus only, so on every other
  kernel the last command failed, `sh -c` returned its exit code and `call_usermodehelper_exec`
  reported `returned 256` - the bootstrap never started and the run stopped at the verify stage. The
  chain now ends in `exit 0`. Found and verified by @BrokenByteOfCode on a Samsung A07 4G (SM-A075F,
  android16-6.12).
- The eight embedded kernel modules were rebuilt from this source for this release, so the fix reaches
  devices through the APK.

## 1.11

Based on upstream DFRoot 4.1 (upstream 3.0 - 4.1 merged into this fork).

### Engine - upstream DFRoot 4.0 merged
- OPPO/OnePlus bypasses added to the kernel module
- the OPPO security modules (`oplus_secure_harden`, `oplus_security_keventupload`,
  `oplus_security_guard`) are `rmmod`-ed before the bootstrap handoff
- unneeded kprobes removed from the module
- upstream v4.0 release work: compile cleanup, minified release build, smaller APK
### Engine - upstream DFRoot 4.1 merged
- soft reboot now works with every KernelSU derivative. `dfroot.ko` keeps its kprobes in static
  globals and gains a real `module_exit`, so the bootstrap can `rmmod dfroot` once late-load is
  done instead of the module self-unloading by failing its own init; the ksud `soft-reboot` is
  execed in the `u:r:ksu:s0` context only after the late-load process has exited
- the manager picker lists only apps that actually ship `libksud.so` - this fork already did that,
  so the behaviour is unchanged
- the eight embedded kernel modules were rebuilt from the 4.1 `lkm/dfroot.c` (one per KMI, built by
  this repo's CI), so the shipped modules match the marker table the app reads

### DirtyFrag
- Every run log starts with a device banner - manufacturer, model, Android version, security patch
  level and kernel version - so a pasted log can be triaged without asking follow-up questions
- The log header is a plain "SYSTEM" line instead of a firmware build token
- The launcher icon is a vector (adaptive foreground, background and monochrome) instead of five
  PNG densities: the APK is 2.24 MB instead of 2.91 MB
- The progress bar is strictly linear: the run bar reaches 100% when the module is in, and only
  then does the verification bar start moving
- Build moved to AGP 9.4.0 with compile/target SDK 37
- BakaSU is listed as a manager for non-Samsung devices
- zandatsu07's KernelSU-Next is listed as a manager for Samsung devices

### Samsung devices: which manager to install
Samsung firmware enforces its own KDP/DEFEX credential handling, so a stock KernelSU build cannot
take root there. Use one of the Samsung builds of KernelSU or KernelSU-Next instead:

- [diabl0w's KernelSU](https://github.com/diabl0w/KernelSU/releases/tag/samsung-v1.0)
- [zandatsu07's KernelSU-Next](https://github.com/zandatsu07/KernelSU-Next/releases/latest)

Install it, pick it in DirtyFrag, and turn on Auto reboot if you want the soft reboot.

### Not in this release: the BakaSU manager
During this cycle the Samsung KDP/DEFEX handling was ported into BakaSU (ex-ReSukiSU) so that
Samsung devices could use it as the manager. The port does not work yet: on the test device
(SM-S931B) the device breaks right after the grant, and a control build with the port compiled out
fails the same way, so the fault is not the port itself. It is not part of 1.11 and will be merged
later once it is fixed. Until then Samsung devices must use one of the Samsung builds linked
above.

## 1.10

Based on upstream DFRoot 3.3 (upstream 3.0 - 3.3 merged into this fork).

### Engine
- The exploit is no longer a JNI library: it runs as a staged executable and hands off to a
  bootstrap binary. The bootstrap reads the app's device-protected settings, adopts the zygote
  environment, sets partitions read-only, optionally disables all modules, and only then starts the
  SU daemon
- Runtime kallsyms resolution of `kern_path`, `invalidate_inode_pages2` and `path_put`, which fixes
  namespace violations on some Android 13 kernels
- `__nocfi` annotations on the kernel module - the upstream issue #68 class of crashes on kernels
  with control-flow integrity
- libc++ restore-ordering fix
- `ksud` is staged from the selected SU manager instead of being bundled with the app. The APK is
  2.9 MB instead of 6.5 MB

### DirtyFrag
- Pick your SU manager inside the app; Run stays disabled until one is selected
- KernelSU Modules and soft reboot now work without root
- Autorun keeps its Expert-mode gate and its failed-run interlock
- SU-manager launcher button: a circle while a run is in flight, opening into a "Manager" pill once
  root is verified
- Save the log to Downloads from the circle beside the run pill, available after any finished run
- Neutral grey press highlights throughout, and the Material purple tints are gone - including the
  purple flash for a moment on cold start
- The eight prebuilt kernel modules are committed so that a clone of this repository can build

## 1.08
- KernelSU Modules toggle
- Clearer status text and a refresh when returning to the app

## Earlier
See the release notes on the releases page.

### Release asset verification (2026-12-30)

- v1.20-dby2.3 was re-pinned to the merge commit (main `f122c5f`, PRs #20/#21) and rebuilt
  by CI with an idempotent publish step (release refresh = force-push tag, asset replaced
  with `gh release upload --clobber`).
- **Current asset sha256: `9af905ed4e3dad92ec2de370f28d81f71adb8e9cc350ff6a24b98bf3a5294990`**
  (318,729 B, versionCode 40 / versionName 1.20-dby2.3). The first tag build (same app
  source, independently verified by the external cross-check as `d5c0cf7e...9683`) is
  superseded; both builds are same-size but not byte-identical (APK zip timestamps are
  nondeterministic - reproducible-build configuration is a follow-up).
- Known issue tracked: `dirtyfrag/app/keystore.jks` is committed with the password in
  build.gradle.kts (original project design). Migration plan: GitHub secrets + env
  override in gradle with committed-file fallback, then drop the file from the repo.
