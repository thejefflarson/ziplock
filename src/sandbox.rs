use std::ffi::{CString, c_char, c_int};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

use crate::proxy::ProxyPorts;

/// Minimum Claude Code version that supports `--permission-mode auto`.
/// Introduced 2026-03-24. https://code.claude.com/docs/en/permission-modes
const AUTO_MODE_MIN_VERSION: (u32, u32, u32) = (2, 1, 83);

/// Parse a `MAJOR.MINOR.PATCH` prefix from the output of `claude --version`.
/// Returns `None` if parsing fails.
fn parse_claude_version(output: &str) -> Option<(u32, u32, u32)> {
    let first_token = output.split_whitespace().next()?;
    let mut parts = first_token.splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    // Patch may have trailing non-digits (e.g. "83-rc1"); strip them.
    let patch_raw = parts.next()?;
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = patch_digits.parse().ok()?;
    Some((major, minor, patch))
}

fn claude_supports_auto_mode(claude_path: &Path) -> bool {
    // Use spawn() + manual read with a size cap rather than output() which buffers
    // all stdout with no limit — a malicious binary streaming gigabytes causes OOM.
    // The version string is at most a few dozen bytes; 4 KiB is more than enough.
    const MAX_VERSION_BYTES: usize = 4096;
    let child = match Command::new(claude_path)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("could not probe claude --version: {e}; falling back to bypassPermissions");
            return false;
        }
    };
    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            warn!("could not read claude --version output: {e}; falling back to bypassPermissions");
            return false;
        }
    };
    // Truncate to limit: if the output exceeds the cap the binary is suspicious anyway.
    let raw = if output.stdout.len() > MAX_VERSION_BYTES {
        &output.stdout[..MAX_VERSION_BYTES]
    } else {
        &output.stdout
    };
    let stdout = String::from_utf8_lossy(raw);
    match parse_claude_version(&stdout) {
        Some(v) => v >= AUTO_MODE_MIN_VERSION,
        None => {
            warn!(
                "could not parse claude --version output: {stdout:?}; falling back to bypassPermissions"
            );
            false
        }
    }
}

/// Select the permission flags to pass to Claude Code.
///
/// - Auto mode (`--permission-mode auto`) is preferred: a server-side classifier reviews
///   each action before it runs, rather than blindly executing like bypassPermissions.
///   `--allow-dangerously-skip-permissions` is added so the user can Shift+Tab to bypass
///   if their plan doesn't support auto (Pro, Bedrock, Vertex, Foundry).
/// - If `--no-auto-mode` is set, or claude is older than v2.1.83, we fall back to
///   `--dangerously-skip-permissions` (the original behavior).
pub fn permission_args(claude_path: &Path, no_auto_mode: bool) -> Vec<String> {
    if no_auto_mode {
        info!("--no-auto-mode set; using --dangerously-skip-permissions");
        return vec!["--dangerously-skip-permissions".to_string()];
    }
    if claude_supports_auto_mode(claude_path) {
        info!("using --permission-mode auto with bypassPermissions fallback");
        vec![
            "--permission-mode".to_string(),
            "auto".to_string(),
            "--allow-dangerously-skip-permissions".to_string(),
        ]
    } else {
        info!("claude version below 2.1.83; using --dangerously-skip-permissions");
        vec!["--dangerously-skip-permissions".to_string()]
    }
}

unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

/// Sanitize a path for safe interpolation into an SBPL profile string.
/// Rejects paths containing characters that could break out of SBPL string literals.
fn sanitize_sbpl_path(path: &Path) -> Result<String> {
    let s = path.to_string_lossy().into_owned();
    // SBPL uses "..." string literals. A `"` in the path would terminate the literal
    // and allow injection of arbitrary sandbox rules. Reject any path containing
    // characters that are meaningful in SBPL syntax.
    // Reject characters that could break out of an SBPL string literal or
    // corrupt the profile: `"` terminates the literal, `\` is the escape
    // character, and control characters (including \n, \r) may cause
    // unpredictable parser behaviour or allow rule injection.
    // As defense-in-depth, also reject `;` (SBPL statement terminator) and `#`
    // (SBPL comment introducer): these are rarely present in filesystem paths and
    // are meaningful SBPL metacharacters outside string literals (finding: sandbox.rs:107).
    if s.contains('"')
        || s.contains('\\')
        || s.contains(';')
        || s.contains('#')
        || s.chars().any(|c| c.is_control())
    {
        anyhow::bail!(
            "path contains characters unsafe for sandbox profile: {}",
            path.display()
        );
    }
    Ok(s)
}

/// Generate the SBPL (Seatbelt Profile Language) sandbox profile.
pub fn generate_profile(
    cwd: &Path,
    home: &Path,
    allow_paths: &[PathBuf],
    allow_network: bool,
    ssh_agent_dir: Option<&Path>,
    op_group_containers: &[PathBuf],
) -> Result<String> {
    let cwd_str = sanitize_sbpl_path(cwd)?;
    let home_str = sanitize_sbpl_path(home)?;

    let mut extra_write_rules = String::new();
    let mut extra_read_rules = String::new();
    for path in allow_paths {
        // Canonicalize to resolve symlinks before interpolating into the SBPL profile.
        // A symlink like /tmp/link -> ~/Library would otherwise bypass the ~/Library deny rule.
        let canonical = std::fs::canonicalize(path).with_context(|| {
            format!(
                "--allow-path '{}' could not be canonicalized (does it exist?)",
                path.display()
            )
        })?;
        let safe = sanitize_sbpl_path(&canonical)?;
        extra_write_rules.push_str(&format!("    (subpath \"{safe}\")\n"));
        // Also grant reads: paths under a denied tree (e.g. ~/Library) would be
        // write-only and unusable otherwise — most tools must read what they write.
        extra_read_rules.push_str(&format!("    (subpath \"{safe}\")\n"));
    }

    let ssh_agent_rule = if let Some(dir) = ssh_agent_dir {
        let safe = sanitize_sbpl_path(dir)?;
        format!("    (subpath \"{safe}\")\n")
    } else {
        String::new()
    };

    let mut op_group_container_rules = String::new();
    let mut op_group_container_write_rules = String::new();
    for dir in op_group_containers {
        let safe = sanitize_sbpl_path(dir)?;
        op_group_container_rules.push_str(&format!("    (subpath \"{safe}\")\n"));
        op_group_container_write_rules.push_str(&format!("    (subpath \"{safe}\")\n"));
    }

    let network_rules = if allow_network {
        "  (allow network*)".to_string()
    } else {
        r#"  ;; Only allow localhost connections (forces traffic through proxy)
  (allow network-outbound
    (remote ip "localhost:*"))
  (allow network-inbound
    (local ip "localhost:*"))
  (allow network-bind
    (local ip "localhost:*"))
  ;; Allow outbound unix domain socket connections.
  ;; Required for mDNSResponder (/var/run/mDNSResponder), the 1Password SSH agent
  ;; socket, and XPC services that back Mach ports.
  ;; Unix-domain sockets: allow outbound connect plus bind/accept. Binding and serving a
  ;; unix socket is ordinary developer work, and the Claude Code multi-session IPC mesh
  ;; needs it specifically — each session advertises as a listener at
  ;; /tmp/cc-socks/<pid>.sock, so without bind/accept a sandboxed session is invisible to
  ;; peers (no discovery, no SendMessage). An earlier profile denied bind/accept as a
  ;; "covert exfiltration channel," but that closed nothing: loopback-TCP bind+accept and
  ;; outbound unix connect to any socket are already allowed and are equivalent channels.
  ;; Accepted risk (see CLAUDE.md design note): outbound reaches a container-runtime daemon
  ;; socket (Docker/colima/OrbStack/podman) if present, i.e. host escape. For a developer
  ;; tool run by the developer, container access is in scope, so the allow stands.
  (allow network-outbound (remote unix-socket))
  (allow network-bind (local unix-socket))
  (allow network-inbound (local unix-socket))"#
            .to_string()
    };

    Ok(format!(
        r#"(version 1)
(deny default)

;; ── Process ──────────────────────────────────────────────────────────────
;; Enumerate process-exec ops explicitly; process-exec-interpreter is required
;; for hashbang scripts (e.g. npm lifecycle hooks invoking #!/usr/bin/env node).
(allow process-exec)
(allow process-exec-interpreter)
(allow process-fork)
(allow process-info*)
(allow process-codesigning*)
;; allow signaling any user-owned process (needed for pkill to kill running app builds)
(allow signal)

;; ── File reads: allow most, deny sensitive system trees ──────────────────
;; Accepted risk (see CLAUDE.md design note): this leaves credential files under $HOME
;; (~/.aws, ~/.ssh, ~/.netrc, ~/.gnupg, …) readable and thus exfiltratable via any
;; non-malware host — the proxy filters malware/adult domains, it is not a DLP. Broad read
;; access is the point of a developer tool, and the exfil path exists through many channels
;; regardless, so the broad allow stands rather than denying credential directories.
(allow file-read*)

;; Deny sensitive system locations
(deny file-read*
    (subpath "{home_str}/Library")
    (subpath "/Library")
    (subpath "/System"))

;; Carve-outs: system frameworks, developer tools, and ~/Library subtrees.
;; literal "~/Library": codesign (via AMFI) checks file-read-data on ancestor
;; directories; ~/Library itself must be readable or codesign refuses to sign
;; any ~/Library/* file. `literal` matches only the exact path, not its contents.
(allow file-read*
    (literal "{home_str}/Library")
    ;; op CLI scans ~/Library/Group Containers to discover the 1Password socket path.
    ;; The directory entry itself must be readable (literal, not subpath) or op fails
    ;; at client init before it can find any containers.
    (literal "{home_str}/Library/Group Containers")
    (subpath "/System/Library/Frameworks")
    (subpath "/System/Library/PrivateFrameworks")
    (subpath "/System/Library/dyld")
    (subpath "/System/Library/CoreServices")
    (subpath "/System/Library/Perl")
    (subpath "/System/Library/OpenSSL")
    (subpath "/System/Library/Sandbox")
    (subpath "/System/Library/AssetsV2")
    (subpath "/System/Library/Security")
    (subpath "/System/Library/Keychains")
    (subpath "/System/Library/Fonts")
    (subpath "/Library/Frameworks")
    (subpath "/Library/Developer")
    (subpath "/Library/Apple")
    (subpath "/Library/Preferences")
    (subpath "/Library/Keychains")
    (subpath "/Library/Security")
    (subpath "{home_str}/Library/Preferences")
    (subpath "{home_str}/Library/Caches")
    (subpath "{home_str}/Library/Keychains")
    (subpath "{home_str}/Library/Developer")
    (subpath "{home_str}/Library/org.swift.swiftpm")
    (subpath "{home_str}/Library/Security")
    ;; CLI dev tools that store config/data directly under ~/Library (not via
    ;; cfprefsd), so they need explicit read carve-outs under the ~/Library deny:
    ;;   - helm: data home (HELM_DATA_HOME = ~/Library/helm); its config home
    ;;     (Preferences/helm) and cache home (Caches/helm) are already covered above.
    ;;   - go: `go env`/telemetry file at ~/Library/Application Support/go/env.
    ;;   - k9s: config.yaml, clusters, aliases under ~/Library/Application Support/k9s.
    ;;   - jupyter: notebook_secret + runtime under ~/Library/Jupyter.
    ;;   - nuclei: config.yaml / reporting-config.yaml under .../Application Support/nuclei.
    ;;   - trunk: update.json under .../Application Support/trunk.
    ;;   - ollama: models + config under .../Application Support/Ollama.
    (subpath "{home_str}/Library/helm")
    (subpath "{home_str}/Library/Application Support/go")
    (subpath "{home_str}/Library/Application Support/k9s")
    (subpath "{home_str}/Library/Application Support/nuclei")
    (subpath "{home_str}/Library/Application Support/trunk")
    (subpath "{home_str}/Library/Application Support/Ollama")
    (subpath "{home_str}/Library/Jupyter")
    ;; 1Password group containers: op CLI reads vault data and settings from here
    ;; (~/.config/op is already allowed by the broad file-read* rule above)
{op_group_container_rules}{ssh_agent_rule}    ;; user-supplied --allow-path entries (read; matching writes are granted below)
{extra_read_rules})

;; On macOS 11+, /bin, /usr, and /sbin are firmlinks into /System/Volumes/Root.
;; The kernel resolves firmlinks before evaluating sandbox subpath rules, so the
;; (deny file-read* (subpath "/System")) rule above blocks /bin/cat, /usr/bin/grep,
;; etc. Re-allow these standard Unix paths explicitly (last-match-wins in SBPL).
(allow file-read* process-exec
    (subpath "/bin")
    (subpath "/usr/bin")
    (subpath "/usr/lib")
    (subpath "/usr/libexec")
    (subpath "/usr/share")
    (subpath "/sbin")
    (subpath "/usr/sbin")
    ;; /System/Cryptexes/App/usr/bin ships in the default macOS PATH *before*
    ;; /usr/bin:/bin. A bare-name exec (e.g. npm's `spawn("sh", ["-c", script])`)
    ;; makes posix_spawnp walk PATH in order; without this carve-out the kernel
    ;; denies the /System read and posix_spawnp ABORTS the search with EPERM
    ;; instead of falling through to /bin/sh — so `npm run <script>` dies with
    ;; EPERM/spawn -> exit -1 -> 255. Allowing read turns that into a clean
    ;; ENOENT skip. (Direct/absolute-path execs were never affected.)
    (subpath "/System/Cryptexes")
    ;; Homebrew: /opt/homebrew on Apple Silicon, /usr/local on Intel
    (subpath "/opt/homebrew")
    (subpath "/usr/local"))

;; ── File writes (includes file-clone and file-link) ────────────────────────
;; file-clone (clonefile APFS CoW, used by xcodebuild builtin-copy) and
;; file-link (hard links) share the same path policy as file-write*. All three
;; ops are listed together so the allow/deny/carve-out structure only exists once.
;;
;; /private/tmp: temp files (symlink /tmp -> /private/tmp; kernel resolves before
;;   SBPL so only the canonical path is needed).
;; /private/var/folders: per-user temp tree ($TMPDIR). Narrowed from /private/var to avoid
;;   granting write access to /private/var/db, /private/var/log, etc.
;; /private/var/tmp: secondary temp directory used by xcodebuild for test session
;;   logarchives (written to /var/tmp which resolves to /private/var/tmp).
;;
;; Accepted risk (see CLAUDE.md design note): the $HOME subpath write leaves shell
;; startup and tool config files writable (~/.zshrc, ~/.bashrc, ~/.gitconfig,
;; ~/.ssh/authorized_keys, ~/.config/fish/config.fish, …), which run unsandboxed on the
;; next shell/git/ssh invocation — a persistence escape. A write-wide $HOME is load-bearing
;; for a developer tool (editors, LSP plugins, and CLI tools write throughout $HOME), so the
;; broad allow stands rather than denying individual rc/config files.
(allow file-write* file-clone file-link
    (subpath "{cwd_str}")
    (subpath "{home_str}")
    (subpath "/private/tmp")
    (subpath "/private/var/folders")
    (subpath "/private/var/tmp")
    ;; Homebrew prefixes: user-owned, required for `brew install/upgrade/uninstall`.
    ;; /opt/homebrew = Apple Silicon; /usr/local = Intel.
    (subpath "/opt/homebrew")
    (subpath "/usr/local")
    ;; Embedded/hardware dev: USB/BT serial endpoints (esptool, avrdude, probe-rs,
    ;; Arduino, pyserial) and mounted UF2 bootloader volumes — RP2040/micro:bit/
    ;; CircuitPython flash by copying firmware onto the mount under /Volumes.
    (regex #"^/dev/(cu|tty)\.")
    (subpath "/Volumes"))
;; Block writes/clones/links into the sensitive ~/Library subtree.
(deny file-write* file-clone file-link
    (subpath "{home_str}/Library"))
;; Re-allow specific ~/Library subtrees.
;; - literal "~/Library": the directory ENTRY itself (not its contents).
;;   codesign (via AMFI) calls sandbox_check() on every ancestor before signing;
;;   if ~/Library itself is denied for file-write-data, codesign refuses to sign
;;   any ~/Library/* file. `literal` matches only the exact path.
;; - Caches: build tools (Go, npm, pip, Homebrew, Xcode).
;; - Keychains: OAuth token storage for Claude Code login.
;; - Developer: xcodebuild DerivedData, CoreSimulator, Xcode archives.
;; - org.swift.swiftpm: Swift Package Manager package cache.
(allow file-write* file-clone file-link
    (literal "{home_str}/Library")
    (subpath "{home_str}/Library/Caches")
    (subpath "{home_str}/Library/Keychains")
    (subpath "{home_str}/Library/Developer")
    (subpath "{home_str}/Library/org.swift.swiftpm")
    ;; CLI dev tools that write config/data directly under ~/Library (not via
    ;; cfprefsd). Scoped to each tool's own subdir — the broad Preferences/Library
    ;; denies still block writes to every other app's data:
    ;;   - helm: repositories.yaml / repositories.lock / registry/config.json under
    ;;     Preferences/helm, and plugins under ~/Library/helm.
    ;;   - go: `go env -w` persists to ~/Library/Application Support/go/env + telemetry.
    ;;   - k9s: writes config and logs under ~/Library/Application Support/k9s.
    ;;   - jupyter: writes runtime files under ~/Library/Jupyter.
    ;;   - nuclei: writes scan config under ~/Library/Application Support/nuclei.
    ;;   - trunk: writes update.json under ~/Library/Application Support/trunk.
    ;;   - ollama: writes pulled models + config under ~/Library/Application Support/Ollama.
    (subpath "{home_str}/Library/Preferences/helm")
    (subpath "{home_str}/Library/helm")
    (subpath "{home_str}/Library/Application Support/go")
    (subpath "{home_str}/Library/Application Support/k9s")
    (subpath "{home_str}/Library/Application Support/nuclei")
    (subpath "{home_str}/Library/Application Support/trunk")
    (subpath "{home_str}/Library/Application Support/Ollama")
    (subpath "{home_str}/Library/Jupyter")
    ;; 1Password group containers: op CLI needs write access for SQLite WAL/SHM
    ;; coordination files (required even for read-only database access) and for
    ;; storing delegated session state when using Desktop App Integration.
{op_group_container_write_rules}    ;; user-supplied --allow-path entries: placed after the ~/Library deny so paths
    ;; under ~/Library (e.g. an app's data dir) are actually writable, not re-denied.
{extra_write_rules})

;; ── Network ──────────────────────────────────────────────────────────────
{network_rules}

;; ── Mach / XPC IPC ──────────────────────────────────────────────────────
;; Explicit allowlist instead of bare (allow mach-lookup). Eliminates ~70
;; irrelevant GUI, media, Bluetooth, Siri, iCloud, and phone services from
;; the App Store baseline, removing them as potential pivot points for
;; mach IPC sandbox escapes (CVE-2018-4280, CVE-2025-31258, et al.).
;;
;; Sources: application.sb baseline, appsandbox-common.sb, com.apple.mtlcompilerservice.sb,
;; swift-package embedded profile, IconServices framework.sb, and empirical requirements
;; for Claude Code (Bun runtime) + xcodebuild/codesign/simulator workflows.
;;
;; If a new tool needs a service not listed here, the symptom is a silent hang
;; or EPERM from a framework call. Add the service and document why.
(allow mach-lookup
    ;; ── Core OS ─────────────────────────────────────────────────────────
    ;; Preferences (NSUserDefaults, CFPreferences — used by virtually everything)
    (global-name "com.apple.cfprefsd.agent")
    (global-name "com.apple.cfprefsd.daemon")
    ;; Distributed notifications (NSDistributedNotificationCenter, framework delivery)
    (global-name "com.apple.distributed_notifications@Uv3")
    (global-name "com.apple.distributed_notifications@1v3")
    (global-name "com.apple.system.notification_center")
    ;; System logging (os_log, NSLog, used by all Apple frameworks)
    (global-name "com.apple.logd")
    (global-name "com.apple.logd.admin")
    (global-name "com.apple.logd.events")
    ;; File system events (used by build tools, LSP watchers, editors)
    (global-name "com.apple.FSEvents")
    ;; File coordination (NSFileCoordinator — used by Xcode build system)
    (global-name "com.apple.FileCoordination")
    ;; Disk arbitration (volume mount/unmount events)
    (global-name "com.apple.DiskArbitration.diskarbitrationd")
    ;; Spotlight metadata (MDItem APIs used by some build tools)
    (global-name "com.apple.metadata.mds")
    ;; Process lifecycle assertions (used by xcodebuild to prevent sleep during builds)
    (global-name "com.apple.runningboard")
    ;; Hang reporter (used by xcodebuild for build diagnostics)
    (global-name "com.apple.spindump")
    ;; ── Security / keychain ─────────────────────────────────────────────
    ;; SecurityServer: keychain API (SecItemAdd/CopyMatching), authorization,
    ;;   code signing. Required for Claude Code OAuth token storage and codesign.
    (global-name "com.apple.SecurityServer")
    (global-name "com.apple.securityd.xpc")
    ;; OCSP certificate validation (TLS cert revocation checks)
    (global-name "com.apple.ocspd")
    ;; Certificate trust evaluation (TLS, code signing trust chains)
    (global-name "com.apple.TrustEvaluationAgent")
    (global-name "com.apple.trustd.agent")
    (global-name "com.apple.security.pboxd")
    ;; Gatekeeper / notarization exec policy (checked by SWBBuildService during codesign)
    (global-name "com.apple.security.syspolicy.exec")
    ;; GSS/Kerberos (used by git with GSSAPI and some corporate auth schemes)
    (global-name "com.apple.GSSCred")
    (global-name "com.apple.KerberosHelper.LKDCHelper")
    (global-name "org.h5l.kcm")
    ;; TCC (privacy permission checks: file access, network, etc.)
    (global-name "com.apple.tccd")
    (global-name "com.apple.tccd.system")
    ;; ── Directory services ───────────────────────────────────────────────
    ;; User/group name lookups: getpwuid(), NSUserName(), NSHomeDirectory(), group membership
    (global-name "com.apple.system.opendirectoryd.api")
    (global-name "com.apple.system.opendirectoryd.libinfo")
    (global-name "com.apple.system.opendirectoryd.membership")
    (global-name "com.apple.system.DirectoryService.membership_v1")
    ;; BSD per-user temp directory helper (creates/resolves $TMPDIR paths under /var/folders)
    (global-name "com.apple.bsd.dirhelper")
    ;; ── Launch Services / CoreServices ───────────────────────────────────
    ;; Used by codesign, xcodebuild, and many Apple frameworks internally
    (global-name "com.apple.CoreServices.coreservicesd")
    (global-name "com.apple.coreservices.launchservicesd")
    (global-name "com.apple.coreservices.launcherror-handler")
    (global-name "com.apple.coreservices.quarantine-resolver")
    (global-name "com.apple.coreservices.appleevents")
    ;; Launch Services DB (required by codesign and xcodebuild path resolution)
    (global-name "com.apple.lsd.mapdb")
    (global-name "com.apple.lookupd")
    (global-name "com.apple.logind")
    (global-name "com.apple.xpc.loginitemregisterd")
    (global-name "com.apple.xpc.smd")
    ;; ── Network config ───────────────────────────────────────────────────
    ;; Network interface/routing info (used by curl, git, npm, etc.)
    (global-name "com.apple.SystemConfiguration.configd")
    (global-name "com.apple.SystemConfiguration.DNSConfiguration")
    (global-name "com.apple.SystemConfiguration.NetworkInformation")
    (global-name "com.apple.SystemConfiguration.helper")
    ;; Network extension (used by VPN/proxy clients and system network stack)
    (global-name "com.apple.nehelper")
    (global-name "com.apple.nesessionmanager")
    ;; ── Fonts ────────────────────────────────────────────────────────────
    ;; Terminal rendering and xcodebuild asset processing
    (global-name "com.apple.fonts")
    (global-name "com.apple.FontObjectsServer")
    (global-name "com.apple.FontRegistry.FontRegistryUIAgent")
    ;; ── Developer tools ──────────────────────────────────────────────────
    ;; Platform SDK asset downloads (required by swift-package and xcodebuild)
    (global-name "com.apple.mobileassetd.v2")
    ;; Icon services (used by xcodebuild when processing asset catalogs)
    (global-name "com.apple.iconservices")
    (global-name "com.apple.iconservices.store")
    ;; CoreSimulator: simulator lifecycle, process launch, and runtime disk images
    (global-name "com.apple.containermanagerd")
    (global-name "com.apple.CoreSimulator.simdiskimaged")
    (global-name "com.apple.CoreSimulator.CoreSimulatorService")
    (global-name "com.apple.CoreSimulator.SimLaunchHost-arm64")
    ;; CoreDevice: Xcode 15+ physical device connectivity (deploy/debug on device)
    (global-name "com.apple.CoreDevice.CoreDeviceService")
    ;; XCTest runner (required for xcodebuild test on simulator and device)
    (global-name "com.apple.testmanagerd")
    (global-name "com.apple.testmanagerd.control")
    ;; Power management activity assertions (xcodebuild holds a build activity assertion)
    (global-name "com.apple.PowerManagement.control")
    ;; Time Machine exclusion registration (xcodebuild registers DerivedData as TM-excluded)
    (global-name "com.apple.backupd.sandbox.xpc")
    ;; GPU/Metal compiler service (used by xcodebuild for Metal shader compilation)
    (global-name "com.apple.cvmsServ")
    ;; PluginKit (Xcode extensions and build tool plugins)
    (global-name "com.apple.pluginkit.pkd")
    ;; System monitor daemon (used by pkill/pgrep for process enumeration by name)
    (global-name "com.apple.sysmond")
    ;; ── Diagnostics / analytics ──────────────────────────────────────────
    ;; Required by many Apple frameworks and tools (crashes, metrics, build analytics)
    (global-name "com.apple.analyticsd")
    (global-name "com.apple.diagnosticd")
    (global-name "com.apple.rtcreportingd")
    (global-name "com.apple.powerlog.plxpclogger.xpc")
    ;; ── Clipboard ────────────────────────────────────────────────────────
    ;; Pasteboard server (pboard daemon). NSPasteboard / pbcopy / pbpaste all
    ;; mach-lookup this; without it Claude's copy-on-select and pbcopy fail
    ;; silently (exit 1, no clipboard write).
    (global-name "com.apple.pasteboard.1")
    ;; ── Input method ─────────────────────────────────────────────────────
    ;; Terminal keyboard input (input method selection, IME services)
    (global-name "com.apple.inputmethodkit.getxpcendpoint")
    (global-name "com.apple.inputmethodkit.launchagent")
    (global-name "com.apple.inputmethodkit.launcher")
    ;; ── 1Password CLI (op) ───────────────────────────────────────────────
    ;; Required for `op` to talk to the 1Password Desktop helper process.
    ;; com.apple.security.agent: Security Agent (authorization dialogs, Touch ID prompts)
    ;; com.apple.secd: security event daemon required by Security.framework credential flows
    (global-name "com.1password.1passwordHelper")
    ;; XPC message channel from op CLI to 1Password Desktop app (app integration)
    (global-name "com.1password.desktop.sendMessage")
    ;; Native messaging bridge: op CLI connects via 2BUA8C4S2C.com.1password.browser-helper
    ;; to initiate Desktop App Integration (session delegation). Without this, sandbox_check
    ;; blocks the mach-lookup and op fails with "connecting to desktop app".
    (global-name "2BUA8C4S2C.com.1password.browser-helper")
    (global-name "com.agilebits.onepassword7-helper")
    (global-name "com.apple.security.agent")
    (global-name "com.apple.secd"))
;; Restrict mach-register to per-session (local) names only.
;; Allowing global-name registration would let Claude squat on bootstrap service names,
;; enabling interception of same-session Mach lookups (service-name squatting).
(allow mach-register (local-name-regex #".*"))
(allow mach-task-name)
;; mach-per-user-lookup intentionally omitted: the explicit global-name allowlist above
;; is sufficient; bare per-user-lookup grants access to third-party security tool endpoints
;; beyond the enumerated allowlist.

;; ── PTY (needed for interactive terminal) ────────────────────────────────
(allow pseudo-tty)
(allow file-read* file-write*
    (literal "/dev/ptmx")
    (literal "/dev/tty")
    (regex #"/dev/ttys[0-9]+"))
(allow file-ioctl)

;; ── Misc ─────────────────────────────────────────────────────────────────
(allow sysctl-read)
;; IOKit: restrict to property reads only.
;; iokit-open (included in iokit*) grants connections to kernel driver user-clients
;; and has been the entry point for historical kernel privilege-escalation CVEs.
;; GPU/Metal queries (Bun, xcodebuild) need only iokit-get-properties.
(allow iokit-get-properties)
;; IPC: POSIX and SysV shared memory/semaphores, required by Bun's worker threads,
;; xcodebuild's parallel build coordination, and Swift runtime inter-process data structures.
;; SysV message queues (ipc-sysv-msg) are excluded — not needed and provide a covert channel.
(allow ipc-posix-shm*)
(allow ipc-sysv-shm)
(allow ipc-sysv-sem)
;; User preferences: split read/write to document intent.
;; Ideally write access would be restricted to specific preference domains, but enumerating
;; all domains used by Claude, npm, git, xcodebuild, etc. is impractical.
(allow user-preference-read)
(allow user-preference-write)
;; system-socket intentionally omitted: grants raw/packet socket creation (AF_RAW, PF_NDRV).
;; Claude Code has no legitimate need for raw sockets; all traffic flows through the proxy.
;;
;; darwin-notification-post intentionally omitted: posting to arbitrary CFNotificationCenter
;; names provides a low-bandwidth covert exfiltration channel to pre-staged listeners.
;; lsopen: required for `open MyApp.app` (dev workflow: build → kill → install → open)
;; and Claude Code's OAuth browser launch. Residual risk: prompt injection could open a
;; browser to an attacker URL; mitigated by DNS proxy blocking malicious domains.
;; Accepted risk (see CLAUDE.md design note): an app launched via lsopen runs OUTSIDE the
;; sandbox, so opening a prompt-injected `.command`/app written to $HOME can read the
;; ~/Library data the profile denies — the same escape-to-unsandboxed-execution class as
;; writable $HOME. Accepted: `open` is core dev-tool/OAuth functionality, so the allow stands.
(allow lsopen)
;; Note: /bin/ps and /usr/bin/top are setuid-root binaries — the macOS sandbox blocks
;; setuid execution unconditionally regardless of SBPL rules. process-info* (declared
;; above in the Process section) still benefits non-setuid tools and Node.js APIs
;; that call proc_pidinfo() directly (e.g. process.cpuUsage(), os.loadavg()).

;; ── Device and FD operations ─────────────────────────────────────────────
(allow file-read* file-write*
    (literal "/dev/null")
    (literal "/dev/zero")
    (literal "/dev/random")
    (literal "/dev/urandom")
    (literal "/dev/dtracehelper"))
"#,
    ))
}

/// Create `/tmp/claude.<uid>` as TMPDIR with mode 0700 and verify ownership.
///
/// A shared `/tmp/claude` is a classic TOCTOU footgun: on a multi-user host,
/// another user could pre-create it as a symlink and redirect our temp writes.
/// By tying the directory to the current UID and refusing to proceed if the
/// existing entry is a symlink or owned by a different user, we eliminate that.
fn ensure_user_tmpdir() -> Result<PathBuf> {
    let uid = nix::unistd::Uid::effective().as_raw();
    let path = PathBuf::from(format!("/tmp/claude.{uid}"));
    prepare_tmpdir(&path, uid)?;
    Ok(path)
}

/// Inner half of `ensure_user_tmpdir` that takes explicit inputs so it can be unit-tested.
fn prepare_tmpdir(path: &Path, expected_uid: u32) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing to use symlinked TMPDIR at {}", path.display());
            }
            if !meta.is_dir() {
                anyhow::bail!("{} exists and is not a directory", path.display());
            }
            if meta.uid() != expected_uid {
                anyhow::bail!(
                    "{} is owned by uid {} (expected {})",
                    path.display(),
                    meta.uid(),
                    expected_uid
                );
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o700 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("failed to chmod 0700 on {}", path.display()))?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .with_context(|| format!("failed to create {}", path.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    }
    Ok(())
}

/// Scan ~/Library/Group Containers/ once for all 1Password-related directories.
/// Returns (ssh_agent_dir, group_container_paths) where ssh_agent_dir is the
/// directory containing agent.sock (for SSH_AUTH_SOCK) if present.
fn find_1password_dirs(home: &Path) -> (Option<PathBuf>, Vec<PathBuf>) {
    use std::os::unix::fs::FileTypeExt; // brings `is_socket()` into scope
    let group_containers = home.join("Library/Group Containers");
    let Ok(entries) = std::fs::read_dir(&group_containers) else {
        return (None, vec![]);
    };
    let mut agent_dir = None;
    let mut containers = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        // Use suffix matching to prevent a pre-created directory like
        // `evil.1password.exfil` from triggering a write carve-out.
        // Legitimate 1Password Group Container names end with `.1password`,
        // `.agilebits`, or `.onepassword` (bundle ID suffix pattern TEAMID.com.NAME).
        // Also require at least 2 dots to enforce the TEAMID.com.NAME structure:
        // a prompt-injected `mkdir evil.1password` yields only 1 dot and is rejected,
        // while `2BUA8C4S2C.com.1password` (2 dots) passes (finding: sandbox.rs:635).
        let dot_count = name.matches('.').count();
        if dot_count >= 2
            && (name.ends_with(".1password")
                || name.ends_with(".agilebits")
                || name.ends_with(".onepassword"))
        {
            let path = entry.path();
            // Canonicalize so the SBPL rule names the real target and dangling symlinks
            // are dropped (the Err arm below). This does NOT stop a planted
            // `evil.1password -> /sensitive` symlink from exposing its target: SBPL
            // resolves symlinks before matching, so the grant lands on /sensitive either
            // way. That is gated instead by the name check above and by the fact that
            // planting anything in ~/Library/Group Containers already needs the user's own
            // out-of-sandbox privileges — this code runs before the sandbox is applied.
            let canonical = match std::fs::canonicalize(&path) {
                Ok(c) => c,
                Err(_) => continue, // skip unresolvable paths
            };
            if agent_dir.is_none() {
                let sock = canonical.join("t/agent.sock");
                // Use symlink_metadata (lstat) to avoid following a symlink at the socket path.
                // sock.exists() follows symlinks — a symlink at agent.sock would cause the
                // symlinked directory to be added as a sandbox write carve-out.
                if let Ok(meta) = std::fs::symlink_metadata(&sock)
                    && (meta.file_type().is_socket() || meta.is_file())
                {
                    agent_dir = sock.parent().map(|p| p.to_path_buf());
                }
            }
            containers.push(canonical);
        }
    }
    (agent_dir, containers)
}

/// Spawn the claude process with sandbox applied via pre_exec.
#[allow(clippy::too_many_arguments)]
pub fn spawn_claude(
    claude_path: &Path,
    cwd: &Path,
    home: &Path,
    claude_args: &[String],
    allow_paths: &[PathBuf],
    allow_network: bool,
    no_auto_mode: bool,
    ports: &ProxyPorts,
) -> Result<std::process::Child> {
    let (ssh_agent_dir, op_group_containers) = find_1password_dirs(home);
    let profile = generate_profile(
        cwd,
        home,
        allow_paths,
        allow_network,
        ssh_agent_dir.as_deref(),
        &op_group_containers,
    )?;
    // Log a summary, not the full profile. A debug-level dump of the profile
    // would write HOME paths, detected 1Password container names, and any
    // `--allow-path` arguments to ~/.claude/ziplock.log. Mode 0600 limits
    // exposure, but there's no reason to persist that footprint for users who
    // enable verbose mode.
    debug!(
        allow_paths = allow_paths.len(),
        allow_network,
        ssh_agent_present = ssh_agent_dir.is_some(),
        op_containers = op_group_containers.len(),
        profile_bytes = profile.len(),
        "SBPL profile generated"
    );

    let mut cmd = Command::new(claude_path);
    cmd.args(permission_args(claude_path, no_auto_mode));
    cmd.args(claude_args);
    cmd.current_dir(cwd);

    // Claude Code refuses to launch if CLAUDECODE is set (nested-session guard).
    // Strip it so ziplock can be run from a Claude Code terminal during development.
    cmd.env_remove("CLAUDECODE");

    // Set SSH_AUTH_SOCK to 1Password agent if found
    if let Some(ref dir) = ssh_agent_dir {
        cmd.env("SSH_AUTH_SOCK", dir.join("agent.sock"));
        debug!("SSH_AUTH_SOCK -> {}", dir.join("agent.sock").display());
    }

    // Set proxy env vars
    if !allow_network {
        let socks_url = format!("socks5h://127.0.0.1:{}", ports.socks5);
        let http_url = format!("http://127.0.0.1:{}", ports.http);

        cmd.env("ALL_PROXY", &socks_url);
        cmd.env("all_proxy", &socks_url);
        cmd.env("HTTP_PROXY", &http_url);
        cmd.env("http_proxy", &http_url);
        cmd.env("HTTPS_PROXY", &http_url);
        cmd.env("https_proxy", &http_url);
        cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
        cmd.env("no_proxy", "localhost,127.0.0.1,::1");
        // SAFETY: socks_port is typed u16 — it cannot contain shell metacharacters.
        // GIT_SSH_COMMAND is evaluated by the shell (sh -c), so any string-typed
        // source for the port would be a direct shell-injection surface.
        // If this port source is ever changed from u16, it MUST be shell-escaped first.
        let socks_port: u16 = ports.socks5;
        cmd.env(
            "GIT_SSH_COMMAND",
            format!("ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:{socks_port} %h %p'"),
        );
    }

    // Ensure standard macOS paths are in PATH so subprocesses (shells spawned by Claude)
    // can find tools like /usr/bin/head, /bin/mkdir, etc. Subprocess shells started
    // non-interactively don't source /etc/profile, so they may inherit a stripped PATH.
    let standard_paths = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin";
    let current_path = std::env::var("PATH").unwrap_or_default();
    let new_path = if current_path.is_empty() {
        standard_paths.to_string()
    } else {
        // Append standard paths not already present
        let mut parts: Vec<&str> = current_path.split(':').collect();
        for p in standard_paths.split(':') {
            if !parts.contains(&p) {
                parts.push(p);
            }
        }
        parts.join(":")
    };
    cmd.env("PATH", new_path);

    // SPM uses sandbox-exec to sandbox swiftc when compiling Package.swift manifests,
    // and also wraps certain build steps. sandbox-exec calls sandbox_apply() which is
    // blocked inside ziplock's SBPL profile (no valid SBPL op name allows it selectively).
    // Disable SPM's own sandboxing — ziplock's sandbox already constrains the process tree.
    //
    // XBS_DISABLE_SANDBOXED_BUILDS=1 — disables build-phase sandbox-exec (xcodebuild).
    // SWIFTPM_SANDBOX=0 — disables sandboxing in open-source SPM toolchains.
    //
    // For Xcode-managed SPM manifest evaluation, pass the argument-domain NSUserDefaults
    // override on the xcodebuild command line: `-IDEPackageSupportDisableManifestSandbox=YES`.
    // This scope is per-invocation only; do NOT recommend `defaults write com.apple.dt.Xcode ...`
    // — that persists in ~/Library/Preferences and weakens the user's regular Xcode sessions
    // outside of ziplock.
    cmd.env("XBS_DISABLE_SANDBOXED_BUILDS", "1");
    cmd.env("SWIFTPM_SANDBOX", "0");

    // Preserve the inherited TMPDIR when present. macOS login/terminal sessions
    // set TMPDIR to the per-user /var/folders/.../T dir (mode 0700, OS-managed,
    // not symlink-attackable, and covered by the /private/var/folders carve-out).
    // Keeping it means the sandboxed Claude's temp state lands where the rest of the
    // user's tooling expects it, rather than in a divergent per-session dir. (The
    // cross-session SendMessage mesh does not live here — those listeners are in
    // /private/tmp/cc-socks, allowed by the scoped network-bind rule in the profile.)
    // Only fall back to a verified per-uid /tmp dir when TMPDIR is unset (e.g.
    // headless/cron), avoiding the world-writable /tmp default that Node/Bun would pick.
    if std::env::var_os("TMPDIR").is_none() {
        let tmp_claude = ensure_user_tmpdir()?;
        cmd.env("TMPDIR", &tmp_claude);
    }

    // Apply sandbox in pre_exec (after fork, before exec).
    // SAFETY: pre-allocate the CString *before* fork so the pre_exec closure does not
    // call malloc() in the child of a multi-threaded Tokio process. Calling malloc()
    // after fork in the child is not async-signal-safe and will deadlock if any Tokio
    // worker thread held the allocator lock at the time of fork (finding: sandbox.rs:790).
    // The CString is moved into the closure and its pointer is valid until after exec.
    let profile_cstr =
        CString::new(profile.as_bytes()).context("sandbox profile contains a null byte")?;
    unsafe {
        cmd.pre_exec(move || {
            let mut errorbuf: *mut c_char = std::ptr::null_mut();
            let ret = sandbox_init(profile_cstr.as_ptr(), 0, &mut errorbuf);
            if ret != 0 {
                let err_msg = if !errorbuf.is_null() {
                    let msg = std::ffi::CStr::from_ptr(errorbuf)
                        .to_string_lossy()
                        .into_owned();
                    sandbox_free_error(errorbuf);
                    msg
                } else {
                    "unknown sandbox_init error".to_string()
                };
                return Err(std::io::Error::other(format!(
                    "sandbox_init failed: {err_msg}"
                )));
            }
            Ok(())
        });
    }

    let child = cmd.spawn().context("failed to spawn claude")?;
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn prepare_tmpdir_creates_dir_with_0700() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = nix::unistd::Uid::effective().as_raw();
        let base =
            std::env::temp_dir().join(format!("ziplock-test-{}-{}", std::process::id(), uid));
        let _ = std::fs::remove_dir_all(&base);
        prepare_tmpdir(&base, uid).unwrap();
        let meta = std::fs::symlink_metadata(&base).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(meta.uid(), uid);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_tmpdir_tightens_wide_perms() {
        use std::os::unix::fs::PermissionsExt;
        let uid = nix::unistd::Uid::effective().as_raw();
        let base = std::env::temp_dir().join(format!(
            "ziplock-test-tighten-{}-{}",
            std::process::id(),
            uid
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        prepare_tmpdir(&base, uid).unwrap();
        let mode = std::fs::symlink_metadata(&base)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "wide perms should be tightened to 0700");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_tmpdir_rejects_symlink() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let dir = std::env::temp_dir().join(format!(
            "ziplock-test-symlink-{}-{}",
            std::process::id(),
            uid
        ));
        let _ = std::fs::remove_file(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        std::os::unix::fs::symlink("/tmp", &dir).unwrap();
        let err = prepare_tmpdir(&dir, uid).unwrap_err().to_string();
        assert!(err.contains("symlinked"), "unexpected error: {err}");
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn prepare_tmpdir_rejects_wrong_owner() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let dir = std::env::temp_dir().join(format!(
            "ziplock-test-wrong-uid-{}-{}",
            std::process::id(),
            uid
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Claim the dir is owned by a different uid than the caller.
        let bogus = uid.wrapping_add(1);
        let err = prepare_tmpdir(&dir, bogus).unwrap_err().to_string();
        assert!(err.contains("owned by uid"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_standard_version_output() {
        assert_eq!(
            parse_claude_version("2.1.112 (Claude Code)\n"),
            Some((2, 1, 112))
        );
        assert_eq!(parse_claude_version("2.1.83"), Some((2, 1, 83)));
        assert_eq!(parse_claude_version("10.0.0 extra"), Some((10, 0, 0)));
    }

    #[test]
    fn parses_patch_with_suffix() {
        // Pre-release suffixes on the patch component should be stripped.
        assert_eq!(
            parse_claude_version("2.1.90-rc1 (Claude Code)"),
            Some((2, 1, 90))
        );
    }

    #[test]
    fn rejects_malformed_version() {
        assert_eq!(parse_claude_version(""), None);
        assert_eq!(parse_claude_version("not-a-version"), None);
        assert_eq!(parse_claude_version("2.1"), None);
        assert_eq!(parse_claude_version("2.x.1"), None);
    }

    #[test]
    fn version_comparison_against_auto_mode_min() {
        assert!((2, 1, 83) >= AUTO_MODE_MIN_VERSION);
        assert!((2, 1, 112) >= AUTO_MODE_MIN_VERSION);
        assert!((2, 2, 0) >= AUTO_MODE_MIN_VERSION);
        assert!((3, 0, 0) >= AUTO_MODE_MIN_VERSION);
        // Below the floor
        assert!((2, 1, 82) < AUTO_MODE_MIN_VERSION);
        assert!((2, 0, 999) < AUTO_MODE_MIN_VERSION);
        assert!((1, 99, 99) < AUTO_MODE_MIN_VERSION);
    }

    #[test]
    fn permission_args_respects_no_auto_mode_flag() {
        // When the user forces no-auto-mode, we don't even probe the binary —
        // a nonexistent path should still yield the legacy flag.
        let args = permission_args(Path::new("/nonexistent/claude"), true);
        assert_eq!(args, vec!["--dangerously-skip-permissions"]);
    }

    #[test]
    fn permission_args_falls_back_when_probe_fails() {
        // Nonexistent binary => version probe fails => fall back to bypassPermissions.
        let args = permission_args(Path::new("/nonexistent/claude"), false);
        assert_eq!(args, vec!["--dangerously-skip-permissions"]);
    }

    #[test]
    fn profile_contains_cwd_and_home() {
        let profile = generate_profile(
            Path::new("/Users/test/project"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(profile.contains(r#"(subpath "/Users/test/project")"#));
        // Home dir is allowed broadly (LSP plugins write throughout $HOME)
        assert!(profile.contains(r#"(subpath "/Users/test")"#));
    }

    #[test]
    fn profile_denies_sensitive_paths() {
        let profile = generate_profile(
            Path::new("/Users/test/project"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(profile.contains(r#"(subpath "/Users/test/Library")"#));
        assert!(profile.contains(r#"(subpath "/Library")"#));
        assert!(profile.contains(r#"(subpath "/System")"#));
    }

    #[test]
    fn profile_has_framework_carveouts() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(profile.contains(r#"(subpath "/System/Library/Frameworks")"#));
        assert!(profile.contains(r#"(subpath "/Library/Developer")"#));
        assert!(profile.contains(r#"(subpath "/Library/Apple")"#));
    }

    #[test]
    fn profile_allows_library_caches() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        // ~/Library/Caches must be readable (Go module cache, npm, pip, etc.)
        assert!(profile.contains(r#"(subpath "/Users/test/Library/Caches")"#));
        // The allow for Caches must appear after the deny for ~/Library (last match wins in SBPL)
        let deny_pos = profile.find(r#"(deny file-write*"#).unwrap();
        let caches_allow_pos = profile
            .rfind(r#"(subpath "/Users/test/Library/Caches")"#)
            .unwrap();
        assert!(
            caches_allow_pos > deny_pos,
            "Caches write allow must come after ~/Library write deny"
        );
    }

    #[test]
    fn profile_allows_helm_config_and_data_homes() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();

        // Data home (HELM_DATA_HOME = ~/Library/helm) must be readable: it's under
        // the ~/Library read deny, so it needs an explicit read carve-out.
        let read_deny = profile.find(r#"(deny file-read*"#).unwrap();
        let data_read = profile
            .find(r#"(subpath "/Users/test/Library/helm")"#)
            .unwrap();
        assert!(
            data_read > read_deny,
            "~/Library/helm read allow must come after the ~/Library read deny"
        );

        // Config home (HELM_CONFIG_HOME = ~/Library/Preferences/helm) and the data
        // home must be writable, after the ~/Library write deny (last match wins).
        let write_deny = profile.find(r#"(deny file-write*"#).unwrap();
        let config_write = profile
            .find(r#"(subpath "/Users/test/Library/Preferences/helm")"#)
            .unwrap();
        let data_write = profile
            .rfind(r#"(subpath "/Users/test/Library/helm")"#)
            .unwrap();
        assert!(
            config_write > write_deny && data_write > write_deny,
            "helm config/data write allows must come after the ~/Library write deny"
        );
    }

    #[test]
    fn profile_allows_cli_dev_tool_dirs_under_library() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();

        // CLI dev tools that store config/data directly under ~/Library must be
        // granted both read and write, each after its respective deny.
        let read_deny = profile.find(r#"(deny file-read*"#).unwrap();
        let write_deny = profile.find(r#"(deny file-write*"#).unwrap();
        for dir in [
            "/Users/test/Library/Application Support/go",
            "/Users/test/Library/Application Support/k9s",
            "/Users/test/Library/Application Support/nuclei",
            "/Users/test/Library/Application Support/trunk",
            "/Users/test/Library/Application Support/Ollama",
            "/Users/test/Library/Jupyter",
        ] {
            let rule = format!(r#"(subpath "{dir}")"#);
            let first = profile
                .find(&rule)
                .unwrap_or_else(|| panic!("missing carve-out for {dir}"));
            let last = profile.rfind(&rule).unwrap();
            assert!(
                first != last,
                "{dir} should have both a read and a write carve-out"
            );
            assert!(
                first > read_deny,
                "{dir} read carve-out must follow the ~/Library read deny"
            );
            assert!(
                last > write_deny,
                "{dir} write carve-out must follow the ~/Library write deny"
            );
        }
    }

    #[test]
    fn profile_localhost_only_network_by_default() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(profile.contains(r#"(remote ip "localhost:*")"#));
        assert!(!profile.contains("(allow network*)"));
        // Unix-domain sockets: connect, bind, and accept all allowed (needed for the
        // Claude Code IPC mesh; see the network-rules comment).
        assert!(profile.contains("(allow network-outbound (remote unix-socket))"));
        assert!(profile.contains("(allow network-bind (local unix-socket))"));
        assert!(profile.contains("(allow network-inbound (local unix-socket))"));
    }

    #[test]
    fn profile_allow_network_flag() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(profile.contains("(allow network*)"));
        assert!(!profile.contains(r#"(remote ip "localhost:*")"#));
    }

    #[test]
    fn profile_extra_allow_paths() {
        use std::fs;
        // Use real temp dirs so canonicalize() succeeds.
        let dir1 = std::env::temp_dir().join("ziplock_test_allow_a");
        let dir2 = std::env::temp_dir().join("ziplock_test_allow_b");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();
        let canonical1 = fs::canonicalize(&dir1).unwrap();
        let canonical2 = fs::canonicalize(&dir2).unwrap();

        let profile = generate_profile(
            Path::new("/tmp"),
            Path::new("/Users/test"),
            &[dir1, dir2],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(profile.contains(&format!(r#"(subpath "{}")"#, canonical1.display())));
        assert!(profile.contains(&format!(r#"(subpath "{}")"#, canonical2.display())));

        // --allow-path must grant BOTH read and write: a path under a denied tree
        // would be write-only and unusable otherwise. The subpath appears once in
        // the read allow block and once in the write allow block.
        let rule1 = format!(r#"(subpath "{}")"#, canonical1.display());
        let read_deny = profile.find(r#"(deny file-read*"#).unwrap();
        let write_deny = profile.find(r#"(deny file-write*"#).unwrap();
        let first = profile.find(&rule1).unwrap();
        let last = profile.rfind(&rule1).unwrap();
        assert!(
            first != last,
            "--allow-path entry should appear in both read and write allow blocks"
        );
        assert!(
            first > read_deny && first < write_deny,
            "--allow-path read carve-out must follow the read deny and precede the write block"
        );
        assert!(
            last > write_deny,
            "--allow-path write carve-out must follow the write deny"
        );
    }

    #[test]
    fn profile_rejects_path_with_quotes() {
        let result = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[PathBuf::from(
                r#"/tmp/evil")(allow network*)(subpath "/tmp"#,
            )],
            false,
            None,
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn profile_rejects_path_with_control_chars() {
        // A newline embedded in a path could inject SBPL rules after the string literal
        let result = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[PathBuf::from("/tmp/evil\n)(allow network-outbound")],
            false,
            None,
            &[],
        );
        assert!(
            result.is_err(),
            "path with embedded newline should be rejected"
        );

        let result2 = generate_profile(
            Path::new("/tmp/proj\r(allow network-outbound)"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        );
        assert!(result2.is_err(), "cwd with embedded CR should be rejected");
    }

    #[test]
    fn profile_rejects_cwd_with_quotes() {
        let result = generate_profile(
            Path::new(r#"/tmp/evil")(allow network*"#),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn profile_allows_process_info_for_monitoring_tools() {
        // process-info* permits proc_pidinfo() calls (used by ps, top, htop).
        // Note: /bin/ps and /usr/bin/top are setuid-root binaries; the macOS sandbox
        // blocks execution of setuid binaries unconditionally regardless of the SBPL
        // profile. process-info* still benefits non-setuid tools and Node.js APIs
        // that call proc_pidinfo() directly (e.g. os.loadavg(), process.cpuUsage()).
        // The correct prefix is "process-info" — "proc-info" is an unbound SBPL variable.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains("(allow process-info*)"),
            "profile must contain (allow process-info*) for ps/top/htop support"
        );
    }

    #[test]
    fn profile_allows_pasteboard() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains("(global-name \"com.apple.pasteboard.1\")"),
            "profile must allow the pasteboard service for pbcopy/copy-on-select"
        );
    }

    #[test]
    fn profile_has_file_ioctl_for_tty() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains("(allow file-ioctl"),
            "profile should allow file-ioctl for TTY devices (needed for setRawMode)"
        );
        assert!(profile.contains(r#"(literal "/dev/tty")"#));
    }

    #[test]
    fn profile_ssh_agent_carveout() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            Some(Path::new(
                "/Users/test/Library/Group Containers/2BUA8C4S2C.com.1password/t",
            )),
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(
                r#"(subpath "/Users/test/Library/Group Containers/2BUA8C4S2C.com.1password/t")"#
            ),
            "SSH agent dir should appear as a file-read carve-out"
        );
    }

    #[test]
    fn profile_op_group_container_carveout() {
        let containers = vec![
            PathBuf::from("/Users/test/Library/Group Containers/2BUA8C4S2C.com.agilebits"),
            PathBuf::from("/Users/test/Library/Group Containers/2BUA8C4S2C.com.1password"),
        ];
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &containers,
        )
        .unwrap();
        assert!(
            profile.contains(
                r#"(subpath "/Users/test/Library/Group Containers/2BUA8C4S2C.com.agilebits")"#
            ),
            "agilebits group container should appear as a file-read carve-out"
        );
        assert!(
            profile.contains(
                r#"(subpath "/Users/test/Library/Group Containers/2BUA8C4S2C.com.1password")"#
            ),
            "com.1password group container should appear as a file-read carve-out"
        );
    }

    #[test]
    fn profile_allows_standard_unix_paths_after_system_deny() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        // /bin, /usr/bin, etc. are firmlinks into /System/Volumes/Root on macOS 11+.
        // They must be explicitly re-allowed after the (deny file-read* (subpath "/System")) rule.
        let deny_system_pos = profile.find(r#"(subpath "/System")"#).unwrap();
        for path in &[
            "/bin",
            "/usr/bin",
            "/usr/lib",
            "/usr/libexec",
            "/usr/share",
            "/sbin",
            "/usr/sbin",
        ] {
            let rule = format!(r#"(subpath "{path}")"#);
            let allow_pos = profile
                .rfind(&rule)
                .unwrap_or_else(|| panic!("{rule} missing from profile"));
            assert!(
                allow_pos > deny_system_pos,
                "{rule} carve-out must appear after (deny file-read* (subpath \"/System\"))"
            );
        }
    }

    #[test]
    fn profile_allows_homebrew_exec() {
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        // npm lifecycle scripts spawn binaries from Homebrew; both paths must be
        // allowed for process-exec so node, npm, python, etc. can be spawned.
        assert!(profile.contains(r#"(subpath "/opt/homebrew")"#));
        assert!(profile.contains(r#"(subpath "/usr/local")"#));
    }

    #[test]
    fn profile_allows_system_cryptexes_for_path_search() {
        // /System/Cryptexes/App/usr/bin is in the default macOS PATH before
        // /usr/bin:/bin. A bare-name exec (npm's `spawn("sh", ...)`) makes
        // posix_spawnp walk PATH; if reading /System is denied there, the search
        // aborts with EPERM (-> `npm run` exits 255) instead of falling through
        // to /bin/sh. The carve-out must read+exec-allow it AND appear after the
        // (deny file-read* (subpath "/System")) rule (last-match-wins).
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        let rule = r#"(subpath "/System/Cryptexes")"#;
        assert!(
            profile.contains(rule),
            "profile must allow /System/Cryptexes so bare-name PATH execs (npm run) don't EPERM"
        );
        let deny_pos = profile.find(r#"(deny file-read*"#).unwrap();
        assert!(
            profile.find(rule).unwrap() > deny_pos,
            "/System/Cryptexes carve-out must follow the /System deny rule"
        );
    }

    #[test]
    fn profile_allows_homebrew_write() {
        // `brew install/upgrade/uninstall` writes into the Homebrew prefix.
        // Both prefixes must appear in the file-write* allow block (after the
        // ~/Library deny, which doesn't apply here anyway).
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        let write_block = profile
            .find("(allow file-write* file-clone file-link")
            .expect("profile must contain a file-write* allow block");
        let write_block_tail = &profile[write_block..];
        assert!(
            write_block_tail.contains(r#"(subpath "/opt/homebrew")"#),
            "file-write* block must include /opt/homebrew for brew install"
        );
        assert!(
            write_block_tail.contains(r#"(subpath "/usr/local")"#),
            "file-write* block must include /usr/local for Intel brew install"
        );
    }

    #[test]
    fn profile_allows_embedded_serial_and_volume_writes() {
        // Embedded flashing needs write access to USB/BT serial device nodes and to
        // mounted UF2 bootloader volumes; both live in the main write allowlist, before
        // the ~/Library deny (which doesn't cover /dev or /Volumes anyway).
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        let write_block = profile
            .find("(allow file-write* file-clone file-link")
            .expect("profile must contain a file-write* allow block");
        let write_block_tail = &profile[write_block..];
        assert!(
            write_block_tail.contains(r#"(regex #"^/dev/(cu|tty)\.")"#),
            "file-write* block must grant USB/BT serial devices for embedded flashing"
        );
        assert!(
            write_block_tail.contains(r#"(subpath "/Volumes")"#),
            "file-write* block must grant /Volumes for UF2 mass-storage flashing"
        );
    }

    #[test]
    fn profile_allows_process_codesigning() {
        // process-codesigning* is required for `codesign --sign -` (ad-hoc signing),
        // which xcodebuild runs when building frameworks and dylibs for simulators.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains("(allow process-codesigning*)"),
            "profile must allow process-codesigning* for xcodebuild ad-hoc signing"
        );
    }

    #[test]
    fn profile_has_system_assetsv2_carveout() {
        // /System/Library/AssetsV2 contains Metal Toolchain cryptex volumes.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(r#"(subpath "/System/Library/AssetsV2")"#),
            "profile must allow reads to /System/Library/AssetsV2 for Metal Toolchain"
        );
    }

    #[test]
    fn profile_has_system_keychains_carveout() {
        // /Library/Keychains is read by SecItemCopyMatching (xcodebuild, gh, etc.)
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(r#"(subpath "/Library/Keychains")"#),
            "profile must allow reads to /Library/Keychains for SecItemCopyMatching"
        );
    }

    #[test]
    fn profile_has_swift_package_manager_carveout() {
        // ~/Library/org.swift.swiftpm must be read+write for Swift Package Manager.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(r#"(subpath "/Users/test/Library/org.swift.swiftpm")"#),
            "profile must have ~/Library/org.swift.swiftpm carve-out for Swift Package Manager"
        );
        // Write carve-out must appear after the ~/Library write deny
        let deny_pos = profile.find(r#"(deny file-write*"#).unwrap();
        let spm_write_pos = profile
            .rfind(r#"(subpath "/Users/test/Library/org.swift.swiftpm")"#)
            .unwrap();
        assert!(
            spm_write_pos > deny_pos,
            "org.swift.swiftpm write carve-out must appear after ~/Library write deny"
        );
    }

    #[test]
    fn profile_allows_file_clone_and_link() {
        // file-clone allows clonefile() (APFS copy-on-write) used by builtin-copy
        // in xcodebuild when copying .bundle targets between DerivedData paths.
        // file-link allows hard link creation (link() syscall).
        // NOTE: file-clone* and file-link* (with wildcard) are INVALID SBPL and
        // cause "unbound variable" at sandbox_init time — use the bare op names.
        //
        // These operations must be PATH-SCOPED to match the file-write* carve-outs.
        // A bare (allow file-clone) without a path filter bypasses (deny file-write*
        // ~/Library) — allowing clonefile() or link() into ~/Library/LaunchAgents etc.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        // file-write*, file-clone, and file-link are listed together in each rule.
        assert!(
            profile.contains("(allow file-write* file-clone file-link"),
            "profile must allow file-write* file-clone file-link together"
        );
        assert!(
            profile.contains(r#"(subpath "/Users/test/Library/Developer")"#),
            "file-clone/file-link must reach ~/Library/Developer for xcodebuild"
        );
        // Must deny all three ops in ~/Library
        assert!(
            profile.contains("(deny file-write* file-clone file-link"),
            "profile must deny file-write* file-clone file-link in ~/Library"
        );
        let deny_pos = profile
            .find("(deny file-write* file-clone file-link")
            .unwrap();
        let allow_carveout_pos = profile
            .rfind("(allow file-write* file-clone file-link")
            .unwrap();
        assert!(
            allow_carveout_pos > deny_pos,
            "file-clone/file-link carve-outs must appear after the ~/Library deny"
        );
        // Wildcards must NOT be used — they are invalid SBPL
        assert!(
            !profile.contains("file-clone*"),
            "use file-clone not file-clone* (wildcard is invalid SBPL)"
        );
        assert!(
            !profile.contains("file-link*"),
            "use file-link not file-link* (wildcard is invalid SBPL)"
        );
    }

    #[test]
    fn profile_file_clone_cannot_reach_library_launchagents() {
        // A bare (allow file-clone) without path filters lets a sandboxed process
        // clonefile() into ~/Library/LaunchAgents even though file-write* is denied there.
        // Verify the deny rule is present and positioned correctly.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        // The ~/Library deny must cover file-write*, file-clone, and file-link together
        assert!(
            profile.contains("(deny file-write* file-clone file-link"),
            "profile must deny file-write* file-clone file-link to ~/Library"
        );
        let clone_deny_pos = profile
            .find("(deny file-write* file-clone file-link")
            .unwrap();
        // ~/Library/LaunchAgents must not appear as a carve-out
        assert!(
            !profile.contains("LaunchAgents"),
            "~/Library/LaunchAgents must never be a file-clone/file-link carve-out"
        );
        // The combined deny must appear before the carve-out allows (last-match-wins)
        let carveout_pos = profile
            .rfind("(allow file-write* file-clone file-link")
            .unwrap();
        assert!(
            carveout_pos > clone_deny_pos,
            "file-write*/file-clone/file-link carve-outs must follow the ~/Library deny"
        );
    }

    #[test]
    fn profile_has_security_carveout_for_codesign() {
        // codesign --sign - uses sandbox_check() against ~/Library/Security and
        // /Library/Security (trust settings) before signing. Without these carve-outs
        // the check returns EPERM silently (sandbox_check doesn't log violations).
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(r#"(subpath "/Library/Security")"#),
            "profile must allow reads to /Library/Security for codesign trust settings"
        );
        assert!(
            profile.contains(r#"(subpath "/Users/test/Library/Security")"#),
            "profile must allow reads to ~/Library/Security for codesign trust settings"
        );
        // Both carve-outs must appear after the deny rules (last-match-wins)
        let deny_pos = profile.find(r#"(deny file-read*"#).unwrap();
        let lib_sec_pos = profile.rfind(r#"(subpath "/Library/Security")"#).unwrap();
        let home_sec_pos = profile
            .rfind(r#"(subpath "/Users/test/Library/Security")"#)
            .unwrap();
        assert!(
            lib_sec_pos > deny_pos,
            "/Library/Security carve-out must follow deny"
        );
        assert!(
            home_sec_pos > deny_pos,
            "~/Library/Security carve-out must follow deny"
        );
    }

    #[test]
    fn profile_has_library_dir_literal_for_codesign() {
        // codesign walks ancestor directories and calls sandbox_check() with file-read-data
        // and file-write-data on each ancestor. If ~/Library itself is denied for either,
        // codesign refuses to sign ANY file under ~/Library/* with "Operation not permitted".
        // The fix: allow ~/Library as a literal (exact path only) so the directory entry
        // is accessible, while subpath deny still blocks all files/subdirs within ~/Library.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        let literal = r#"(literal "/Users/test/Library")"#;
        // Literal must appear in both a file-read* and file-write* allow block
        assert!(
            profile.contains(literal),
            "profile must contain ~/Library literal for codesign ancestor check"
        );
        // Must appear AFTER both deny rules (last-match-wins)
        let read_deny_pos = profile.find(r#"(deny file-read*"#).unwrap();
        let write_deny_pos = profile.find(r#"(deny file-write*"#).unwrap();
        let first_lit_pos = profile.find(literal).unwrap();
        assert!(
            first_lit_pos > read_deny_pos,
            "~/Library literal must follow deny file-read* rule"
        );
        // Write literal appears in a later block — use rfind for the write occurrence
        let last_lit_pos = profile.rfind(literal).unwrap();
        assert!(
            last_lit_pos > write_deny_pos,
            "~/Library literal must follow deny file-write* rule"
        );
        // Subpath deny must still be present (protects ~/Library contents)
        assert!(
            profile.contains(r#"(subpath "/Users/test/Library")"#),
            "profile must still deny file-read/write on ~/Library subpath"
        );
    }

    #[test]
    fn profile_write_tmp_uses_canonical_path() {
        // /tmp is a symlink to /private/tmp; the kernel resolves symlinks before SBPL
        // matching, so (subpath "/tmp") would never actually match — only /private/tmp is
        // needed. Redundant rules add noise and obscure the actual scope.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(r#"(subpath "/private/tmp")"#),
            "profile must allow writes to /private/tmp"
        );
        assert!(
            !profile.contains(r#"(subpath "/tmp")"#),
            "redundant /tmp rule should be absent (kernel resolves to /private/tmp)"
        );
    }

    #[test]
    fn profile_write_var_narrowed_to_folders() {
        // Write access to /private/var is scoped to specific subdirectories:
        // /private/var/folders ($TMPDIR per-user tree) and /private/var/tmp
        // (xcodebuild test logarchives). Granting /private/var broadly would include
        // /private/var/db, /private/var/log, etc. — root-owned but unnecessarily wide.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains(r#"(subpath "/private/var/folders")"#),
            "profile must allow writes to /private/var/folders"
        );
        assert!(
            profile.contains(r#"(subpath "/private/var/tmp")"#),
            "profile must allow writes to /private/var/tmp (xcodebuild test logarchives)"
        );
        // Note: (subpath "/private/var") is NOT a substring of (subpath "/private/var/folders")
        // or (subpath "/private/var/tmp") because the closing `")` doesn't match.
        assert!(
            !profile.contains(r#"(subpath "/private/var")"#),
            "broad /private/var write must be absent; only named subdirs are allowed"
        );
        assert!(
            !profile.contains(r#"(subpath "/var")"#),
            "redundant /var rule should be absent (kernel resolves to /private/var)"
        );
    }

    #[test]
    fn profile_excludes_mach_priv_ports() {
        // mach-priv-host-port and mach-priv-task-port grant host-level privilege port
        // access, which is more powerful than required. Developer tools only need
        // mach-lookup/mach-register for bootstrap service access.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            !profile.contains("mach-priv-host-port"),
            "profile must not grant mach-priv-host-port (excessive privilege)"
        );
        assert!(
            !profile.contains("mach-priv-task-port"),
            "profile must not grant mach-priv-task-port (excessive privilege)"
        );
    }

    #[test]
    fn profile_allows_lsopen() {
        // lsopen is required for `open MyApp.app` (build → kill → install → open workflow)
        // and Claude Code's OAuth browser launch. Residual risk (prompt injection opening
        // a browser to an attacker URL) is mitigated by the DNS proxy blocking malicious
        // domains and browsers running in their own App Sandbox.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains("(allow lsopen)"),
            "profile must allow lsopen (required for open/OAuth)"
        );
    }

    #[test]
    fn profile_sysctl_read_only() {
        // sysctl-read is sufficient for Claude Code's needs (checking hw.machine,
        // kern.osproductversion, etc.). sysctl* would also grant write access,
        // which is unnecessary and broader than required.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            profile.contains("(allow sysctl-read)"),
            "profile must use sysctl-read (not sysctl*)"
        );
        assert!(
            !profile.contains("(allow sysctl*)"),
            "profile must not use sysctl* (grants unnecessary sysctl write access)"
        );
    }

    #[test]
    fn profile_mach_lookup_is_allowlisted_not_bare() {
        // Bare (allow mach-lookup) without global-name filters exposes every Mach
        // service on the system as a potential sandbox escape pivot (CVE-2018-4280,
        // CVE-2025-31258, jhftss 10+ vulns research). The profile must use an explicit
        // allowlist so GUI, media, Bluetooth, Siri, and iCloud services are unreachable.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            !profile.contains("(allow mach-lookup)\n"),
            "bare (allow mach-lookup) must not appear — use global-name allowlist"
        );
        assert!(
            profile.contains("(allow mach-lookup\n"),
            "profile must have a filtered (allow mach-lookup ...) block"
        );
    }

    #[test]
    fn profile_mach_allowlist_contains_required_services() {
        // Core services needed by Claude Code (Bun runtime) and developer tools.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        let required = [
            // Security / keychain (Claude Code OAuth tokens, codesign)
            "com.apple.SecurityServer",
            "com.apple.securityd.xpc",
            "com.apple.ocspd",
            "com.apple.TrustEvaluationAgent",
            // Preferences (NSUserDefaults — used by every framework)
            "com.apple.cfprefsd.agent",
            "com.apple.cfprefsd.daemon",
            // Logging
            "com.apple.logd",
            // Network config (curl, git, npm)
            "com.apple.SystemConfiguration.configd",
            "com.apple.SystemConfiguration.DNSConfiguration",
            // Developer tools
            "com.apple.lsd.mapdb",
            "com.apple.mobileassetd.v2",
            "com.apple.iconservices",
            "com.apple.containermanagerd",
            "com.apple.CoreSimulator.simdiskimaged",
            "com.apple.cvmsServ",
        ];
        for svc in &required {
            assert!(
                profile.contains(svc),
                "required mach service missing from allowlist: {svc}"
            );
        }
    }

    #[test]
    fn profile_mach_allowlist_excludes_gui_media_icloud() {
        // These services are irrelevant to a CLI/TUI tool and are excluded to
        // reduce the attack surface for mach IPC sandbox escapes.
        let profile = generate_profile(
            Path::new("/tmp/proj"),
            Path::new("/Users/test"),
            &[],
            false,
            None,
            &[],
        )
        .unwrap();
        let excluded = [
            // Window server — Claude Code is a CLI tool, no GUI rendering
            "com.apple.windowserver.active",
            "com.apple.CARenderServer",
            "com.apple.windowmanager.server",
            "com.apple.dock.server",
            // Bluetooth — not needed
            "com.apple.BluetoothServices",
            // Siri / speech
            "com.apple.assistant.analytics",
            "com.apple.speechArbitrationServer",
            // iCloud sync
            "com.apple.bird",
            "com.apple.kvsd",
            // Media
            "com.apple.mediaremoted.xpc",
            "com.apple.midiserver",
            // Phone / FaceTime
            "com.apple.telephonyutilities.callservicesdaemon.voip",
            "PurplePPTServer",
            // Photos
            "com.apple.photos.service",
        ];
        for svc in &excluded {
            assert!(
                !profile.contains(svc),
                "GUI/media/iCloud service must not be in mach allowlist: {svc}"
            );
        }
    }
}
