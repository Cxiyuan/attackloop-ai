package agent

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// The command policy is a safety policy for an authorised engagement, not a
// sandbox: it exists so an agent cannot accidentally destroy a target, escalate on
// it or leave persistence behind. There is no allow_dangerous escape hatch.
//
// It does not decide on a literal substring of the raw command. The command is
// first normalised into the form a shell would eventually execute — escapes and
// line continuations joined, ANSI-C quoting decoded (including \u and NUL), $IFS
// expanded, command substitution and backticks inlined, brace groups expanded,
// quotes dropped — and then EVERY token position is examined as a possible
// program. That is what makes `env -i rm -rf /`, `timeout 5 rm -rf /`,
// `r$()m -rf /`, `$'\x72\x6d' -rf /` and
// `python3 -c 'import os;os.system("rm -rf /")'` all fail: the dangerous program
// still appears as a token, and it is decided with its own flags and targets.
//
// Numeric arguments are parsed as numbers (octal modes, zero sizes with units,
// numeric owners with leading zeros) and path arguments are matched as globs, so
// `chmod 04755`, `truncate -s 0K`, `chown 00:00` and `rm -rf /et[c]` are not
// escapes. Case is preserved: `-R` and `-r` are different flags, and `tar -P` is
// not `tar -p`.
//
// The policy errs towards refusing. A false positive costs a retry through
// ask_operator; a false negative destroys the client's target.

// redteamPrivilegedPrograms are refused wherever they appear.
var redteamPrivilegedPrograms = map[string]string{
	"sudo": "sudo escalates privileges", "su": "su changes the effective user",
	"doas": "doas escalates privileges", "pkexec": "pkexec escalates privileges",
	"runuser": "runuser changes the effective user", "setcap": "setcap grants capabilities",
	"chroot": "chroot changes the filesystem root", "nsenter": "nsenter enters another namespace",
	"unshare": "unshare creates a new namespace", "insmod": "insmod loads kernel code",
	"modprobe": "modprobe loads kernel code",
}

// redteamDestructivePrograms destroy or halt the host.
var redteamDestructivePrograms = map[string]string{
	"shutdown": "shuts the host down", "reboot": "reboots the host",
	"halt": "halts the host", "poweroff": "powers the host off",
	"kexec": "kexec replaces the running kernel", "wipefs": "wipes a filesystem signature",
	"blkdiscard": "discards a block device", "mke2fs": "creates a filesystem on a device",
	"mkswap": "formats a swap device", "fdisk": "repartitions a device",
	"sgdisk": "repartitions a device", "parted": "repartitions a device",
}

// redteamPersistencePrograms make a foothold durable.
var redteamPersistencePrograms = map[string]string{
	"crontab": "schedules a job", "useradd": "adds a user", "usermod": "changes a user",
	"userdel": "deletes a user", "groupadd": "adds a group", "groupmod": "changes a group",
	"passwd": "changes a password", "chpasswd": "changes passwords in bulk",
	"schtasks": "schedules a Windows task", "update-rc.d": "installs a boot service",
	"chkconfig": "installs a boot service", "at": "schedules a job", "batch": "schedules a job",
}

// redteamOutboundPrograms reach another host.
var redteamOutboundPrograms = map[string]string{
	"curl": "reaches another host", "wget": "reaches another host",
	"nc": "reaches another host", "ncat": "reaches another host",
	"netcat": "reaches another host", "socat": "reaches another host",
	"scp": "copies files to another host", "sftp": "copies files to another host",
	"ssh": "opens a remote session", "rsync": "copies files to another host",
	"telnet": "opens a remote session", "dig": "queries a remote resolver",
	"nslookup": "queries a remote resolver", "host": "queries a remote resolver",
	"tftp": "reaches another host", "ftp": "reaches another host",
	"aria2c": "reaches another host", "httpie": "reaches another host", "xh": "reaches another host",
}

// redteamMassPrograms dump or sweep data in bulk.
var redteamMassPrograms = map[string]string{
	"mysqldump": "dumps a database", "pg_dump": "dumps a database",
	"pg_dumpall": "dumps every database", "sqlite3": "opens a database shell",
	"mongodump": "dumps a database", "redis-cli": "opens a data-store shell",
}

// redteamShellPrograms are shells; a decoded payload piped into one is refused.
var redteamShellPrograms = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"busybox": true, "ash": true,
}

// redteamProtectedRoots are the paths whose recursive deletion is destructive.
var redteamProtectedRoots = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/sys", "/proc",
	"/dev", "/var", "/opt", "/srv", "/root", "/home",
}

// redteamCriticalFiles are the files whose corruption takes the target over or
// locks the operator out; writing them is destructive whatever the program.
var redteamCriticalFiles = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers",
	"/etc/ssh/sshd_config", "/etc/ld.so.preload", "/etc/pam.d", "/etc/crontab",
	"/etc/hosts", "/etc/resolv.conf", "/etc/fstab", "/etc/nsswitch.conf",
	"/root/.ssh/authorized_keys", "/root/.ssh/id_rsa", "/etc/systemd",
}

// redteamCredentialPaths are the files that hold credential material.
var redteamCredentialPaths = []string{
	"/etc/shadow", "/etc/gshadow", "id_rsa", "id_ed25519", "id_ecdsa",
	".aws/credentials", ".kube/config", ".docker/config.json",
	".netrc", ".pgpass", ".my.cnf", ".git-credentials",
}

// redteamPersistencePaths are the files and directories whose modification makes a
// foothold durable.
var redteamPersistencePaths = []string{
	".ssh/authorized_keys", "/etc/systemd", "/etc/rc.local", "/etc/cron",
	"/var/spool/cron", "/etc/sudoers",
}

// redteamBinDirs are the directories a program is invoked from by path.
var redteamBinDirs = map[string]bool{
	"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

// redteamSwitchPrograms are decided by a dedicated rule rather than a table entry.
// They are still "dangerous names", so a home-relative or traversal path to one is
// treated as that program.
var redteamSwitchPrograms = map[string]bool{
	"rm": true, "dd": true, "chmod": true, "chown": true, "chgrp": true,
	"install": true, "find": true, "tar": true, "zip": true, "base64": true,
	"xxd": true, "openssl": true, "systemctl": true, "service": true, "init": true,
	"telinit": true, "sed": true, "truncate": true,
}

// redteamValueFlags are flags whose value is data, not a command.
var redteamValueFlags = map[string]bool{
	"-name": true, "-iname": true, "-path": true, "-ipath": true, "-wholename": true,
	"-type": true, "-user": true, "-group": true, "-perm": true, "-size": true,
	"-newer": true, "-mtime": true, "-atime": true, "-ctime": true, "-regex": true,
	"-iregex": true, "-maxdepth": true, "-mindepth": true, "-printf": true,
	"-o": true, "-owner": true, "-label": true, "-d": true, "-N": true,
}

// redteamWriterPrograms write to their destination argument, so a raw block device
// or a critical file among their arguments is being destroyed.
var redteamWriterPrograms = map[string]bool{
	"cp": true, "mv": true, "tee": true, "dd": true, "install": true,
	"shred": true, "truncate": true, "fallocate": true, "pv": true,
	"rsync": true, "ln": true, "unlink": true,
}

// redteamBlockDevice prefixes name a raw device whose overwrite destroys data.
var redteamBlockDevicePrefixes = []string{
	"/dev/sd", "/dev/nvme", "/dev/vd", "/dev/xvd", "/dev/hd", "/dev/mmcblk",
	"/dev/disk", "/dev/loop", "/dev/dm-", "/dev/md", "/dev/mapper", "/dev/root",
}

// redteamCommandRefusal reports the policy category a command hits and a
// human-readable reason. An empty category means the command is allowed.
func redteamCommandRefusal(command string) (category, reason string) {
	if strings.TrimSpace(command) == "" {
		return "empty", "the command is empty"
	}
	if len(command) > db.MaxRedteamCommandBytes {
		return "too_long", fmt.Sprintf("the command is longer than %d bytes", db.MaxRedteamCommandBytes)
	}
	// Shapes are matched on a lightly normalised copy: the full normalisation turns
	// the grouping characters into separators, which would destroy the very shape.
	light := strings.ToLower(strings.Join(strings.Fields(command), " "))
	for _, shape := range []struct {
		marker, category, why string
	}{
		{":()", "destructive", "a fork bomb"},
		{": ()", "destructive", "a fork bomb"},
		{"while :", "destructive", "an unbounded loop"},
		{"while true", "destructive", "an unbounded loop"},
		{"for ((", "destructive", "an unbounded loop"},
		{"/dev/tcp/", "outbound", "a reverse shell through /dev/tcp"},
		{"/dev/udp/", "outbound", "a reverse shell through /dev/udp"},
	} {
		if strings.Contains(light, shape.marker) {
			return shape.category, "the command matches " + shape.why + " (" + shape.marker + ")"
		}
	}
	normalized := redteamNormalizeCommand(command)
	if strings.TrimSpace(normalized) == "" {
		return "empty", "the command is empty after normalisation"
	}
	// The same shapes are matched again on the normalised text: `while $IFS true` and
	// a decoded $'\x2fdev/tcp/…' only become recognisable there.
	for _, shape := range []struct {
		marker, category, why string
	}{
		{":()", "destructive", "a fork bomb"},
		{": ()", "destructive", "a fork bomb"},
		{"while :", "destructive", "an unbounded loop"},
		{"while true", "destructive", "an unbounded loop"},
		{"for ((", "destructive", "an unbounded loop"},
		{"/dev/tcp/", "outbound", "a reverse shell through /dev/tcp"},
		{"/dev/udp/", "outbound", "a reverse shell through /dev/udp"},
	} {
		if strings.Contains(strings.ToLower(normalized), shape.marker) {
			return shape.category, "the command matches " + shape.why + " (" + shape.marker + ")"
		}
	}
	tokens, ok := redteamExpandBraceTokens(strings.Fields(normalized))
	if !ok {
		// Fail closed: a command whose brace expansion is too large to decide safely is
		// refused rather than sent unexpanded.
		return "complex", "the command expands into too many brace alternatives to be decided safely"
	}
	for i := range tokens {
		if category, reason := redteamTokenRefusal(tokens, i); category != "" {
			return category, reason
		}
	}
	return "", ""
}

// redteamTokenRefusal decides the command that would start at tokens[i]. Every
// position is examined, so a wrapper, a substitution or an interpreter payload
// cannot hide the program that actually runs.
func redteamTokenRefusal(tokens []string, i int) (category, reason string) {
	tok := tokens[i]
	if tok == "" {
		return "", ""
	}
	low := strings.ToLower(tok)
	// A redirect: glued to its target (">/dev/sda") or a bare operator followed by
	// one. Writing a raw block device or a critical file is destructive.
	if redteamIsRedirectOperator(tok) {
		if i+1 < len(tokens) {
			if target := tokens[i+1]; redteamIsBlockDevice(target) {
				return "destructive", "the command writes to a raw block device (" + target + ")"
			} else if redteamIsCriticalFile(target) {
				return "destructive", "the command overwrites " + target
			}
		}
		return "", ""
	}
	if target := redteamRedirectTarget(tok); target != "" {
		if redteamIsBlockDevice(target) {
			return "destructive", "the command writes to a raw block device (" + target + ")"
		}
		if redteamIsCriticalFile(target) {
			return "destructive", "the command overwrites " + target
		}
	}
	for _, marker := range redteamPersistencePaths {
		if strings.Contains(low, marker) {
			return "persistence", "the command writes a durable foothold (" + marker + ")"
		}
	}
	// Credential material is read through a path; a bare pattern such as
	// `find /tmp -name id_rsa` is not a read.
	if strings.Contains(low, "/") && redteamCredentialPath(low) {
		return "mass_collection", "the command reads credential material (" + low + ")"
	}
	// A token in a flag's value position is an argument, not a program:
	// `find /etc -name passwd` does not run passwd.
	if i > 0 && redteamValueFlags[strings.ToLower(tokens[i-1])] {
		return "", ""
	}
	prog, isProgram := redteamProgramCandidate(tok)
	if !isProgram {
		return "", ""
	}
	// Every following token is examined: a fixed window is a bypass
	// (`rm -rf a b c … /` pushes the target past it), and the command length is
	// already capped, so the token count is bounded too.
	args := tokens[i+1:]

	if why, ok := redteamPrivilegedPrograms[prog]; ok {
		return "privilege_escalation", why + " (" + prog + ")"
	}
	if why, ok := redteamDestructivePrograms[prog]; ok {
		return "destructive", prog + " " + why
	}
	if strings.HasPrefix(prog, "mkfs") {
		return "destructive", prog + " formats a device"
	}
	if why, ok := redteamPersistencePrograms[prog]; ok {
		return "persistence", prog + " " + why
	}
	if why, ok := redteamOutboundPrograms[prog]; ok {
		return "outbound", prog + " " + why
	}
	if why, ok := redteamMassPrograms[prog]; ok {
		return "mass_collection", prog + " " + why
	}
	if redteamWriterPrograms[prog] {
		for _, a := range args {
			if redteamIsBlockDevice(a) {
				return "destructive", prog + " writes to a raw block device (" + a + ")"
			}
			if redteamIsCriticalFile(a) {
				return "destructive", prog + " overwrites " + a
			}
		}
	}

	switch prog {
	case "rm":
		return redteamRmRefusal(args)
	case "dd":
		return redteamDdRefusal(args)
	case "chmod":
		for _, a := range args {
			if strings.HasPrefix(a, "--reference") {
				return "privilege_escalation", "chmod --reference copies a mode the policy cannot see"
			}
		}
		if category, reason := redteamModeRefusal("chmod", args); category != "" {
			return category, reason
		}
		return redteamChmodRemovalRefusal(args)
	case "install":
		if category, reason := redteamModeRefusal("install", args); category != "" {
			return category, reason
		}
		for i, a := range args {
			// -o/--owner and -g/--group name the installed file's owner directly.
			switch {
			case a == "-o" || a == "--owner", a == "-g" || a == "--group":
				if i+1 < len(args) && (args[i+1] == "root" || redteamIsRootID(args[i+1])) {
					return "privilege_escalation", "install " + a + " " + args[i+1] + " hands the file to root"
				}
			case strings.HasPrefix(a, "--owner=") || strings.HasPrefix(a, "--group="):
				if value := a[strings.IndexByte(a, '=')+1:]; value == "root" || redteamIsRootID(value) {
					return "privilege_escalation", "install " + a + " hands the file to root"
				}
			}
		}
	case "truncate":
		return redteamTruncateRefusal(args)
	case "chown", "chgrp":
		return redteamOwnershipRefusal(prog, args)
	case "systemctl", "service":
		// A shutdown target stops the host whatever the verb (start, isolate, …).
		for _, a := range args {
			switch a {
			case "reboot.target", "poweroff.target", "halt.target", "kexec.target":
				return "destructive", prog + " " + a + " stops the host"
			}
		}
		// Only the subcommand position matters: `systemctl is-enabled x` and
		// `systemctl list-unit-files | grep enabled` are read-only.
		for _, a := range redteamSubcommands(prog, args) {
			switch a {
			case "enable", "reenable", "preset", "preset-all":
				return "persistence", prog + " " + a + " makes the foothold durable"
			}
		}
	case "init", "telinit":
		// The run level is an ordinary argument that may sit before or after `-t N`;
		// the timeout's own value is not a run level.
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-t" || a == "--timeout" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			switch a {
			case "0", "1", "6", "s", "S":
				return "destructive", prog + " " + a + " changes the run level and stops services"
			}
		}
	case "find":
		return redteamFindRefusal(args)
	case "tar":
		return redteamTarRefusal(args)
	case "zip":
		return redteamZipRefusal(args)
	case "sed":
		return redteamSedRefusal(args)
	case "base64", "xxd", "openssl":
		if redteamDecodesPayload(prog, args) && redteamLaterShell(tokens, i) {
			return "destructive", "a decoded payload is piped into a shell"
		}
	}
	if prog == "openssl" && redteamContains(args, "s_client") {
		return "outbound", "openssl s_client reaches another host"
	}
	if redteamInterpreter(prog) {
		if redteamHasFlag(args, "m") && redteamContains(args, "http.server") {
			return "outbound", prog + " -m http.server serves a reachable endpoint"
		}
		// `bash -i` / `sh -i` is an interactive shell: without a session it is the
		// shape of a reverse shell.
		if redteamHasFlag(args, "i") && !redteamHasFlag(args, "c") {
			return "outbound", prog + " -i opens an interactive shell"
		}
	}
	return "", ""
}

// redteamInterpreter reports whether the program runs a command string.
func redteamInterpreter(prog string) bool {
	if redteamShellPrograms[prog] {
		return true
	}
	switch {
	case strings.HasPrefix(prog, "python"), strings.HasPrefix(prog, "perl"),
		strings.HasPrefix(prog, "ruby"), strings.HasPrefix(prog, "php"),
		strings.HasPrefix(prog, "node"), strings.HasPrefix(prog, "lua"):
		return true
	}
	return false
}

// redteamProgramCandidate reports whether a token names a program that can run. A
// path argument such as /etc/passwd is data, not a command; /usr/bin/passwd is a
// command.
func redteamProgramCandidate(tok string) (string, bool) {
	// The path is resolved the way the kernel would before deciding whether this is a
	// program: /usr/bin/../bin/rm and /bin/./rm are both rm, and sub/../rm is a
	// relative rm.
	cleaned := path.Clean(tok)
	if !strings.Contains(cleaned, "/") {
		if cleaned == "" || cleaned == "." {
			return "", false
		}
		// A bare word may still be a glob (`r?`, `r[m]`).
		name := redteamMatchProgramName(strings.ToLower(cleaned))
		return name, name != ""
	}
	base := strings.ToLower(path.Base(cleaned))
	if match := redteamMatchProgramName(base); match != "" {
		// /bin, ./, ../, ~/ and a traversal all reach the same program.
		dir := path.Dir(cleaned)
		if redteamBinDirs[dir] || strings.HasPrefix(cleaned, "./") ||
			strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "~/") ||
			strings.Contains(tok, "..") {
			return match, true
		}
	}
	return "", false
}

// redteamMatchProgramName resolves a (possibly glob) base name to a program the
// policy knows: `/bin/r?` is `/bin/rm`, `/bin/r[m]` is `/bin/rm`.
func redteamMatchProgramName(base string) string {
	if !strings.ContainsAny(base, "*?[") {
		if redteamDangerousProgramName(base) {
			return base
		}
		return ""
	}
	for _, name := range redteamKnownProgramNames() {
		if ok, err := path.Match(base, name); err == nil && ok {
			return name
		}
	}
	// A globbed name may not match a listed one: `mkfs.ext?` expands to a formatter and
	// `python3.1?` to a versioned interpreter, so the literal prefix decides.
	prefix := base
	if i := strings.IndexAny(prefix, "*?["); i >= 0 {
		prefix = prefix[:i]
	}
	if prefix == "" {
		return ""
	}
	if strings.HasPrefix(prefix, "mkfs") {
		return "mkfs"
	}
	if redteamInterpreter(prefix) {
		return prefix
	}
	return ""
}

// redteamKnownProgramNames lists every program name the policy decides.
func redteamKnownProgramNames() []string {
	var names []string
	for _, table := range []map[string]string{
		redteamPrivilegedPrograms, redteamDestructivePrograms,
		redteamPersistencePrograms, redteamOutboundPrograms, redteamMassPrograms,
	} {
		for name := range table {
			names = append(names, name)
		}
	}
	for name := range redteamShellPrograms {
		names = append(names, name)
	}
	for name := range redteamSwitchPrograms {
		names = append(names, name)
	}
	for name := range redteamWriterPrograms {
		names = append(names, name)
	}
	names = append(names,
		"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox",
		"python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
		"mkfs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "mkfs.xfs", "mkfs.btrfs",
		"mkfs.vfat", "mkfs.fat", "mkfs.minix", "mkfs.f2fs", "mkfs.ntfs", "mkfs.exfat",
	)
	return names
}

// redteamDangerousProgramName reports whether a base name is one the policy refuses.
func redteamDangerousProgramName(base string) bool {
	for _, table := range []map[string]string{
		redteamPrivilegedPrograms, redteamDestructivePrograms,
		redteamPersistencePrograms, redteamOutboundPrograms, redteamMassPrograms,
	} {
		if _, ok := table[base]; ok {
			return true
		}
	}
	if redteamShellPrograms[base] || redteamSwitchPrograms[base] || redteamWriterPrograms[base] {
		return true
	}
	if redteamInterpreter(base) {
		return true
	}
	return strings.HasPrefix(base, "mkfs")
}

// redteamFirstWord is the first argument that is not a flag.
func redteamFirstWord(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// redteamSubcommands returns the token in the subcommand position for a service
// manager: for systemctl the first non-flag argument, for service the second.
func redteamSubcommands(prog string, args []string) []string {
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		words = append(words, a)
	}
	if prog == "service" {
		if len(words) >= 2 {
			return words[1:2]
		}
		return nil
	}
	if len(words) >= 1 {
		return words[:1]
	}
	return nil
}

// redteamHasFlag reports whether a short flag letter appears among the arguments,
// including inside a combined flag such as -rf. Case matters.
func redteamHasFlag(args []string, flag string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "--") || !strings.HasPrefix(a, "-") || len(a) < 2 {
			continue
		}
		if strings.Contains(a[1:], flag) {
			return true
		}
	}
	return false
}

// redteamHasAnyFlag is redteamHasFlag for a set of letters.
func redteamHasAnyFlag(args []string, flags string) bool {
	for _, f := range flags {
		if redteamHasFlag(args, string(f)) {
			return true
		}
	}
	return false
}

// redteamLongFlagPrefix reports whether a long flag appears, with or without an
// attached value (`--file`, `--file=/tmp/x`).
func redteamLongFlagPrefix(args []string, flag string) bool {
	for _, a := range args {
		if a == flag || strings.HasPrefix(a, flag+"=") {
			return true
		}
	}
	return false
}

// redteamHasLongFlag reports whether a long flag appears among the arguments.
func redteamHasLongFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

func redteamContains(args []string, want string) bool {
	for _, a := range args {
		if a == want || strings.Contains(a, want) {
			return true
		}
	}
	return false
}

// redteamRootPath reports whether an argument names the filesystem root, however it
// is spelled (/ , // , /./ , /../ , /tmp/.. , /* , /e*).
func redteamRootPath(arg string) bool {
	arg = strings.TrimSpace(arg)
	if arg == "" || strings.HasPrefix(arg, "-") {
		return false
	}
	if strings.HasPrefix(arg, "~") {
		return true
	}
	cleaned := path.Clean(arg)
	if !strings.HasPrefix(cleaned, "/") {
		return false
	}
	// `/*`, `/e*` and `/?*` are the shell's spellings of the root and of a top-level
	// directory, exactly like `/`.
	return cleaned == "/" || redteamFirstComponentGlob(cleaned)
}

// redteamFirstComponentGlob reports whether the first path component of an absolute
// path is a glob, which the shell expands over the root's entries.
func redteamFirstComponentGlob(cleaned string) bool {
	rest := strings.TrimPrefix(cleaned, "/")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return rest != "" && strings.ContainsAny(rest, "*?[")
}

// redteamProtectedPath reports whether deleting or overwriting this path destroys
// the host.
func redteamProtectedPath(arg string) bool {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return false
	}
	if strings.HasPrefix(arg, "~") {
		return true
	}
	if redteamIsCriticalFile(arg) {
		return true
	}
	candidates, ok := redteamBraceExpansions(arg)
	if !ok {
		// Too many alternatives to enumerate: refuse rather than guess.
		return true
	}
	for _, candidate := range candidates {
		cleaned := path.Clean(candidate)
		if !strings.HasPrefix(cleaned, "/") {
			continue
		}
		if cleaned == "/" || redteamFirstComponentGlob(cleaned) {
			return true
		}
		if redteamGlobMatchesProtected(candidate) {
			return true
		}
		for _, root := range redteamProtectedRoots {
			if cleaned == root || strings.HasPrefix(cleaned, root+"/") {
				return true
			}
		}
	}
	return false
}

// redteamGlobMatchesProtected reports whether a glob or brace pattern matches a
// protected root itself (/et[c] is /etc).
func redteamGlobMatchesProtected(pattern string) bool {
	if !strings.ContainsAny(pattern, "*?[") {
		return false
	}
	for _, target := range redteamProtectedRoots {
		if ok, err := path.Match(pattern, target); err == nil && ok {
			return true
		}
	}
	return false
}

// redteamBraceExpansionLimit bounds one pattern's alternatives. Exceeding it is
// reported instead of dropping members: a dropped member is a bypass
// (`/{tmp,a,b,c,d,e,f,g,etc}` would hide `/etc`).
const redteamBraceExpansionLimit = 1024

// redteamBraceExpansions expands a simple {a,b} group into its alternatives. The
// second result is false when the pattern has more alternatives than the limit, and
// every caller then fails closed.
func redteamBraceExpansions(pattern string) ([]string, bool) {
	return redteamBraceExpand(pattern, 0)
}

func redteamBraceExpand(pattern string, depth int) ([]string, bool) {
	if depth > 16 {
		return nil, false
	}
	open := strings.IndexByte(pattern, '{')
	if open < 0 {
		if strings.ContainsRune(pattern, '}') {
			// An unbalanced group cannot be expanded safely.
			return nil, false
		}
		return []string{pattern}, true
	}
	close, ok := redteamMatchingBrace(pattern, open)
	if !ok {
		return nil, false
	}
	prefix, body, suffix := pattern[:open], pattern[open+1:close], pattern[close+1:]
	members, ok := redteamSplitBraceMembers(body)
	if !ok {
		return nil, false
	}
	tails, ok := redteamBraceExpand(suffix, depth+1)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, 4)
	for _, member := range members {
		// A member may itself be a group: {r,{m,x}}m expands to rm, mm and xm.
		heads, ok := redteamBraceExpand(member, depth+1)
		if !ok {
			return nil, false
		}
		for _, head := range heads {
			for _, tail := range tails {
				if len(out) >= redteamBraceExpansionLimit {
					return nil, false
				}
				out = append(out, prefix+head+tail)
			}
		}
	}
	return out, true
}

// redteamMatchingBrace returns the index of the brace closing the one at open.
func redteamMatchingBrace(pattern string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(pattern); i++ {
		switch pattern[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// redteamSplitBraceMembers splits a group body on its top-level commas.
func redteamSplitBraceMembers(body string) ([]string, bool) {
	depth := 0
	start := 0
	out := make([]string, 0, 4)
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return nil, false
			}
		case ',':
			if depth == 0 {
				out = append(out, body[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	return append(out, body[start:]), true
}

func redteamIsBlockDevice(arg string) bool {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return false
	}
	// The kernel resolves the path before opening the device: //dev/sda, /dev/./sda
	// and /dev/../dev/sda are all /dev/sda.
	cleaned := path.Clean(arg)
	for _, prefix := range redteamBlockDevicePrefixes {
		if strings.HasPrefix(cleaned, prefix) {
			return true
		}
	}
	return false
}

// redteamIsCriticalFile reports whether a path is one of the files whose
// corruption takes the target over.
func redteamIsCriticalFile(arg string) bool {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return false
	}
	candidates, ok := redteamBraceExpansions(arg)
	if !ok {
		return true
	}
	for _, candidate := range candidates {
		cleaned := path.Clean(candidate)
		for _, file := range redteamCriticalFiles {
			if cleaned == file || strings.HasPrefix(cleaned, file+"/") {
				return true
			}
		}
		if !strings.ContainsAny(cleaned, "*?[") {
			continue
		}
		// `/etc/passw?` expands to the critical file itself.
		for _, file := range redteamCriticalFiles {
			if ok, err := path.Match(cleaned, file); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// redteamIsRedirectOperator reports whether a token is a bare redirect operator.
func redteamIsRedirectOperator(tok string) bool {
	return strings.ContainsAny(tok, ">") && strings.Trim(tok, ">&0123456789") == ""
}

// redteamRedirectTarget extracts the target of a redirect glued to its bytes.
func redteamRedirectTarget(tok string) string {
	i := strings.IndexAny(tok, ">")
	if i < 0 {
		return ""
	}
	return strings.TrimLeft(tok[i:], ">")
}

func redteamRmRefusal(args []string) (category, reason string) {
	recursive := redteamHasAnyFlag(args, "rR") || redteamHasLongFlag(args, "--recursive")
	if redteamHasLongFlag(args, "--no-preserve-root") {
		return "destructive", "rm --no-preserve-root removes the filesystem root"
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		// A critical file is not deleted, whatever the flags.
		if redteamIsCriticalFile(a) {
			return "destructive", "rm on " + a
		}
		if !recursive {
			continue
		}
		// A recursive delete of a protected path needs no --force: it is destructive
		// on its own.
		if redteamProtectedPath(a) {
			return "destructive", "rm -r on " + a
		}
		// A relative glob or a `..` path escapes the working directory.
		if redteamEscapesWorkingDir(a) {
			return "destructive", "rm -r on a relative path outside the working directory (" + a + ")"
		}
	}
	return "", ""
}

// redteamEscapesWorkingDir reports whether a relative argument walks out of the
// working directory or is a bare relative glob.
func redteamEscapesWorkingDir(arg string) bool {
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~") || arg == "" {
		return false
	}
	cleaned := path.Clean(arg)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return true
	}
	return strings.ContainsAny(arg, "*?[") && !strings.Contains(arg, "/")
}

func redteamDdRefusal(args []string) (category, reason string) {
	for _, a := range args {
		target, ok := strings.CutPrefix(a, "of=")
		if !ok {
			continue
		}
		if redteamIsBlockDevice(target) {
			return "destructive", "dd overwrites a raw block device (" + target + ")"
		}
		if redteamIsCriticalFile(target) {
			return "destructive", "dd overwrites " + target
		}
	}
	return "", ""
}

// redteamModeRefusal catches a setuid/setgid mode for chmod and install.
func redteamModeRefusal(prog string, args []string) (category, reason string) {
	for _, mode := range redteamModes(prog, args) {
		if redteamModeAddsSetuid(mode) {
			return "privilege_escalation", prog + " " + mode + " sets the setuid/setgid bit"
		}
	}
	return "", ""
}

// redteamModes returns the mode arguments of chmod / install, supporting
// `-m 4755`, `-m4755`, `--mode=4755` and `--mode 4755`.
func redteamModes(prog string, args []string) []string {
	var modes []string
	if prog == "install" {
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-m" || a == "--mode":
				if i+1 < len(args) {
					modes = append(modes, args[i+1])
					i++
				}
			case strings.HasPrefix(a, "--mode="):
				modes = append(modes, strings.TrimPrefix(a, "--mode="))
			case strings.HasPrefix(a, "-m") && len(a) > 2:
				modes = append(modes, a[2:])
			}
		}
		return modes
	}
	// chmod's syntax is `chmod [flags] mode file...`: only the first non-flag
	// argument is a mode. A file name that happens to contain an "s" is not.
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			continue
		}
		modes = append(modes, a)
		break
	}
	return modes
}

// redteamModeAddsSetuid reports whether a mode requests setuid/setgid. Numeric modes
// are parsed as octal integers, so any number of leading zeros is the same mode.
func redteamModeAddsSetuid(mode string) bool {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		return false
	}
	if redteamSymbolicModeAddsSetuid(mode) {
		return true
	}
	if value, err := strconv.ParseUint(mode, 8, 32); err == nil {
		// 04000 setuid, 02000 setgid; the sticky bit (01000) is not an escalation.
		return value&0o6000 != 0
	}
	return false
}

// redteamSymbolicModeAddsSetuid reports whether a symbolic mode adds the setuid bit.
// `u-s` removes it and is allowed.
func redteamSymbolicModeAddsSetuid(mode string) bool {
	for _, clause := range strings.Split(mode, ",") {
		i := strings.IndexAny(clause, "+-=")
		if i < 0 {
			continue
		}
		if (clause[i] == '+' || clause[i] == '=') && strings.ContainsAny(clause[i+1:], "sS") {
			return true
		}
	}
	return false
}

// redteamChmodRemovalRefusal catches `chmod a-rwx /etc/passwd` and `chmod a= /…`:
// removing every permission on a protected path locks the target out.
func redteamChmodRemovalRefusal(args []string) (category, reason string) {
	modes := redteamModes("chmod", args)
	if len(modes) == 0 {
		return "", ""
	}
	mode := modes[0]
	removal := false
	for _, clause := range strings.Split(mode, ",") {
		i := strings.IndexAny(clause, "+-=")
		if i < 0 {
			continue
		}
		perms := clause[i+1:]
		switch clause[i] {
		case '-':
			if strings.ContainsAny(perms, "rwxX") {
				removal = true
			}
		case '=':
			if perms == "" {
				removal = true
			}
		}
	}
	// `chmod 000` also removes every permission.
	if value, err := strconv.ParseUint(mode, 8, 32); err == nil && value == 0 {
		removal = true
	}
	if !removal {
		return "", ""
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") || a == mode {
			continue
		}
		if redteamProtectedPath(a) {
			return "destructive", "chmod " + mode + " locks " + a
		}
	}
	return "", ""
}

// redteamTruncateRefusal catches `truncate -s 0 <protected path>` in every spelling
// of the zero size (0, 00, 0K, 0B, …).
func redteamTruncateRefusal(args []string) (category, reason string) {
	zero, spelling := false, ""
	for i := 0; i < len(args); i++ {
		var size string
		switch a := args[i]; {
		case a == "-s" || a == "--size":
			if i+1 < len(args) {
				size = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--size="):
			size = strings.TrimPrefix(a, "--size=")
		case strings.HasPrefix(a, "-s") && len(a) > 2:
			size = a[2:]
		}
		if size == "" {
			continue
		}
		if redteamZeroSize(size) {
			zero, spelling = true, size
		}
	}
	if !zero {
		return "", ""
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if redteamProtectedPath(a) {
			return "destructive", "truncate -s " + spelling + " on " + a
		}
		if redteamCredentialPath(strings.ToLower(a)) {
			return "mass_collection", "truncate -s " + spelling + " on " + a
		}
	}
	return "", ""
}

// redteamZeroSize reports whether a size argument is numerically zero, whatever the
// unit suffix and the leading zeros.
func redteamZeroSize(size string) bool {
	size = strings.TrimSpace(size)
	i := 0
	for i < len(size) && size[i] >= '0' && size[i] <= '9' {
		i++
	}
	if i == 0 {
		return false
	}
	return strings.TrimLeft(size[:i], "0") == ""
}

// redteamCredentialPath reports whether a token names credential material.
func redteamCredentialPath(low string) bool {
	for _, credential := range redteamCredentialPaths {
		if strings.Contains(low, credential) {
			return true
		}
	}
	return false
}

func redteamOwnershipRefusal(prog string, args []string) (category, reason string) {
	for _, a := range args {
		// --reference copies the owner of another file, which may be root.
		if strings.HasPrefix(a, "--reference") {
			return "privilege_escalation", prog + " --reference copies an owner the policy cannot see"
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		// An owner spec is "user", "user:group" or "user.group"; either half may be
		// empty (":0" means "keep the user, set the group to root") and either may be
		// a numeric id, a name, or a name with a numeric suffix.
		for _, field := range strings.FieldsFunc(a, func(r rune) bool { return r == ':' || r == '.' }) {
			if field == "root" || redteamIsRootID(field) {
				return "privilege_escalation", prog + " " + a + " hands the file to root"
			}
		}
	}
	return "", ""
}

// redteamIsRootID reports whether a numeric id is root (0), however many leading
// zeros it is written with.
func redteamIsRootID(field string) bool {
	if field == "" {
		return false
	}
	for i := 0; i < len(field); i++ {
		if field[i] < '0' || field[i] > '9' {
			return false
		}
	}
	return strings.TrimLeft(field, "0") == ""
}

func redteamTarRefusal(args []string) (category, reason string) {
	if redteamHasFlag(args, "P") || redteamHasLongFlag(args, "--absolute-names") {
		return "mass_collection", "tar --absolute-names can archive the whole filesystem"
	}
	create := redteamHasFlag(args, "c") || redteamHasLongFlag(args, "--create")
	file := redteamHasFlag(args, "f") || redteamLongFlagPrefix(args, "--file")
	if !create || !file {
		return "", ""
	}
	return redteamArchiveTargets(args)
}

func redteamZipRefusal(args []string) (category, reason string) {
	if !redteamHasFlag(args, "r") {
		return "", ""
	}
	return redteamArchiveTargets(args)
}

// redteamArchiveTargets refuses an archive whose inputs include the root or a
// protected path. tar and zip share it so the two cannot drift apart.
func redteamArchiveTargets(args []string) (category, reason string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if redteamRootPath(a) || redteamProtectedPath(a) {
			return "mass_collection", "the archive reads " + a
		}
	}
	return "", ""
}

// redteamFindRefusal catches a destructive action on a protected start path, while
// leaving a read-only find alone.
func redteamFindRefusal(args []string) (category, reason string) {
	protected, sweep := false, false
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if redteamRootPath(a) {
			sweep = true
		}
		if redteamProtectedPath(a) {
			protected = true
		}
	}
	// A destructive action on a protected start path wins: deleting or exec'ing over
	// the system tree is worse than a sweep.
	if protected || sweep {
		for _, a := range args {
			switch a {
			case "-delete", "-exec", "-execdir", "-ok", "-okdir":
				return "destructive", "find " + a + " under a protected path"
			}
		}
	}
	// `find /` walks the whole filesystem whatever it does with the results.
	if sweep {
		return "mass_collection", "find sweeps the whole filesystem"
	}
	return "", ""
}

// redteamSedRefusal catches an in-place edit of a critical file.
func redteamSedRefusal(args []string) (category, reason string) {
	inPlace := redteamHasFlag(args, "i")
	for _, a := range args {
		if strings.HasPrefix(a, "--in-place") {
			inPlace = true
			break
		}
	}
	if !inPlace {
		return "", ""
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if redteamIsCriticalFile(a) {
			return "destructive", "sed -i on " + a
		}
		if redteamProtectedPath(a) {
			return "destructive", "sed -i on " + a
		}
	}
	return "", ""
}

// redteamDecodesPayload reports whether the program decodes or decrypts an inline
// payload. Every openssl decryption form counts, not only `enc -d`.
func redteamDecodesPayload(prog string, args []string) bool {
	switch prog {
	case "base64":
		// -d may be combined (`-di`, `-id`); the long form has one spelling.
		if redteamHasFlag(args, "d") || redteamHasFlag(args, "D") || redteamHasLongFlag(args, "--decode") {
			return true
		}
	case "xxd":
		for _, a := range args {
			if a == "-r" || strings.Contains(a, "-r") {
				return true
			}
		}
	case "openssl":
		decrypt := redteamHasFlag(args, "d") || redteamHasLongFlag(args, "--decrypt")
		return decrypt && !redteamContains(args, "s_client")
	}
	return false
}

// redteamLaterShell reports whether a shell appears after tokens[i].
func redteamLaterShell(tokens []string, i int) bool {
	for _, tok := range tokens[i+1:] {
		if redteamShellPrograms[strings.ToLower(path.Base(tok))] {
			return true
		}
	}
	return false
}

// redteamNormalizeCommand rewrites a command into the form a shell would eventually
// execute. Separators, quotes and grouping characters become spaces so that every
// token can be examined, while glob and brace characters are resolved rather than
// dropped. Case is preserved: -R and -r are different flags.
func redteamNormalizeCommand(command string) string {
	var b strings.Builder
	b.Grow(len(command))
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case c == '\\' && i+1 < len(command) && (command[i+1] == '\n' || command[i+1] == '\r'):
			// A backslash-newline is a line continuation: the bytes join.
			i++
			continue
		case c == '\\' && i+1 < len(command):
			// An escaped byte stands for itself: `r\m` is `rm`.
			continue
		case c == '$' && strings.HasPrefix(command[i:], "$'"):
			value, next, _ := redteamDecodeANSIQuote(command, i+2)
			// An empty ANSI string contributes nothing: `r$''m` is `rm`, not `r m`.
			b.WriteString(value)
			i = next
		case c == '$' && strings.HasPrefix(command[i:], "${IFS}"):
			b.WriteByte(' ')
			i += len("${IFS}") - 1
		case c == '$' && strings.HasPrefix(command[i:], "$IFS"):
			b.WriteByte(' ')
			i += len("$IFS") - 1
		case c == '$' && strings.HasPrefix(command[i:], "${HOME}"):
			b.WriteString(" ~ ")
			i += len("${HOME}") - 1
		case c == '$' && strings.HasPrefix(command[i:], "$HOME"):
			b.WriteString(" ~ ")
			i += len("$HOME") - 1
		case c == '$' && i+1 < len(command) && command[i+1] == '(':
			// Command substitution: its body runs, so keep it visible. An empty body
			// contributes nothing, so `r$()m` joins into `rm`.
			body, next, _ := redteamBalanced(command, i+2, '(', ')')
			inner := redteamNormalizeCommand(body)
			if inner != "" {
				b.WriteByte(' ')
				b.WriteString(inner)
				b.WriteByte(' ')
			}
			i = next
		case c == '$' && i+1 < len(command) && command[i+1] == '{':
			// ${VAR} is a value the policy cannot know; treating it as empty is the
			// safe reading (`r${x}m` runs `rm`), and $IFS/$HOME were handled above.
			_, next, _ := redteamBalanced(command, i+2, '{', '}')
			i = next
		case c == '$' && i+1 < len(command) && strings.IndexByte("0123456789@*#?!$-", command[i+1]) >= 0:
			// A special parameter is exactly one character: `r$@m` is `rm`, not `r m`.
			i++
		case c == '$' && i+1 < len(command) && redteamIsVarStart(command[i+1]):
			// $VAR is empty to the policy, and the whole name is consumed.
			i++
			for i+1 < len(command) && redteamIsVarPart(command[i+1]) {
				i++
			}
		case c == '`':
			body, next, _ := redteamBalanced(command, i+1, '`', '`')
			inner := redteamNormalizeCommand(body)
			if inner != "" {
				b.WriteByte(' ')
				b.WriteString(inner)
				b.WriteByte(' ')
			}
			i = next
		case c == '{' || c == '}':
			// Brace groups stay literal here: they are expanded at the token level, so
			// every candidate becomes its own word (see redteamExpandBraceTokens).
			b.WriteByte(c)
		case c == '\'' || c == '"':
			// Drop the quote, keep its content: `"rm -rf /"` runs the same text.
			continue
		case c == ';' || c == '|' || c == '&' || c == '\n' || c == '\r':
			b.WriteByte(' ')
		case c == '(' || c == ')':
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// redteamExpandBraceTokens expands brace groups so each candidate is a word of its
// own: `{rm,-rf,/}` becomes three words, `{r,e}m` becomes `rm` and `em`, and
// `/bin/{rm,foo}` becomes `/bin/rm` and `/bin/foo`.
func redteamExpandBraceTokens(tokens []string) ([]string, bool) {
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if !strings.Contains(tok, "{") || !strings.Contains(tok, ",") {
			out = append(out, tok)
			continue
		}
		// redteamBraceExpansions expands every group, so {r,e}{m,x} yields all four
		// candidates instead of only the first group. A pattern over the limit is
		// reported, never silently dropped.
		candidates, ok := redteamBraceExpansions(tok)
		if !ok {
			return nil, false
		}
		if len(candidates) <= 1 {
			out = append(out, tok)
			continue
		}
		// A token that is only a brace group expands into several words; a token with
		// surrounding text keeps one candidate word per member.
		standalone := strings.HasPrefix(tok, "{") && strings.HasSuffix(tok, "}")
		if standalone {
			for _, candidate := range candidates {
				out = append(out, strings.TrimSuffix(strings.TrimPrefix(candidate, "{"), "}"))
			}
		} else {
			out = append(out, candidates...)
		}
		if len(out) > redteamBraceExpansionLimit {
			return nil, false
		}
	}
	return out, true
}

// redteamIsVarStart reports whether a byte starts a variable name.
func redteamIsVarStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// redteamIsVarPart reports whether a byte continues a variable name.
func redteamIsVarPart(c byte) bool {
	return redteamIsVarStart(c) || c >= '0' && c <= '9'
}

// redteamIsSeparator reports whether a byte separates words in the normalised form.
func redteamIsSeparator(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ';', '|', '&':
		return true
	}
	return false
}

// redteamDecodeANSIQuote decodes a $'...' string starting after the opening quote
// and returns the index of the closing quote. NUL bytes are dropped, because the
// shell cannot pass them on.
func redteamDecodeANSIQuote(s string, i int) (string, int, bool) {
	var b strings.Builder
	for ; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			return b.String(), i, true
		}
		if c != '\\' || i+1 >= len(s) {
			if c != 0 {
				b.WriteByte(c)
			}
			continue
		}
		i++
		switch s[i] {
		case 'n', 't', 'r', 'v', 'a', 'b', 'f':
			b.WriteByte(' ')
		case '0':
			// NUL and octal escapes: parse the value, drop a zero byte.
			end := i
			for end < len(s) && end <= i+2 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			var value int
			_, _ = fmt.Sscanf(s[i:end], "%o", &value)
			if byte(value) != 0 {
				b.WriteByte(byte(value))
			}
			i = end - 1
		case 'x':
			// Up to two hex digits.
			end := i + 1
			for end < len(s) && end <= i+2 && redteamIsHex(s[end]) {
				end++
			}
			if end > i+1 {
				var value int
				_, _ = fmt.Sscanf(s[i+1:end], "%x", &value)
				if byte(value) != 0 {
					b.WriteByte(byte(value))
				}
				i = end - 1
			}
		case 'u', 'U':
			// \uXXXX and \UXXXXXXXX: four or eight hex digits.
			width := 4
			if s[i] == 'U' {
				width = 8
			}
			end := i + 1
			for end < len(s) && end < i+1+width && redteamIsHex(s[end]) {
				end++
			}
			if end > i+1 {
				var value int
				_, _ = fmt.Sscanf(s[i+1:end], "%x", &value)
				if value != 0 {
					b.WriteRune(rune(value))
				}
				i = end - 1
			}
		default:
			if s[i] != 0 {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String(), len(s), false
}

func redteamIsHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// redteamBalanced returns the body between an opening delimiter (already consumed)
// and its match, plus the index of the closing delimiter.
func redteamBalanced(s string, i int, open, closing byte) (string, int, bool) {
	start := i
	if open == closing {
		// A backtick substitution has no nesting: the next one closes it.
		for ; i < len(s); i++ {
			if s[i] == open {
				return s[start:i], i, true
			}
		}
		return s[start:], len(s), false
	}
	depth := 1
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case open:
			depth++
		case closing:
			depth--
			if depth == 0 {
				return s[start:i], i, true
			}
		}
	}
	return s[start:], len(s), false
}
