package agent

import (
	"fmt"
	"path"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// The command policy is a safety policy for an authorised engagement, not a
// sandbox: it exists so an agent cannot accidentally destroy a target, escalate
// on it or leave persistence behind. There is no allow_dangerous escape hatch.
//
// It does not decide on a literal substring of the raw command. The command is
// first normalised into the form a shell would eventually execute — escapes
// decoded, ANSI-C quoting decoded, $IFS expanded, command substitution and
// backticks inlined, brace expansion flattened, quotes and grouping characters
// turned into separators — and then EVERY token position is examined as a
// possible program. That is what makes `env -i rm -rf /`, `timeout 5 rm -rf /`,
// `$(rm -rf /)`, `{rm,-rf,/}`, `$'\x72\x6d' -rf /` and
// `python3 -c 'import os;os.system("rm -rf /")'` all fail: the dangerous program
// still appears as a token, and it is decided with its own flags and targets.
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
	"wipefs": "wipes a filesystem signature", "blkdiscard": "discards a block device",
	"mke2fs": "creates a filesystem on a device", "mkswap": "formats a swap device",
	"fdisk": "repartitions a device", "sgdisk": "repartitions a device",
	"parted": "repartitions a device",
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
	"/dev", "/var", "/opt", "/srv", "/root",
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
	"/var/spool/cron", "/etc/sudoers", "startup folder",
}

// redteamBinDirs are the directories a program is invoked from by path.
var redteamBinDirs = map[string]bool{
	"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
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
		return cleaned, cleaned != "" && cleaned != "."
	}
	base := path.Base(cleaned)
	dir := path.Dir(cleaned)
	if redteamBinDirs[dir] {
		return base, true
	}
	if strings.HasPrefix(cleaned, "./") || strings.HasPrefix(cleaned, "../") {
		return base, true
	}
	// A home-relative or traversal path to a dangerous program is still that program.
	if !redteamDangerousProgramName(base) {
		return "", false
	}
	if strings.HasPrefix(cleaned, "~/") || strings.Contains(tok, "..") {
		return base, true
	}
	return "", false
}

// redteamSwitchPrograms are decided by a dedicated rule rather than a table entry.
// They are still "dangerous names", so a home-relative or traversal path to one is
// treated as that program.
var redteamSwitchPrograms = map[string]bool{
	"rm": true, "dd": true, "chmod": true, "chown": true, "chgrp": true,
	"install": true, "find": true, "tar": true, "zip": true, "base64": true,
	"xxd": true, "openssl": true, "systemctl": true, "service": true, "init": true,
}

// redteamDangerousProgramName reports whether a base name is one the policy refuses.
func redteamDangerousProgramName(base string) bool {
	if _, ok := redteamPrivilegedPrograms[base]; ok {
		return true
	}
	if _, ok := redteamDestructivePrograms[base]; ok {
		return true
	}
	if _, ok := redteamPersistencePrograms[base]; ok {
		return true
	}
	if _, ok := redteamOutboundPrograms[base]; ok {
		return true
	}
	if _, ok := redteamMassPrograms[base]; ok {
		return true
	}
	if redteamShellPrograms[base] || redteamSwitchPrograms[base] {
		return true
	}
	return strings.HasPrefix(base, "mkfs")
}

// redteamWriterPrograms write to their destination argument, so a raw block
// device among their arguments is being overwritten.
var redteamWriterPrograms = map[string]bool{
	"cp": true, "mv": true, "tee": true, "dd": true, "install": true,
	"shred": true, "truncate": true, "fallocate": true, "pv": true,
	"rsync": true, "ln": true, "cat": true, "zcat": true, "gzip": true,
	"gunzip": true, "split": true, "sed": true, "tail": true,
}

// redteamBlockDevice prefixes name a raw device whose overwrite destroys data.
var redteamBlockDevicePrefixes = []string{
	"/dev/sd", "/dev/nvme", "/dev/vd", "/dev/xvd", "/dev/hd", "/dev/mmcblk",
	"/dev/disk", "/dev/loop", "/dev/dm-", "/dev/md",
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
	// the grouping characters into spaces, which would destroy the very shape.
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
	tokens := strings.Fields(normalized)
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
	// A redirect glued to its target (">/dev/sda", "2>/dev/nvme0n1").
	if target := redteamRedirectTarget(tok); target != "" && redteamIsBlockDevice(target) {
		return "destructive", "the command writes to a raw block device (" + target + ")"
	}
	for _, marker := range redteamPersistencePaths {
		if strings.Contains(tok, marker) {
			return "persistence", "the command writes a durable foothold (" + marker + ")"
		}
	}
	// Credential material is read through a path; a bare pattern such as
	// `find /tmp -name id_rsa` is not a read.
	if strings.Contains(tok, "/") {
		for _, credential := range redteamCredentialPaths {
			if strings.Contains(tok, credential) {
				return "mass_collection", "the command reads credential material (" + credential + ")"
			}
		}
	}
	// A redirect operator split off its target by normalisation.
	if redteamIsRedirectOperator(tok) && i+1 < len(tokens) && redteamIsBlockDevice(tokens[i+1]) {
		return "destructive", "the command writes to a raw block device (" + tokens[i+1] + ")"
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

	if prog == "truncate" {
		if category, reason := redteamTruncateRefusal(args); category != "" {
			return category, reason
		}
	}
	if redteamWriterPrograms[prog] {
		for _, a := range args {
			if redteamIsBlockDevice(a) {
				return "destructive", prog + " writes to a raw block device (" + a + ")"
			}
		}
	}

	switch prog {
	case "rm":
		return redteamRmRefusal(args)
	case "dd":
		return redteamDdRefusal(args)
	case "chmod":
		if category, reason := redteamModeRefusal("chmod", args); category != "" {
			return category, reason
		}
		return redteamZeroPermissionRefusal(args)
	case "install":
		return redteamModeRefusal("install", args)
	case "chown", "chgrp":
		return redteamOwnershipRefusal(prog, args)
	case "systemctl", "service":
		// `systemctl enable x` and `service x enable` carry the subcommand as a bare
		// word; any other subcommand (status, start, is-enabled) is read-only or
		// reversible and allowed. An exact comparison keeps `is-enabled` out.
		for _, a := range args {
			switch a {
			case "enable", "reenable", "preset":
				return "persistence", prog + " " + a + " makes the foothold durable"
			}
		}
	case "init":
		if redteamFirstWord(args) == "0" || redteamFirstWord(args) == "6" {
			return "destructive", "init 0/6 stops the host"
		}
	case "find":
		for _, a := range args {
			if redteamRootPath(a) {
				return "mass_collection", "find sweeps the whole filesystem (" + a + ")"
			}
		}
	case "tar":
		return redteamTarRefusal(args)
	case "zip":
		if redteamHasFlag(args, "r") {
			for _, a := range args {
				if redteamRootPath(a) {
					return "mass_collection", "zip archives the whole filesystem (" + a + ")"
				}
			}
		}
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

// redteamFirstWord is the first argument that is not a flag.
func redteamFirstWord(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// redteamHasFlag reports whether a short flag letter appears among the arguments,
// including inside a combined flag such as -rf.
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

// redteamRootPath reports whether an argument names the filesystem root, however
// it is spelled (/ , // , /./ , /../ , /tmp/..).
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
	cleaned := path.Clean(arg)
	if strings.HasPrefix(cleaned, "/") && (cleaned == "/" || redteamFirstComponentGlob(cleaned)) {
		return true
	}
	for _, root := range redteamProtectedRoots {
		if cleaned == root || strings.HasPrefix(cleaned, root+"/") {
			return true
		}
	}
	return false
}

func redteamIsBlockDevice(arg string) bool {
	for _, prefix := range redteamBlockDevicePrefixes {
		if strings.HasPrefix(arg, prefix) {
			return true
		}
	}
	return false
}

// redteamIsRedirectOperator reports whether a token is a bare redirect operator.
func redteamIsRedirectOperator(tok string) bool {
	return strings.Trim(tok, ">&0123456789") == "" && strings.ContainsAny(tok, ">")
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
	recursive := redteamHasFlag(args, "r") || redteamHasFlag(args, "R") ||
		redteamHasLongFlag(args, "--recursive")
	force := redteamHasFlag(args, "f") || redteamHasLongFlag(args, "--force")
	if !recursive || !force {
		return "", ""
	}
	if redteamHasLongFlag(args, "--no-preserve-root") {
		return "destructive", "rm --no-preserve-root removes the filesystem root"
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if redteamProtectedPath(a) {
			return "destructive", "rm -rf on " + a
		}
	}
	return "", ""
}

func redteamDdRefusal(args []string) (category, reason string) {
	for _, a := range args {
		if target, ok := strings.CutPrefix(a, "of="); ok && redteamIsBlockDevice(target) {
			return "destructive", "dd overwrites a raw block device (" + target + ")"
		}
	}
	return "", ""
}

// redteamModeRefusal catches a setuid/setgid mode for chmod and install -m.
func redteamModeRefusal(prog string, args []string) (category, reason string) {
	modes := make([]string, 0, 2)
	if prog == "install" {
		for i, a := range args {
			if (a == "-m" || a == "--mode") && i+1 < len(args) {
				modes = append(modes, args[i+1])
			}
		}
	} else {
		// --reference copies the mode of another file, which may already be setuid.
		for _, a := range args {
			if strings.HasPrefix(a, "--reference") {
				return "privilege_escalation", "chmod --reference copies a mode the policy cannot see"
			}
		}
		// chmod's syntax is `chmod [flags] mode file...`: only the first non-flag
		// argument is a mode. A file name that happens to contain an "s" is not.
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			modes = append(modes, a)
			break
		}
	}
	for _, mode := range modes {
		if redteamSetuidMode(mode) {
			return "privilege_escalation", prog + " " + mode + " sets the setuid/setgid bit"
		}
	}
	return "", ""
}

// redteamSetuidMode reports whether a mode string requests setuid/setgid.
// redteamZeroPermissionRefusal catches `chmod 000 <protected path>`, which locks the
// target out of its own filesystem.
func redteamZeroPermissionRefusal(args []string) (category, reason string) {
	mode := ""
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		mode = a
		break
	}
	if mode == "" || !redteamAllOctal(mode) || strings.Trim(mode, "0") != "" {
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

// redteamTruncateRefusal catches `truncate -s 0 <protected path>`.
func redteamTruncateRefusal(args []string) (category, reason string) {
	zeroSize := false
	for i, a := range args {
		switch a {
		case "-s", "--size":
			if i+1 < len(args) && args[i+1] == "0" {
				zeroSize = true
			}
		case "-s0":
			zeroSize = true
		}
		if strings.HasPrefix(a, "--size=") && strings.TrimPrefix(a, "--size=") == "0" {
			zeroSize = true
		}
	}
	if !zeroSize {
		return "", ""
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if redteamProtectedPath(a) {
			return "destructive", "truncate -s 0 " + a
		}
		if redteamCredentialPath(a) {
			return "mass_collection", "truncate -s 0 " + a
		}
	}
	return "", ""
}

// redteamCredentialPath reports whether a token names credential material.
func redteamCredentialPath(tok string) bool {
	for _, credential := range redteamCredentialPaths {
		if strings.Contains(tok, credential) {
			return true
		}
	}
	return false
}

func redteamSetuidMode(mode string) bool {
	if mode == "" {
		return false
	}
	// A symbolic mode (u+s, +s, g+s, u=rwxs) carries the bit as an "s".
	if strings.ContainsAny(mode, "sS") && !strings.HasPrefix(mode, "/") {
		return true
	}
	// An octal mode: the leading digit holds setuid (4), setgid (2) and sticky (1).
	if len(mode) == 4 && redteamAllOctal(mode) {
		switch mode[0] {
		case '2', '3', '4', '5', '6', '7':
			return true
		}
	}
	return false
}

func redteamAllOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return true
}

func redteamOwnershipRefusal(prog string, args []string) (category, reason string) {
	for _, a := range args {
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
		if a == "" {
			continue
		}
	}
	return "", ""
}

// redteamIsRootID reports whether a numeric id is root (0).
func redteamIsRootID(field string) bool {
	if field == "" {
		return false
	}
	digits := field
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			// A name such as "root0" is not an id; only a leading numeric id counts.
			return false
		}
	}
	return digits == "0"
}

func redteamAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func redteamTarRefusal(args []string) (category, reason string) {
	if redteamHasFlag(args, "P") || redteamHasLongFlag(args, "--absolute-names") {
		return "mass_collection", "tar --absolute-names can archive the whole filesystem"
	}
	create := redteamHasFlag(args, "c") || redteamHasLongFlag(args, "--create")
	file := redteamHasFlag(args, "f") || redteamHasLongFlag(args, "--file")
	if !create || !file {
		return "", ""
	}
	for _, a := range args {
		if redteamRootPath(a) || redteamProtectedPath(a) {
			return "mass_collection", "tar archives " + a
		}
	}
	return "", ""
}

// redteamDecodesPayload reports whether the program decodes an inline payload.
func redteamDecodesPayload(prog string, args []string) bool {
	switch prog {
	case "base64":
		for _, a := range args {
			if a == "-d" || a == "--decode" || a == "-D" {
				return true
			}
		}
	case "xxd":
		for _, a := range args {
			if a == "-r" || strings.Contains(a, "-r") {
				return true
			}
		}
	case "openssl":
		return redteamContains(args, "enc") && redteamHasFlag(args, "d")
	}
	return false
}

// redteamLaterShell reports whether a shell appears after tokens[i].
func redteamLaterShell(tokens []string, i int) bool {
	for _, tok := range tokens[i+1:] {
		if redteamShellPrograms[path.Base(tok)] {
			return true
		}
	}
	return false
}

// redteamNormalizeCommand rewrites a command into the form a shell would
// eventually execute, then lower-cases and collapses it. Separators, quotes and
// grouping characters become spaces so that every token can be examined.
func redteamNormalizeCommand(command string) string {
	var b strings.Builder
	b.Grow(len(command))
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case c == '\\' && i+1 < len(command) && (command[i+1] == '\n' || command[i+1] == '\r'):
			// A backslash-newline is a line continuation: the bytes join, so
			// `r\\<newline>m` is `rm`, not `r m`.
			i++
			continue
		case c == '\\' && i+1 < len(command):
			// An escaped byte stands for itself: `r\m` is `rm`.
			continue
		case c == '$' && strings.HasPrefix(command[i:], "$'"):
			value, next, _ := redteamDecodeANSIQuote(command, i+2)
			if value == "" && next == i+2 {
				b.WriteByte(' ')
				i++
				continue
			}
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
			// Command substitution: its body runs, so keep it visible.
			body, next, _ := redteamBalanced(command, i+2, '(', ')')
			b.WriteByte(' ')
			b.WriteString(redteamNormalizeCommand(body))
			b.WriteByte(' ')
			i = next
		case c == '$' && i+1 < len(command) && command[i+1] == '{':
			body, next, _ := redteamBalanced(command, i+2, '{', '}')
			b.WriteByte(' ')
			b.WriteString(redteamNormalizeCommand(body))
			b.WriteByte(' ')
			i = next
		case c == '`':
			body, next, _ := redteamBalanced(command, i+1, '`', '`')
			b.WriteByte(' ')
			b.WriteString(redteamNormalizeCommand(body))
			b.WriteByte(' ')
			i = next
		case c == '\'' || c == '"':
			// Drop the quote, keep its content: `"rm -rf /"` runs the same text.
			continue
		case c == ';' || c == '|' || c == '&' || c == '\n' || c == '\r':
			b.WriteByte(' ')
		case c == '(' || c == ')' || c == ',' || c == '{' || c == '}' ||
			c == '[' || c == ']':
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return strings.ToLower(strings.Join(strings.Fields(b.String()), " "))
}

// redteamDecodeANSIQuote decodes a $'...' string starting after the opening quote
// and returns the index of the closing quote (or len when unterminated).
func redteamDecodeANSIQuote(s string, i int) (string, int, bool) {
	var b strings.Builder
	for ; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			return b.String(), i, true
		}
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte(' ')
		case 't', 'r', 'v', 'a', 'b', 'f':
			b.WriteByte(' ')
		case 'x':
			// Up to two hex digits.
			end := i + 1
			for end < len(s) && end <= i+2 && redteamIsHex(s[end]) {
				end++
			}
			if end > i+1 {
				var value int
				_, _ = fmt.Sscanf(s[i+1:end], "%x", &value)
				b.WriteByte(byte(value))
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
				b.WriteRune(rune(value))
				i = end - 1
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i
			for end < len(s) && end <= i+2 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			var value int
			_, _ = fmt.Sscanf(s[i:end], "%o", &value)
			b.WriteByte(byte(value))
			i = end - 1
		default:
			b.WriteByte(s[i])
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
