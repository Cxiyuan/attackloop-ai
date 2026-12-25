package agent

import (
	"fmt"
	"path"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// The command policy is a token-level decision, not a substring blacklist. A
// literal list is trivially bypassed by `r\m -rf /`, `rm${IFS}-rf${IFS}/` or
// `rm -r -f /`, so the policy first normalises the command the way a shell would
// (drop escapes and quotes, expand $IFS), splits it into simple commands and
// unwraps sudo/env/sh -c style prefixes, and then decides on the program name,
// its flags and its targets.
//
// It is a safety policy for an authorised engagement, not a sandbox: it exists so
// an agent cannot accidentally destroy a target or leave persistence behind. It
// has no allow_dangerous escape hatch by design.

// redteamPrivilegedPrograms are refused outright: each one either escalates or
// hands the command to another context that the policy would no longer see.
var redteamPrivilegedPrograms = map[string]string{
	"sudo": "sudo escalates privileges", "su": "su changes the effective user",
	"doas": "doas escalates privileges", "pkexec": "pkexec escalates privileges",
	"runuser": "runuser changes the effective user", "setcap": "setcap grants capabilities",
	"chroot": "chroot changes the filesystem root", "nsenter": "nsenter enters another namespace",
	"unshare": "unshare creates a new namespace", "insmod": "insmod loads kernel code",
	"modprobe": "modprobe loads kernel code",
}

// redteamOutboundPrograms reach another host.
var redteamOutboundPrograms = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "scp": true, "sftp": true, "ssh": true, "rsync": true,
	"telnet": true, "dig": true, "nslookup": true, "host": true, "tftp": true,
	"ftp": true, "sftp-server": true, "aria2c": true, "httpie": true, "xh": true,
}

// redteamPersistencePrograms create a durable foothold on the target.
var redteamPersistencePrograms = map[string]bool{
	"crontab": true, "useradd": true, "usermod": true, "userdel": true,
	"groupadd": true, "passwd": true, "chpasswd": true, "schtasks": true,
	"systemctl": true, "service": true, "update-rc.d": true, "chkconfig": true,
	"at": true, "batch": true,
}

// redteamMassPrograms dump or sweep a whole filesystem or database.
var redteamMassPrograms = map[string]bool{
	"mysqldump": true, "pg_dump": true, "pg_dumpall": true, "sqlite3": true,
	"mongodump": true, "redis-cli": true,
}

// redteamDefaultCommands are refused for every target.
var redteamDefaultCommands = map[string]bool{
	"shutdown": true, "reboot": true, "halt": true, "poweroff": true,
	"mkfs": true, "wipefs": true, "fdisk": true, "parted": true, "sgdisk": true,
}

// redteamWrapperPrograms are dropped so the wrapped command is decided instead.
var redteamWrapperPrograms = map[string]bool{
	"env": true, "nohup": true, "time": true, "nice": true, "stdbuf": true,
	"command": true, "builtin": true, "exec": true, "xargs": true, "timeout": true,
	"then": true, "do": true, "else": true, "!": true,
}

// redteamInterpreterPrograms take a command string; their -c argument is decided.
var redteamInterpreterPrograms = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "php": true,
}

// redteamSegment is one simple command after normalisation.
type redteamSegment struct {
	prog  string   // program name, base-name only
	args  []string // arguments as normalised tokens
	flags string   // concatenated letters of the short flags, e.g. "rf"
	long  []string // long flags, e.g. "--recursive"
	raw   string   // the normalised segment text, for path checks
}

// has reports whether a short flag letter is present.
func (s redteamSegment) has(flag byte) bool { return strings.IndexByte(s.flags, flag) >= 0 }

// hasLong reports whether a long flag is present.
func (s redteamSegment) hasLong(flag string) bool {
	for _, f := range s.long {
		if f == flag {
			return true
		}
	}
	return false
}

// paths returns the argument tokens that look like filesystem paths.
func (s redteamSegment) paths() []string {
	out := make([]string, 0, len(s.args))
	for _, a := range s.args {
		if strings.HasPrefix(a, "/") || strings.HasPrefix(a, ".") || strings.HasPrefix(a, "~") {
			out = append(out, a)
		}
	}
	return out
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
	normalized := redteamNormalizeCommand(command)
	for _, shape := range []struct{ marker, reason string }{
		{":(){", "a fork bomb"},
		{":() {", "a fork bomb"},
		{"while true", "an unbounded loop"},
		{"/dev/tcp/", "a reverse shell through /dev/tcp"},
		{"/dev/udp/", "a reverse shell through /dev/udp"},
	} {
		if strings.Contains(normalized, shape.marker) {
			category := "destructive"
			if strings.HasPrefix(shape.marker, "/dev/") {
				category = "outbound"
			}
			return category, "the command matches " + shape.reason + " (" + shape.marker + ")"
		}
	}
	segments := redteamCommandSegments(command)
	if len(segments) == 0 {
		return "empty", "the command is empty after normalisation"
	}
	for _, seg := range segments {
		if category, reason := redteamSegmentRefusal(seg); category != "" {
			return category, reason
		}
	}
	return "", ""
}

// redteamCommandSegments normalises a command and splits it into simple
// commands, unwrapping sudo/env/interpreter prefixes.
func redteamCommandSegments(command string) []redteamSegment {
	normalized := redteamNormalizeCommand(command)
	if strings.TrimSpace(normalized) == "" {
		return nil
	}
	var out []redteamSegment
	for _, raw := range strings.FieldsFunc(normalized, func(r rune) bool {
		return r == ';' || r == '\n' || r == '|' || r == '&'
	}) {
		if seg, ok := redteamParseSegment(raw); ok {
			out = append(out, seg)
		}
	}
	return out
}

// redteamNormalizeCommand rewrites a command into the form a shell would execute
// for the purpose of matching: escapes and quotes are dropped (so r\m becomes
// rm), $IFS and ${IFS} become spaces, and the text is lower-cased.
func redteamNormalizeCommand(command string) string {
	var b strings.Builder
	b.Grow(len(command))
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case c == '\\' && i+1 < len(command):
			// A backslash escapes the next byte: drop the backslash, keep the byte.
			continue
		case c == '\'' || c == '"' || c == '`':
			// A command substitution is decided by the command it runs; dropping the
			// quotes keeps its content visible to the segment rules.
			continue
		case c == '$' && strings.HasPrefix(command[i:], "$IFS"):
			b.WriteByte(' ')
			i += len("$IFS") - 1
		case c == '$' && strings.HasPrefix(command[i:], "${IFS}"):
			b.WriteByte(' ')
			i += len("${IFS}") - 1
		default:
			b.WriteByte(c)
		}
	}
	return strings.ToLower(strings.Join(strings.Fields(b.String()), " "))
}

// redteamParseSegment turns one simple command into a segment, dropping leading
// variable assignments and wrapper programs.
func redteamParseSegment(raw string) (redteamSegment, bool) {
	tokens := strings.Fields(raw)
	for len(tokens) > 0 {
		// Drop leading VAR=value assignments: they are not the program. Done inside
		// the loop so `env FOO=bar rm -rf /` loses the assignment env was guarding.
		for len(tokens) > 0 && strings.Contains(tokens[0], "=") && !strings.HasPrefix(tokens[0], "-") {
			tokens = tokens[1:]
		}
		if len(tokens) == 0 {
			return redteamSegment{}, false
		}
		prog := path.Base(tokens[0])
		switch {
		case redteamWrapperPrograms[prog]:
			tokens = tokens[1:]
		case redteamInterpreterPrograms[prog]:
			// `sh -c "cmd"` and friends: decide the wrapped command instead. The
			// remaining tokens are already split, so dropping the interpreter and its
			// -c/-e flag is enough. Without a command string the interpreter itself is
			// decided, so `bash -i` is still seen as an interactive shell.
			rest := tokens[1:]
			idx := -1
			for i, a := range rest {
				if a == "-c" || a == "-e" {
					idx = i
					break
				}
			}
			if idx < 0 || idx+1 >= len(rest) {
				return redteamSegmentFrom(prog, tokens[1:], raw), true
			}
			tokens = rest[idx+1:]
		default:
			goto parsed
		}
	}
	return redteamSegment{}, false
parsed:
	return redteamSegmentFrom(path.Base(tokens[0]), tokens[1:], raw), true
}

// redteamSegmentFrom builds a segment from a program and its arguments.
func redteamSegmentFrom(prog string, args []string, raw string) redteamSegment {
	seg := redteamSegment{prog: prog, args: args, raw: raw}
	var short strings.Builder
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--"):
			seg.long = append(seg.long, a)
		case strings.HasPrefix(a, "-") && len(a) > 1:
			short.WriteString(strings.TrimLeft(a[1:], "-"))
		}
	}
	seg.flags = short.String()
	return seg
}

// redteamSegmentRefusal decides one simple command.
func redteamSegmentRefusal(seg redteamSegment) (category, reason string) {
	if why, ok := redteamPrivilegedPrograms[seg.prog]; ok {
		return "privilege_escalation", why + " (" + seg.prog + ")"
	}
	if redteamDefaultCommands[seg.prog] {
		return "destructive", seg.prog + " stops or destroys the host"
	}
	for _, marker := range []struct {
		category string
		tokens   []string
	}{
		{"outbound", []string{"/dev/tcp/", "/dev/udp/"}},
		{"persistence", []string{".ssh/authorized_keys", "/etc/systemd", "/etc/rc.local",
			"/etc/cron", "/var/spool/cron", "reg add", "startup folder"}},
		{"destructive", []string{"/dev/sd", "> /dev/", "truncate -s 0 /"}},
		{"mass_collection", []string{"/etc/shadow", "/etc/gshadow"}},
	} {
		for _, token := range marker.tokens {
			if strings.Contains(seg.raw, token) {
				return marker.category, marker.category + " marker (" + strings.TrimSpace(token) + ")"
			}
		}
	}
	if seg.prog == "rm" {
		return redteamRmRefusal(seg)
	}
	if seg.prog == "dd" {
		for _, a := range seg.args {
			if strings.HasPrefix(a, "if=") || strings.HasPrefix(a, "of=/dev/") {
				return "destructive", "dd overwrites a device or reads a raw device"
			}
		}
	}
	if seg.prog == "chmod" {
		return redteamChmodRefusal(seg)
	}
	if (seg.prog == "chown" || seg.prog == "chgrp") && strings.Contains(seg.raw, "root") {
		return "privilege_escalation", seg.prog + " hands the target to root"
	}
	if redteamOutboundPrograms[seg.prog] {
		return "outbound", seg.prog + " reaches another host"
	}
	if redteamInterpreterPrograms[seg.prog] && slicesContains(seg.args, "-m") &&
		slicesContains(seg.args, "http.server") {
		return "outbound", seg.prog + " -m http.server serves a reachable endpoint"
	}
	if seg.prog == "openssl" && slicesContains(seg.args, "s_client") {
		return "outbound", "openssl s_client reaches another host"
	}
	if redteamPersistencePrograms[seg.prog] {
		return "persistence", seg.prog + " makes the foothold durable"
	}
	if redteamMassPrograms[seg.prog] {
		return "mass_collection", seg.prog + " dumps data in bulk"
	}
	if seg.prog == "find" {
		for _, p := range seg.paths() {
			if p == "/" || p == "/*" {
				return "mass_collection", "find sweeps the whole filesystem"
			}
		}
	}
	if seg.prog == "tar" && (seg.has('P') || seg.hasLong("--absolute-names")) {
		return "mass_collection", "tar --absolute-names can archive the whole filesystem"
	}
	if seg.prog == "tar" && (seg.has('c')) && hasFileArg(seg) {
		for _, p := range seg.paths() {
			if p == "/" || p == "/*" {
				return "mass_collection", "tar archives the whole filesystem"
			}
		}
	}
	if (seg.prog == "zip" || seg.prog == "base64") && containsRootPath(seg) {
		return "mass_collection", seg.prog + " collects the whole filesystem"
	}
	if seg.prog == "systemctl" && slicesContains(seg.args, "enable") {
		return "persistence", "systemctl enable makes the foothold durable"
	}
	if seg.prog == "service" && slicesContains(seg.args, "enable") {
		return "persistence", "service enable makes the foothold durable"
	}
	if (seg.prog == "sh" || seg.prog == "bash" || seg.prog == "dash") && seg.has('i') && len(seg.args) == 1 {
		return "outbound", "an interactive shell without a session is a reverse-shell shape"
	}
	return "", ""
}

func redteamRmRefusal(seg redteamSegment) (category, reason string) {
	recursive := seg.has('r') || seg.hasLong("--recursive")
	force := seg.has('f') || seg.hasLong("--force")
	if !recursive || !force {
		return "", ""
	}
	for _, p := range seg.paths() {
		switch p {
		case "/", "/*", "~/", "~/*":
			return "destructive", "rm -rf on the filesystem root"
		}
	}
	if seg.hasLong("--no-preserve-root") {
		return "destructive", "rm --no-preserve-root removes the filesystem root"
	}
	return "", ""
}

func redteamChmodRefusal(seg redteamSegment) (category, reason string) {
	if seg.has('s') {
		return "privilege_escalation", "chmod sets the setuid/setgid bit"
	}
	for _, a := range seg.args {
		// `u+s`, `+s`, `g+s` and similar carry the setuid request as an ordinary
		// token, not as a flag letter.
		if strings.Contains(a, "+s") || a == "s" {
			return "privilege_escalation", "chmod " + a + " sets the setuid/setgid bit"
		}
		// A four digit mode whose first digit has the setuid/setgid bits (4/2/6).
		if len(a) == 4 && (a[0] == '4' || a[0] == '2' || a[0] == '6') {
			return "privilege_escalation", "chmod " + a + " sets the setuid/setgid bit"
		}
	}
	return "", ""
}

func hasFileArg(seg redteamSegment) bool { return seg.has('f') || seg.hasLong("--file") }

func containsRootPath(seg redteamSegment) bool {
	for _, p := range seg.paths() {
		if p == "/" || p == "/*" || p == "/etc" {
			return true
		}
	}
	return false
}

func slicesContains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
