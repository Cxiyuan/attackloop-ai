package server

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The image installs Playwright from deploy/playwright/package-lock.json and keeps
// the same versions in the Dockerfile ARGs, which this package previously only
// checked against a minimum Chromium floor. The lock is the authoritative pin now:
// the ARG values, the locked package versions and the nested prerelease tree must
// match exactly, and the skill text must name the same versions.
var playwrightPackages = []string{"@playwright/cli", "@playwright/mcp", "playwright"}

// @playwright/mcp 0.0.86 and @playwright/cli 0.1.25 declare this exact
// playwright/playwright-core prerelease. The hoisted copy at
// node_modules/playwright-core is the playwright-core both tools resolve at
// runtime, and the Dockerfile's second Chromium install runs that copy. Bump this
// constant together with the two packages.
const playwrightBundledVersion = "1.66.0-alpha-2026-11-18"

// The Chrome for Testing build recorded in deploy/playwright/browser-lock.env and
// installed by the image's two `playwright install chromium` runs.
const playwrightChromeForTestingVersion = "159.0.8154.6"

// Chromium revision 1255 is the Playwright revision that names
// playwrightChromeForTestingVersion above.
const playwrightChromiumRevision = "1255"

type playwrightLockPackage struct {
	Version      string            `json:"version"`
	Dependencies map[string]string `json:"dependencies"`
}

type playwrightLock struct {
	LockfileVersion int                              `json:"lockfileVersion"`
	Packages        map[string]playwrightLockPackage `json:"packages"`
}

func readPlaywrightLock(t *testing.T) playwrightLock {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "deploy", "playwright", "package-lock.json"))
	if err != nil {
		t.Fatalf("read deploy/playwright/package-lock.json: %v", err)
	}
	var lock playwrightLock
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("parse deploy/playwright/package-lock.json: %v", err)
	}
	return lock
}

func dockerfilePlaywrightPins(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	pins := map[string]string{}
	re := regexp.MustCompile(`(?m)^ARG (PLAYWRIGHT(?:_MCP|_CLI)?_VERSION)=(\S+)\s*$`)
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		if prev, ok := pins[m[1]]; ok && prev != m[2] {
			t.Fatalf("Dockerfile declares %s twice: %s and %s", m[1], prev, m[2])
		}
		pins[m[1]] = m[2]
	}
	for _, name := range []string{"PLAYWRIGHT_MCP_VERSION", "PLAYWRIGHT_CLI_VERSION", "PLAYWRIGHT_VERSION"} {
		if pins[name] == "" {
			t.Fatalf("Dockerfile has no ARG %s", name)
		}
	}
	return pins
}

func dockerfilePinForPackage(pins map[string]string, pkg string) string {
	switch pkg {
	case "@playwright/cli":
		return pins["PLAYWRIGHT_CLI_VERSION"]
	case "@playwright/mcp":
		return pins["PLAYWRIGHT_MCP_VERSION"]
	default:
		return pins["PLAYWRIGHT_VERSION"]
	}
}

// The Dockerfile ARGs, the lock's root dependency specs and the locked top-level
// package versions must all agree exactly. A minimum-version check here would let
// the image ship a package the lock does not pin (or vice versa).
func TestPlaywrightPackageLockMatchesDockerfilePins(t *testing.T) {
	pins := dockerfilePlaywrightPins(t)
	lock := readPlaywrightLock(t)
	if lock.LockfileVersion != 3 {
		t.Fatalf("lockfileVersion = %d, want 3", lock.LockfileVersion)
	}
	root, ok := lock.Packages[""]
	if !ok {
		t.Fatal("package-lock has no root (\"\") package entry")
	}
	for _, pkg := range playwrightPackages {
		want := dockerfilePinForPackage(pins, pkg)
		if got := root.Dependencies[pkg]; got != want {
			t.Errorf("package-lock root dependency %s = %q, want %q (the Dockerfile ARG)", pkg, got, want)
		}
		entry, ok := lock.Packages["node_modules/"+pkg]
		if !ok {
			t.Errorf("package-lock has no node_modules/%s entry", pkg)
			continue
		}
		if entry.Version != want {
			t.Errorf("package-lock %s version = %q, want %q (the Dockerfile ARG)", pkg, entry.Version, want)
		}
	}
}

// The nested prerelease tree is part of the browser pin: the MCP and CLI declare
// exact playwright/playwright-core versions, the hoisted core is what they load,
// and the second Chromium install runs it. The playwright package itself keeps its
// own core at PLAYWRIGHT_VERSION.
func TestPlaywrightLockPinsBundledPrerelease(t *testing.T) {
	pins := dockerfilePlaywrightPins(t)
	lock := readPlaywrightLock(t)
	for _, parent := range []string{"@playwright/mcp", "@playwright/cli"} {
		entry, ok := lock.Packages["node_modules/"+parent]
		if !ok {
			t.Fatalf("package-lock has no node_modules/%s entry", parent)
		}
		for _, dep := range []string{"playwright", "playwright-core"} {
			if got := entry.Dependencies[dep]; got != playwrightBundledVersion {
				t.Errorf("%s dependency %s = %q, want %q", parent, dep, got, playwrightBundledVersion)
			}
		}
		nested, ok := lock.Packages["node_modules/"+parent+"/node_modules/playwright"]
		if !ok {
			t.Errorf("package-lock has no nested playwright under %s", parent)
			continue
		}
		if nested.Version != playwrightBundledVersion {
			t.Errorf("%s nested playwright version = %q, want %q", parent, nested.Version, playwrightBundledVersion)
		}
		if got := nested.Dependencies["playwright-core"]; got != playwrightBundledVersion {
			t.Errorf("%s nested playwright depends on playwright-core %q, want %q", parent, got, playwrightBundledVersion)
		}
	}
	hoisted, ok := lock.Packages["node_modules/playwright-core"]
	if !ok {
		t.Fatal("package-lock has no hoisted node_modules/playwright-core")
	}
	if hoisted.Version != playwrightBundledVersion {
		t.Errorf("hoisted playwright-core = %q, want %q (the copy MCP and CLI resolve)", hoisted.Version, playwrightBundledVersion)
	}
	own, ok := lock.Packages["node_modules/playwright/node_modules/playwright-core"]
	if !ok {
		t.Fatal("package-lock has no nested playwright-core under the playwright package")
	}
	if own.Version != pins["PLAYWRIGHT_VERSION"] {
		t.Errorf("playwright's own playwright-core = %q, want %q", own.Version, pins["PLAYWRIGHT_VERSION"])
	}
	rootPlaywright, ok := lock.Packages["node_modules/playwright"]
	if !ok {
		t.Fatal("package-lock has no node_modules/playwright entry")
	}
	if got := rootPlaywright.Dependencies["playwright-core"]; got != pins["PLAYWRIGHT_VERSION"] {
		t.Errorf("playwright depends on playwright-core %q, want %q", got, pins["PLAYWRIGHT_VERSION"])
	}
}

// deploy/playwright/browser-lock.env is the archive pin for the browser install;
// its header and every Chrome-for-Testing/FFmpeg URL must name the versions the
// package-lock pins.
func TestPlaywrightBrowserLockEnvPinsChromeForTesting(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "deploy", "playwright", "browser-lock.env"))
	if err != nil {
		t.Fatalf("read deploy/playwright/browser-lock.env: %v", err)
	}
	text := string(raw)
	for _, needle := range []string{"revision " + playwrightChromiumRevision, playwrightChromeForTestingVersion} {
		if !strings.Contains(text, needle) {
			t.Errorf("browser-lock.env does not record %q", needle)
		}
	}
	cftPath := "builds/cft/" + playwrightChromeForTestingVersion + "/"
	urlRe := regexp.MustCompile(`(?m)^PW_(?:CHROMIUM|HEADLESS)_(?:AMD64|ARM64)_URL=(\S+)$`)
	urls := urlRe.FindAllStringSubmatch(text, -1)
	if len(urls) != 4 {
		t.Fatalf("browser-lock.env has %d chromium/headless URLs, want 4", len(urls))
	}
	for _, m := range urls {
		if !strings.Contains(m[1], cftPath) {
			t.Errorf("browser URL %q does not use Chrome for Testing %s", m[1], playwrightChromeForTestingVersion)
		}
	}
	ffmpegRe := regexp.MustCompile(`(?m)^PW_FFMPEG_(?:AMD64|ARM64)_URL=(\S+)$`)
	ffmpegs := ffmpegRe.FindAllStringSubmatch(text, -1)
	if len(ffmpegs) != 2 {
		t.Fatalf("browser-lock.env has %d ffmpeg URLs, want 2", len(ffmpegs))
	}
	for _, m := range ffmpegs {
		if !strings.Contains(m[1], "builds/ffmpeg/1013/") {
			t.Errorf("ffmpeg URL %q does not use FFmpeg 1013", m[1])
		}
	}
}

// Skills that tell an agent to install a Playwright package must name the
// version the image ships, never a floating tag.
func TestSkillPlaywrightInstallsMatchDockerfilePins(t *testing.T) {
	pins := dockerfilePlaywrightPins(t)
	want := map[string]string{
		"@playwright/cli":  pins["PLAYWRIGHT_CLI_VERSION"],
		"@playwright/mcp":  pins["PLAYWRIGHT_MCP_VERSION"],
		"@playwright/test": pins["PLAYWRIGHT_VERSION"],
		"playwright":       pins["PLAYWRIGHT_VERSION"],
	}
	re := regexp.MustCompile(`(@playwright/(?:cli|mcp|test)|playwright)@([0-9A-Za-z.\-]+)`)
	root := filepath.Join("..", "skills")
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".md" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			pkg, ver := text[m[2]:m[3]], text[m[4]:m[5]]
			if pkg == "playwright" && m[2] > 0 {
				// Part of another name, such as create-playwright@ or a path.
				if c := text[m[2]-1]; c == '/' || c == '-' || c == '_' || c == '.' ||
					(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
					continue
				}
			}
			seen++
			if ver != want[pkg] {
				t.Errorf("%s: %s@%s, want %s@%s (the Dockerfile pin)", path, pkg, ver, pkg, want[pkg])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk skills: %v", err)
	}
	if seen == 0 {
		t.Fatal("no Playwright install found in skills/; the playwright-cli skill should name its pinned version")
	}
}
