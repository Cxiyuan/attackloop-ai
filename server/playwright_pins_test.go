package server

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The image installs Playwright from deploy/playwright/package-lock.json and keeps
// the same versions in the Dockerfile ARGs, which server/playwright_pins_test.go
// previously only checked against a minimum Chromium floor. The lock is the
// authoritative pin now: the ARG values and the locked package versions must match
// exactly, and the skill text must name the same versions.
var playwrightPackages = []string{"@playwright/cli", "@playwright/mcp", "playwright"}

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
	raw, err := os.ReadFile(filepath.Join("..", "deploy", "playwright", "package-lock.json"))
	if err != nil {
		t.Fatalf("read deploy/playwright/package-lock.json: %v", err)
	}
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version      string            `json:"version"`
			Dependencies map[string]string `json:"dependencies"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("parse deploy/playwright/package-lock.json: %v", err)
	}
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
