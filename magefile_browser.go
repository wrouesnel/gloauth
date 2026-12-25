//go:build mage

//nolint:forbidigo,wrapcheck
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path"
)

// browserTestDir holds the Playwright tests that sign in with real browsers.
var browserTestDir = normalizePath(path.Join(curDir, "e2e", "browser"))

// BrowserTest signs in to the OpenID Connect provider with real browsers, Chromium
// and Firefox (e2e/browser), which send what Go's test client doesn't: Origin and
// Sec-Fetch-* headers, SameSite cookie handling, and page scripts run under the
// Content-Security-Policy. It needs Node.js and Playwright's browsers, as the
// mcr.microsoft.com/playwright image that CI runs it in has.
func BrowserTest() error {
	bin := path.Join(binDir, "browser", "gloauth")
	fmt.Println("Building", bin)
	err := goCmd(map[string]string{"CGO_ENABLED": "0"},
		"build", "-ldflags", fmt.Sprintf("-X %s=%s", versionSymbol(), version), "-o", bin, goCmds["gloauth"])
	if err != nil {
		return err
	}
	for _, args := range [][]string{{"npm", "ci", "--no-audit", "--no-fund"}, {"node", "signin.mjs"}} {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = browserTestDir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Env = append(os.Environ(), "GLOAUTH_BINARY="+bin)
		if err := cmd.Run(); err != nil {
			return err
		}
	}
	return nil
}
