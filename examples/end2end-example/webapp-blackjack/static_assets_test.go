package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F-0110 (CL-GAP-439, AG-BUG-070 part 1, CDN half): the Blackjack page loaded
// Alpine.js from jsDelivr as `alpinejs@3.x.x` with no integrity attribute. So
// whatever 3.x the CDN served, or a compromised package, ran with full page
// access on a page that renders server data through x-html.
//
// The fix vendors one pinned Alpine.js build into static/. It is embedded via
// go:embed and served from /static/, so the page loads no third-party script.
//
// No CI job runs this Go module. The same checks are mirrored in
// tests/f0110-webapp-static-assets.test.ts, which CI does run.
//
// Why 3.17.5 and not 3.17.6. 3.17.6 (2026-12-01) is an upstream security
// release ("security fixes for attribute binding and CSP expression
// evaluation"). In the standard build it changes only binds.js
// applyBindingsObject and the _x_virtualDirectives branch of directives.js.
// Both run only for a bindings OBJECT, which comes from `x-bind="expr"`,
// `:="expr"`, or Alpine.bind(...). The other change is in the CSP build, which
// is not vendored. This page uses none of those forms, and
// TestIndexHTMLUsesNoAlpineBindingsObject enforces that. 3.17.5 meets the
// two-week cooldown rule. Follow-up: bump to 3.17.6 or later after the cooldown.
//
// What these tests prove:
//   - every <script src> and <link href> in both end-to-end webapps' static
//     HTML (Blackjack, PriceBet) is a same-origin /static/ path (allowlist), and
//     no <base> element exists;
//   - the Blackjack page loads the vendored Alpine file by its pinned name;
//   - the embedded bytes are exactly upstream alpinejs@3.17.5 dist/cdn.min.js
//     (sha256 below, from the npm tarball whose sha512 matches the registry's
//     dist.integrity, and identical to jsDelivr's copy);
//   - index.html has no Alpine bindings-object form;
//   - the MIT notice is embedded beside the vendored file.
//
// What they do not prove:
//   - that Alpine 3.17.5 itself is free of defects, or that the page works in
//     a browser (no browser test exists in this module);
//   - anything about the other AG-BUG-070 parts (x-html/innerHTML XSS, bind
//     address, CSRF, /api/tx proxy, accounting, Dockerfile), which are separate
//     items;
//   - inline <style> url()/@import, <img>, <iframe>, or external resources
//     loaded at runtime by JavaScript (fetch/import), which this tag scan does
//     not see.

const (
	vendoredAlpinePath   = "static/alpine-3.17.5.min.js"
	vendoredAlpineSHA256 = "b4036e9e9ac22fa6f6ae1ba292e015e1f3e9c85d0d79e73e4c8eb9bb139b522e"
	vendoredAlpineNotice = "static/alpine-3.17.5.LICENSE.txt"
)

var (
	resourceTagRe  = regexp.MustCompile(`(?i)<(script|link)\b((?:"[^"]*"|'[^']*'|[^'">])*)>`)
	resourceAttrRe = regexp.MustCompile(`(?i)\b(src|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	staticPathRe   = regexp.MustCompile(`^/static/[A-Za-z0-9._-]+$`)
	baseTagRe      = regexp.MustCompile(`(?i)<base\b`)
	bindingsObjRe  = regexp.MustCompile(`\sx-bind\s*=|\s:=|Alpine\s*\.\s*bind\s*\(`)
)

// nonStaticResources returns every <script src>/<link href> that is not a
// same-origin /static/ path, plus any <base> element (allowlist, fails closed).
func nonStaticResources(html string) []string {
	var bad []string
	if baseTagRe.MatchString(html) {
		bad = append(bad, "<base> element")
	}
	for _, tag := range resourceTagRe.FindAllStringSubmatch(html, -1) {
		for _, a := range resourceAttrRe.FindAllStringSubmatch(tag[2], -1) {
			url := strings.TrimSpace(a[2] + a[3] + a[4])
			if !staticPathRe.MatchString(url) {
				bad = append(bad, tag[1]+" "+a[1]+"="+url)
			}
		}
	}
	return bad
}

func TestStaticHTMLLoadsNoExternalResources(t *testing.T) {
	dirs := []string{"static", filepath.Join("..", "webapp", "static")}
	scanned := 0
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.html"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			scanned++
			for _, m := range nonStaticResources(string(data)) {
				t.Errorf("%s loads a non-/static/ resource: %s", f, m)
			}
		}
	}
	if scanned < 2 {
		t.Fatalf("scanned %d HTML files, expected both webapps' index.html", scanned)
	}
}

func TestVendoredAlpineIsPinnedAndEmbedded(t *testing.T) {
	data, err := staticFS.ReadFile(vendoredAlpinePath)
	if err != nil {
		t.Fatalf("vendored Alpine.js not embedded: %v", err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != vendoredAlpineSHA256 {
		t.Fatalf("%s sha256 = %s, want %s (upstream alpinejs@3.17.5 dist/cdn.min.js)", vendoredAlpinePath, got, vendoredAlpineSHA256)
	}

	page, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	want := `src="/` + vendoredAlpinePath + `"`
	if !strings.Contains(string(page), want) {
		t.Fatalf("static/index.html does not load the vendored Alpine build (%s)", want)
	}
}

func TestResourceScannerCatchesCrossOriginForms(t *testing.T) {
	for _, html := range []string{
		`<script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>`,
		`<script data-x=">" src="https://x/a.js"></script>`,
		`<script src="//cdn.x/a.js"></script>`,
		`<script src="\\cdn.x\a.js"></script>`,
		`<link rel=stylesheet href=https:/cdn.x/a.css>`,
		`<script src="&#104;ttps://x/a.js"></script>`,
		`<base href="https://x/"><script src="/static/a.js"></script>`,
	} {
		if len(nonStaticResources(html)) == 0 {
			t.Errorf("scanner missed %s", html)
		}
	}
	if bad := nonStaticResources(`<script src="/static/app.js"></script><link href="/static/style.css">`); len(bad) != 0 {
		t.Errorf("scanner flagged same-origin /static/ resources: %v", bad)
	}
	for _, html := range []string{`<div x-bind="obj"></div>`, `<div :="obj"></div>`, `Alpine.bind("b", () => ({}))`} {
		if !bindingsObjRe.MatchString(html) {
			t.Errorf("bindings-object scan missed %s", html)
		}
	}
	if bindingsObjRe.MatchString(`<div x-bind:class="c" :disabled="d"></div>`) {
		t.Error("bindings-object scan flagged x-bind:attr / :attr")
	}
}

func TestIndexHTMLUsesNoAlpineBindingsObject(t *testing.T) {
	page, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if m := bindingsObjRe.FindAllString(string(page), -1); len(m) != 0 {
		t.Fatalf("index.html uses an Alpine bindings object %q; that path is what alpinejs 3.17.6 fixed: bump the pin", m)
	}
}

func TestVendoredAlpineNoticeIsEmbedded(t *testing.T) {
	data, err := staticFS.ReadFile(vendoredAlpineNotice)
	if err != nil {
		t.Fatalf("Alpine MIT notice not embedded: %v", err)
	}
	for _, want := range []string{"MIT License", "Caleb Porzio and contributors", "The above copyright notice and this permission notice shall be included"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%s missing %q", vendoredAlpineNotice, want)
		}
	}
}
