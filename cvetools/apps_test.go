package cvetools

import (
	"testing"

	"golang.org/x/mod/semver"

	"github.com/neuvector/neuvector/share/scan"
	"github.com/neuvector/neuvector/share/utils"
	"github.com/neuvector/scanner/common"
	"github.com/neuvector/scanner/detectors"
)

type versionTestCase struct {
	result  bool
	appName string
	module  string
	version string
	dbVer   []common.AppModuleVersion
}

func TestAffectedVersion(t *testing.T) {
	cases := []versionTestCase{
		{result: false, version: "1.2.3", dbVer: []common.AppModuleVersion{}},
		{result: true, version: "1.2.3", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}}},
		{result: false, version: "1.2.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}}},
		{result: true, version: "4.0.1", dbVer: []common.AppModuleVersion{{OpCode: "", Version: "4.0.1"}}},
		{result: true, version: "1.2.3", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "gt", Version: "1.2.0"}}},
		{result: true, version: "1.3.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "gt", Version: "1.2.0"}, {OpCode: "orlt", Version: "1.3.5"}}},
		{result: true, version: "1.3.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "gt", Version: "1.2.0"}, {OpCode: "lt", Version: "1.3.5"}}},
		{result: false, version: "1.3.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "lt", Version: "1.3.5"}}},
		{result: true, version: "1.3.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "orlt", Version: "1.3.5"}}},
		{result: true, version: "1.3.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "orlt", Version: "1.3.5"}, {OpCode: "gteq", Version: "1.3.4"}}},
		{result: false, version: "1.3.3", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "orlt", Version: "1.3.5"}, {OpCode: "gteq", Version: "1.3.4"}}},
		{result: true, version: "1.1.1", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}}},
		{result: false, version: "1.1.1", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4,1.2"}}},
		{result: true, version: "1.3.6", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "lt", Version: "1.3.7"}, {OpCode: "gt", Version: "1.3.5"}}},
		{result: true, version: "1.3.6", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "1.2.4"}, {OpCode: "orlt", Version: "1.3.7"}, {OpCode: "gt", Version: "1.3.5"}}},
		{result: false, version: "2.9.1-6.el7.4", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "2.9.1-6.el7_2.2"}}},
		{result: false, version: "4.18.0-193.19.1.el8_2", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "4.18.0-193.19.1.el8"}}},
		{result: false, version: "4.18.0-193.19.1.el8_2", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "4.18.0-193.el8"}}},
		{result: true, version: "4.18.0-193.19.1.el8", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "4.18.0-193.19.1.el8_2"}}},
		{result: false, version: "4.18.0.el8_2", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "4.18.0.el8"}}},
		{result: false, version: "5.2.4.5", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "5.2.4.3,5.2"}, {OpCode: "orlt", Version: "6.0.3.1"}}},
		{result: true, version: "5.2.4.5", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "5.2.4.3,5.2"}, {OpCode: "orgteq", Version: "6.0.3.1"}}},
		{result: false, version: "5.0.11", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "5.0"}, {OpCode: "lteq", Version: "5.0.8"}, {OpCode: "orgteq", Version: "2.1"}, {OpCode: "lteq", Version: "2.1.28"}, {OpCode: "orgteq", Version: "3.1"}, {OpCode: "lteq", Version: "3.1.17"}, {OpCode: "orgteq", Version: "7.0"}, {OpCode: "lt", Version: "7.0.7"}, {OpCode: "orgteq", Version: "7.1"}, {OpCode: "lt", Version: "7.1.4"}}},
	}

	for _, c := range cases {
		v, _ := utils.NewVersion(c.version)
		if v.String() != c.version {
			t.Errorf("Error parsing version:  %v => %v", c.version, v.String())
		}
		ret := compareAppVersion(c.appName, c.module, c.version, c.dbVer)
		if ret != c.result {
			t.Errorf("package %v, affected %v => %v", c.version, c.dbVer, ret)
		}
	}
}

func TestFixedVersion(t *testing.T) {
	cases := []versionTestCase{
		{result: true, version: "4.0.2", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "2.12.5"}, {OpCode: "lt", Version: "3.0.0"}, {OpCode: "orgteq", Version: "3.7.2"}, {OpCode: "lt", Version: "4.0.0"}, {OpCode: "orgteq", Version: "4.0.0.beta8"}}},
	}
	for _, c := range cases {
		v, _ := utils.NewVersion(c.version)
		if v.String() != c.version {
			t.Errorf("Error parsing version:  %v => %v", c.version, v.String())
		}
		ret := compareAppVersion(c.appName, c.module, c.version, c.dbVer)
		if ret != c.result {
			t.Errorf("module %q package %v, fixed %v => %v", c.module, c.version, c.dbVer, ret)
		}
	}
}

func TestToGoSemverGluedPrerelease(t *testing.T) {
	cases := map[string]string{
		"1.20rc2":   "v1.20.0-rc.2",
		"go1.20rc2": "v1.20.0-rc.2",
		"1.22beta1": "v1.22.0-beta.1",
		"1.21.0rc1": "v1.21.0-rc.1",
		"1.27rc3":   "v1.27.0-rc.3",
		"1.20":      "v1.20",
	}
	for in, want := range cases {
		got := toGoSemver(in)
		if got != want || !semver.IsValid(got) {
			t.Errorf("toGoSemver(%q)=%q valid=%v, want %q", in, got, semver.IsValid(got), want)
		}
	}

	if result, ok := compareGoVersions("1.20rc2", "1.20"); !ok || result >= 0 {
		t.Errorf("compareGoVersions(1.20rc2, 1.20)=(%d, %v), want negative, true", result, ok)
	}
	if !compareAppVersion("", "go:stdlib", "1.20rc2", []common.AppModuleVersion{{OpCode: "lt", Version: "1.20"}}) {
		t.Error("go:stdlib 1.20rc2 should satisfy the vulnerable range <1.20")
	}
}

func TestAppPreReleaseOrder(t *testing.T) {
	cases := []versionTestCase{
		// CVE-2024-43796: Express 5.0.0-beta.1 is inside >=5.0.0-alpha.1, <5.0.0.
		{appName: "npm", module: "express", result: true, version: "5.0.0-beta.1", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "5.0.0-alpha.1"}, {OpCode: "lt", Version: "5.0.0"}}},
		// CVE-2024-9266: stable Express 4.0.0 is outside >=3.4.5, <4.0.0-rc1.
		{appName: "npm", module: "express", result: false, version: "4.0.0", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "3.4.5"}, {OpCode: "lt", Version: "4.0.0-rc1"}}},
		// CVE-2026-15830: stable Django 6.0 is inside >=6.0a1, <6.0.8.
		{appName: "python", module: "python:django", result: true, version: "6.0", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "6.0a1"}, {OpCode: "lt", Version: "6.0.8"}}},
		{appName: "python", module: "python:Django", result: true, version: "6.0", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "6.0a1"}, {OpCode: "lt", Version: "6.0.8"}}},
		{appName: "python", module: "python:django", result: true, version: "2.0.0a2", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "2.0.0a10"}}},
		{appName: "python", module: "python:django", result: false, version: "2.0.0a10", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "2.0.0a2"}}},

		// The scoped comparison does not apply to other packages, prefixed npm
		// module names, or missing ecosystem metadata; those retain the existing
		// distribution-aware ordering.
		{appName: "npm", module: "lodash", result: false, version: "5.0.0-beta.1", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "5.0.0"}}},
		{appName: "npm", module: "npm:express", result: false, version: "5.0.0-beta.1", dbVer: []common.AppModuleVersion{{OpCode: "lt", Version: "5.0.0"}}},
		{module: "python:django", result: false, version: "6.0", dbVer: []common.AppModuleVersion{{OpCode: "gteq", Version: "6.0a1"}, {OpCode: "lt", Version: "6.0.8"}}},
	}
	for _, c := range cases {
		if ret := compareAppVersion(c.appName, c.module, c.version, c.dbVer); ret != c.result {
			t.Errorf("app %q module %q version %v: affected=%v want=%v", c.appName, c.module, c.version, ret, c.result)
		}
	}
}

func TestCheckForVulnsUsesScopedApplicationIdentity(t *testing.T) {
	apps := []detectors.AppFeatureVersion{{
		AppPackage: scan.AppPackage{
			AppName:    "npm",
			ModuleName: "express",
			Version:    "5.0.0-beta.1",
		},
	}}
	moduleVuls := []common.AppModuleVul{{
		VulName: "CVE-2024-43796",
		AffectedVer: []common.AppModuleVersion{
			{OpCode: "gteq", Version: "5.0.0-alpha.1"},
			{OpCode: "lt", Version: "5.0.0"},
		},
	}}

	if vuls := checkForVulns(apps[0], 0, apps, moduleVuls); len(vuls) != 1 {
		t.Errorf("checkForVulns returned %d vulnerabilities, want 1", len(vuls))
	}
}

// TestGoSemverFixed covers NVSHAS-10357 Issue 2: go:stdlib false positives
// when the fixed version in the DB is a pre-release (rc/beta).
func TestGoSemverFixed(t *testing.T) {
	// DB format for go:stdlib fixed versions: each clause is a separate gteq/orgteq entry.
	// The scanner checks: if fixed=compareAppVersion(..., FixedVer); !fixed → report.
	// So we test the FixedVer form: result=true means "is fixed" (no report).
	cases := []versionTestCase{
		// 1.27.0 must NOT be reported for CVEs fixed in 1.27.0-rc.3
		{module: "go:stdlib", result: false, version: "1.27.0", dbVer: []common.AppModuleVersion{
			{OpCode: "lt", Version: "1.25.13"}, {OpCode: "orlt", Version: "1.26.6"},
			{OpCode: "orlt", Version: "1.27.0-rc.3"},
		}},
		// 1.27.0-rc.2 must be reported for CVEs fixed in 1.27.0-rc.3
		{module: "go:stdlib", result: true, version: "1.27.0-rc.2", dbVer: []common.AppModuleVersion{
			{OpCode: "lt", Version: "1.25.13"}, {OpCode: "orlt", Version: "1.26.6"},
			{OpCode: "orlt", Version: "1.27.0-rc.3"},
		}},
		// 1.26.5 must be reported
		{module: "go:stdlib", result: true, version: "1.26.5", dbVer: []common.AppModuleVersion{
			{OpCode: "lt", Version: "1.25.13"}, {OpCode: "orlt", Version: "1.26.6"},
			{OpCode: "orlt", Version: "1.27.0-rc.3"},
		}},
		// 1.27.0-rc.3 must be reported (fixed at rc.3, not before)
		{module: "go:stdlib", result: true, version: "1.27.0-rc.3", dbVer: []common.AppModuleVersion{
			{OpCode: "lt", Version: "1.27.0"},
		}},
		// 1.27.0-rc.3 must NOT be reported for older CVE
		{module: "go:stdlib", result: false, version: "1.27.0-rc.3", dbVer: []common.AppModuleVersion{
			{OpCode: "lt", Version: "1.26.0"},
		}},
		// go module (not stdlib)
		{module: "go:golang.org/x/net", result: false, version: "0.38.0", dbVer: []common.AppModuleVersion{
			{OpCode: "lt", Version: "0.36.0"}, {OpCode: "orlt", Version: "0.38.0"},
		}},
	}
	for _, c := range cases {
		ret := compareAppVersion(c.appName, c.module, c.version, c.dbVer)
		if ret != c.result {
			t.Errorf("module %q version %v: affected=%v want=%v", c.module, c.version, ret, c.result)
		}
	}
}
