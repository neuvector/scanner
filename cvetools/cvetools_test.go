package cvetools

import (
	"fmt"
	"testing"

	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/utils"
	"github.com/neuvector/scanner/common"
	"github.com/neuvector/scanner/detectors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelectDB(t *testing.T) {
	type result struct {
		ns string
		db int
	}

	tests := map[string]result{
		"alpine:3.4.6":         {"alpine:3.4", common.DBAlpine},
		"rhel:8.3":             {"centos:8", common.DBCentos},
		"mariner:1.0":          {"mariner:1.0", common.DBMariner},
		"opensuse-leap:15.2":   {"sles:l15.2", common.DBSuse},
		"ol:7.8.2":             {"oracle:7", common.DBOracle},
		"ubuntu:7.1":           {"ubuntu:7.1", common.DBUbuntu},
		"debian:3.1":           {"debian:3.1", common.DBDebian},
		"server:5.4":           {"centos:5", common.DBCentos},
		"centos:5.4":           {"centos:5", common.DBCentos},
		"amzn:1.8":             {"amzn:1", common.DBAmazon},
		"sles:2.7":             {"sles:2.7", common.DBSuse},
		"opensuse-leap:2.7":    {"sles:l2.7", common.DBSuse},
		"wolfi:20230201":       {"wolfi:rolling", common.DBWolfi},
		"chainguard:20230201":  {"chainguard:rolling", common.DBChainguard},
		"hummingbird:20251124": {"redhat_csaf:rolling", common.DBRedhatCSAF},
		"rhel:10.3":            {"redhat_csaf:rhel10", common.DBRedhatCSAF},
		"rhel:10":              {"redhat_csaf:rhel10", common.DBRedhatCSAF},
		"rhel:9.6":             {"centos:9", common.DBCentos},
		"centos:10":            {"centos:10", common.DBCentos},
	}

	for os, r := range tests {
		nss := detectors.Namespace{Name: os}
		ns, db := os2DB(&nss)
		if ns != r.ns || db != r.db {
			t.Errorf("Incorrect result:  %s != %s or %d != %d", ns, r.ns, db, r.db)
		}
	}
}

func TestRHCos(t *testing.T) {
	osRel := `
NAME="Red Hat Enterprise Linux CoreOS"
ID="rhcos"
ID_LIKE="rhel fedora"
VERSION="411.86.202212072103-0"
VERSION_ID="4.11"
PLATFORM_ID="platform:el8"
PRETTY_NAME="Red Hat Enterprise Linux CoreOS 411.86.202212072103-0 (Ootpa)"
ANSI_COLOR="0;31"
CPE_NAME="cpe:/o:redhat:enterprise_linux:8::coreos"
HOME_URL="https://www.redhat.com/"
DOCUMENTATION_URL="https://docs.openshift.com/container-platform/4.11/"
BUG_REPORT_URL="https://bugzilla.redhat.com/"
REDHAT_BUGZILLA_PRODUCT="OpenShift Container Platform"
REDHAT_BUGZILLA_PRODUCT_VERSION="4.11"
REDHAT_SUPPORT_PRODUCT="OpenShift Container Platform"
REDHAT_SUPPORT_PRODUCT_VERSION="4.11"
OPENSHIFT_VERSION="4.11"
RHEL_VERSION="8.6"
OSTREE_VERSION="411.86.202212072103-0"
`

	ff := detectors.FeatureFile{Data: []byte(osRel)}
	files := map[string]*detectors.FeatureFile{
		"etc/os-release": &ff,
	}

	nss := detectors.DetectNamespace(files)
	if nss.Name != "rhcos:4.11" || nss.RHELVer != "8.6" {
		t.Errorf("Incorrect os: %+v\n", nss)
	}

	ns, db := os2DB(nss)
	if ns != "centos:8" || db != common.DBCentos {
		t.Errorf("Incorrect os: ns=%s db=%v\n", ns, db)
	}
}

func TestGetOSScanStatus(t *testing.T) {
	tests := map[string]struct {
		ns             *detectors.Namespace
		expectedStatus share.OSScanStatus
	}{
		"nil namespace is unsupported": {
			ns:             nil,
			expectedStatus: share.OSScanStatus_OSScanStatusUnsupported,
		},
		"recognized namespace is supported": {
			ns:             &detectors.Namespace{Name: "ubuntu:22.04"},
			expectedStatus: share.OSScanStatus_OSScanStatusSupported,
		},
		"unrecognized namespace is unsupported": {
			ns:             &detectors.Namespace{Name: "busybox:1.36.1"},
			expectedStatus: share.OSScanStatus_OSScanStatusUnsupported,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			status := getOSScanStatus(tt.ns)
			assert.Equal(t, tt.expectedStatus, status)
		})
	}
}

// TestEpochComparison ensures that a namespace in skipEpochNamespaces properly calls alternate version comparison logic and returns the expected result.
func TestEpochComparison(t *testing.T) {
	expected1 := 1
	expected2 := 0
	nsWithoutEpoch := "amzn:2023"
	nsWithEpoch := "rhel:8"
	verString := "0:1.5"
	shortVulMap := map[string][]common.VulShort{
		"rhel:8:test": {{
			Name:      "CVE-1",
			Namespace: "rhel:8",
			Fixin: []common.FeaShort{
				{
					Name:    "test",
					Version: "1:1.0",
					MinVer:  "",
				},
			},
			CPEs: []string{},
		},
		},
		"amzn:2023:test": {{
			Name:      "CVE-1",
			Namespace: "amzn:2023",
			Fixin: []common.FeaShort{
				{
					Name:    "test",
					Version: "1:1.0",
					MinVer:  "",
				},
			},
			CPEs: []string{},
		},
		},
	}
	version, err := utils.NewVersion(verString)
	if err != nil {
		t.Errorf("error creating version: %+v\n", err)
	}
	feature := detectors.FeatureVersion{
		Package:    "test",
		File:       "",
		Version:    version,
		MinVer:     utils.Version{},
		ModuleVuls: []detectors.ModuleVul{},
		CPEs:       nil,
		InBase:     false,
	}

	//Check for epoch behavior, this uses the original Compare()
	vuls, modvul := searchAffectedFeature(shortVulMap, nsWithEpoch, feature)
	//should return 1 vuln because epoch comparison is used 0:1.5 < 1:1.0
	if len(vuls) != expected1 || len(modvul) != expected1 {
		t.Errorf("error with epoch comparison, expected results: %+v, returned %v\n", expected1, len(modvul))
	}

	//Check for without epoch behavior, this uses CompareWithoutEpoch() due to the namespace being included in cvesearch.skipEpochNamespaces.
	vuls, modvul = searchAffectedFeature(shortVulMap, nsWithoutEpoch, feature)
	//should return 0 vuln because epoch comparison is NOT used 1.5 > 1.0
	if len(vuls) != expected2 || len(modvul) != expected2 {
		t.Errorf("error without epoch comparison, expected results: %+v, returned %v\n", expected2, len(modvul))
	}
}

func TestWolfiRcFixedInFinalRelease(t *testing.T) {
	shortVulMap := map[string][]common.VulShort{
		"wolfi:rolling:curl": {
			{
				Name:      "CVE-2023-38545",
				Namespace: "wolfi:rolling",
				Fixin: []common.FeaShort{
					{Name: "curl", Version: "8.4.0-r0"},
				},
			},
		},
	}
	cases := []struct {
		installed string
		affected  bool
	}{
		{installed: "8.4.0_rc1-r0", affected: true},
		{installed: "8.4.0_rc1-r4", affected: true},
		{installed: "8.4.1_rc1-r0", affected: false},
		{installed: "8.4.0_rc20231001-r0", affected: true},
		// Known pre-existing gap: _beta is not normalized like _rc.
		{installed: "8.4.0_beta1-r0", affected: false},
	}
	for _, tc := range cases {
		version, err := utils.NewVersion(tc.installed)
		require.NoError(t, err)

		feature := detectors.FeatureVersion{Package: "curl", Version: version}
		vuls, modvul := searchAffectedFeature(shortVulMap, "wolfi:rolling", feature)

		if tc.affected {
			require.Len(t, vuls, 1, tc.installed)
			require.Len(t, modvul, 1, tc.installed)
			require.Equal(t, share.ScanVulStatus_FixExists, modvul[0].Status, tc.installed)
		} else {
			require.Empty(t, vuls, tc.installed)
			require.Empty(t, modvul, tc.installed)
		}
	}
}

// If package version inside wolfi image contains release candidate part, e.g. 1.3.2.1_rc20260601-r0, then _rc20260601 should be removed since it can't be handled by verrevcmp comparison logic
func TestWolfiImageWithReleaseCandidateVersionPackageSearchAffectedFeature(t *testing.T) {
	shortVulMap := map[string][]common.VulShort{
		"wolfi:rolling:zlib": {
			{
				Name:      "CVE-2023-45853",
				Namespace: "wolfi:rolling",
				Fixin: []common.FeaShort{
					{
						Name:    "zlib",
						Version: "1.3-r1",
						MinVer:  "",
					},
				},
				CPEs: []string{},
			},
			{
				Name:      "CVE-2026-27171",
				Namespace: "wolfi:rolling",
				Fixin: []common.FeaShort{
					{
						Name:    "zlib",
						Version: "1.3.2-r0",
						MinVer:  "",
					},
				},
				CPEs: []string{},
			},
		},
	}
	version, err := utils.NewVersion("1.3.2.1_rc20260601-r0")
	require.NoError(t, err)

	feature := detectors.FeatureVersion{
		Package:    "zlib",
		File:       "",
		Version:    version,
		MinVer:     utils.Version{},
		ModuleVuls: []detectors.ModuleVul{},
		CPEs:       nil,
		InBase:     false,
	}

	vuls, modvul := searchAffectedFeature(shortVulMap, "wolfi:rolling", feature)

	require.Empty(t, vuls)
	require.Empty(t, modvul)
}

func TestRedHatCSAFRPMSearchAffectedFeature(t *testing.T) {
	shortVulMap := map[string][]common.VulShort{
		"redhat_csaf:rolling:openssl-libs": {
			{
				Name:      "CVE-2026-0001",
				Namespace: "redhat_csaf:rolling",
				Fixin:     []common.FeaShort{{Name: "openssl-libs", Version: "1:3.5.1-2.hum1"}},
			},
		},
		"redhat_csaf:rolling:zlib": {
			{
				Name:      "CVE-2026-0002",
				Namespace: "redhat_csaf:rolling",
				Fixin:     []common.FeaShort{{Name: "zlib", Version: "1.3.1-2.hum1"}},
			},
		},
		// Real fixes from Red Hat CSAF; rebuilds insert ".N" before ".hum1".
		"redhat_csaf:rolling:systemd-libs": {
			{
				Name:      "CVE-2026-15059",
				Namespace: "redhat_csaf:rolling",
				Fixin:     []common.FeaShort{{Name: "systemd-libs", Version: "261.2-1.hum1"}},
			},
		},
		"redhat_csaf:rolling:pam-libs": {
			{
				Name:      "CVE-2026-137898",
				Namespace: "redhat_csaf:rolling",
				Fixin:     []common.FeaShort{{Name: "pam-libs", Version: "1.7.2-4.2.hum1"}},
			},
		},
		// Regression: a package below Fixin.MinVer must not leak a stale
		// afStatus from this entry into moduleVuls (CodeRabbit finding on #643).
		"redhat_csaf:rolling:pam": {
			{
				Name:      "CVE-2026-137899",
				Namespace: "redhat_csaf:rolling",
				Fixin:     []common.FeaShort{{Name: "pam", Version: "1.7.3-1.hum1", MinVer: "1.7.2-4.2.hum1"}},
			},
		},
	}
	cases := []struct {
		pkg, installed string
		affected       bool
	}{
		{"openssl-libs", "1:3.5.0-1.hum1", true},
		{"openssl-libs", "1:3.5.1-2.hum1", false},
		{"openssl-libs", "1:3.6.0-1.hum1", false},
		{"zlib", "1.3.1-1.hum1", true},
		{"zlib", "1.3.1-2.hum1", false},
		// RPM ordering: a digit segment is newer than a letter segment.
		{"systemd-libs", "261.2-1.1.hum1", false},
		{"systemd-libs", "261.1-3.hum1", true},
		{"pam-libs", "1.7.2-4.hum1", true},
		{"pam-libs", "1.7.2-4.2.hum1", false},
		// Below MinVer: predates the vulnerable window, must not be reported.
		{"pam", "1.7.2-3.hum1", false},
		// Within the window: at or above MinVer, below the fix.
		{"pam", "1.7.2-5.hum1", true},
	}
	for _, tc := range cases {
		version, err := utils.NewVersion(tc.installed)
		require.NoError(t, err)

		feature := detectors.FeatureVersion{Package: tc.pkg, Version: version}
		vuls, modvul := searchAffectedFeature(shortVulMap, "redhat_csaf:rolling", feature)

		if tc.affected {
			require.Len(t, vuls, 1, tc.installed)
			require.Len(t, modvul, 1, tc.installed)
			require.Equal(t, share.ScanVulStatus_FixExists, modvul[0].Status, tc.installed)
		} else {
			require.Empty(t, vuls, tc.installed)
			require.Empty(t, modvul, tc.installed)
		}
	}
}

// RHEL 10 records carry the CPEs of the streams that ship each fix; an image
// only matches records for its own streams, compared with RPM ordering.
func TestRedHatCSAFRHEL10SearchAffectedFeature(t *testing.T) {
	const ns = "redhat_csaf:rhel10"
	shortVulMap := map[string][]common.VulShort{
		"redhat_csaf:rhel10:curl": {
			{
				Name: "CVE-2026-0010", Namespace: ns,
				CPEs:  []string{"cpe:/o:redhat:enterprise_linux:10.2", "cpe:/o:redhat:enterprise_linux:10.3"},
				Fixin: []common.FeaShort{{Name: "curl", Version: "8.12.1-4.el10_2.2"}},
			},
			// Fixed only in an EUS stream; a mainline image must not match it.
			{
				Name: "CVE-2026-6276", Namespace: ns,
				CPEs:  []string{"cpe:/o:redhat:enterprise_linux_eus:10.0"},
				Fixin: []common.FeaShort{{Name: "curl", Version: "8.12.1-1.el10_0.11"}},
			},
		},
		"redhat_csaf:rhel10:systemd-libs": {
			{
				Name: "CVE-2026-0011", Namespace: ns,
				CPEs:  []string{"cpe:/o:redhat:enterprise_linux:10.3"},
				Fixin: []common.FeaShort{{Name: "systemd-libs", Version: "257-9.el10"}},
			},
		},
	}
	mainline := utils.NewSet(
		"cpe:/o:redhat:enterprise_linux:10.0", "cpe:/o:redhat:enterprise_linux:10.2",
		"cpe:/o:redhat:enterprise_linux:10.3", "cpe:/o:redhat:enterprise_linux:10::baseos")
	cases := []struct {
		pkg, installed string
		want           []string
	}{
		{"curl", "8.9.1-5.el10", []string{"CVE-2026-0010"}},
		{"curl", "8.12.1-4.el10_2.2", nil},
		// RPM ordering: a digit segment is newer than a letter segment.
		{"systemd-libs", "257-9.1.el10", nil},
		{"systemd-libs", "257-8.el10", []string{"CVE-2026-0011"}},
	}
	for _, tc := range cases {
		version, err := utils.NewVersion(tc.installed)
		require.NoError(t, err)

		feature := detectors.FeatureVersion{Package: tc.pkg, Version: version, CPEs: mainline}
		vuls, _ := searchAffectedFeature(shortVulMap, ns, feature)
		var got []string
		for _, v := range vuls {
			got = append(got, v.Name)
		}
		require.Equal(t, tc.want, got, "%s %s", tc.pkg, tc.installed)
	}
}

func TestRedHatCSAFScansRPMCaretVersions(t *testing.T) {
	const pkg = "trustee-guest-components"
	for _, tc := range []struct {
		name, os, cpe, version, release, fix string
		affected                             bool
	}{
		{"before snapshot", "rhel:10.3", "cpe:/o:redhat:enterprise_linux:10.3", "0.10.0", "1.el10", "0.10.0^124.git-1.el10", true},
		{"older snapshot", "rhel:10.3", "cpe:/o:redhat:enterprise_linux:10.3", "0.10.0^123.git", "1.el10", "0.10.0^124.git-1.el10", true},
		{"at snapshot fix", "rhel:10.3", "cpe:/o:redhat:enterprise_linux:10.3", "0.10.0^124.git", "1.el10", "0.10.0^124.git-1.el10", false},
		{"next release", "rhel:10.3", "cpe:/o:redhat:enterprise_linux:10.3", "0.10.1", "1.el10", "0.10.0^124.git-1.el10", false},
		{"caret in RPM release", "hummingbird:20251124", "", "0.10.0", "1.hum1^git1", "0.10.0-1.hum1^git2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			features, err := detectors.DetectFeatures(tc.os, map[string]*detectors.FeatureFile{
				"var/lib/rpm/rpmdb.sqlite": {Data: []byte(fmt.Sprintf(`[{"n":%q,"v":%q,"r":%q}]`, pkg, tc.version, tc.release))},
			}, t.TempDir())
			require.NoError(t, err)
			require.Len(t, features, 1)
			require.Equal(t, tc.version+"-"+tc.release, features[0].Version.String())

			ns, _ := os2DB(&detectors.Namespace{Name: tc.os})
			v := common.VulShort{Name: "CVE-2026-0001", Namespace: ns, Fixin: []common.FeaShort{{Name: pkg, Version: tc.fix}}}
			if tc.cpe != "" {
				v.CPEs = []string{tc.cpe}
				features[0].CPEs = utils.NewSet(tc.cpe)
			}
			vuls, modules := searchAffectedFeature(makeFeatureMap([]common.VulShort{v}, ns), ns, features[0])
			if tc.affected {
				require.Len(t, vuls, 1)
				require.Equal(t, tc.fix, vuls[0].Fixin[0].Version)
				require.Equal(t, []detectors.ModuleVul{{Name: v.Name, Status: share.ScanVulStatus_FixExists}}, modules)
			} else {
				require.Empty(t, vuls)
				require.Empty(t, modules)
			}
		})
	}
}

// A RHEL 10 record lists one fix per maintenance branch (EUS 10.0, EUS 10.2,
// mainline 10.3). The scan must report the CVE once per package, with the
// newest (mainline) fix, not once per branch with the EUS 10.0 build.
func TestRedHatCSAFRHEL10ReportsOneRowPerPackage(t *testing.T) {
	const ns = "redhat_csaf:rhel10"
	cpes := []string{
		"cpe:/o:redhat:enterprise_linux:10.2",
		"cpe:/o:redhat:enterprise_linux:10.3",
		"cpe:/o:redhat:enterprise_linux_eus:10.0",
	}
	fixes := []string{"8.12.1-1.el10_0.10", "8.12.1-4.el10_2.3", "8.12.1-9.el10_3"}
	short := common.VulShort{Name: "CVE-2026-12064", Namespace: ns, CPEs: cpes}
	full := common.VulFull{Name: "CVE-2026-12064", Namespace: ns, Severity: "High", CPEs: cpes}
	for _, pkg := range []string{"curl", "libcurl-minimal"} {
		for _, v := range fixes {
			short.Fixin = append(short.Fixin, common.FeaShort{Name: pkg, Version: v})
			full.FixedIn = append(full.FixedIn, common.FeaFull{Name: pkg, Version: v})
		}
	}
	vfs := map[string]common.VulFull{ns + ":CVE-2026-12064": full}
	mainline := utils.NewSet("cpe:/o:redhat:enterprise_linux:10.3", "cpe:/o:redhat:enterprise_linux:10::baseos")

	cases := []struct {
		installed string
		want      int
	}{
		{"8.9.1-5.el10", 1},
		// Known limitation: records do not say which fix belongs to which
		// branch, so a patched EUS 10.2 build is still below the newest fix.
		{"8.12.1-4.el10_2.3", 1},
		{"8.12.1-9.el10_3", 0},
	}
	for _, tc := range cases {
		version, err := utils.NewVersion(tc.installed)
		require.NoError(t, err)
		features := []detectors.FeatureVersion{
			{Package: "curl", Version: version, CPEs: mainline},
			{Package: "libcurl-minimal", Version: version, CPEs: mainline},
		}

		mv := makeFeatureMap([]common.VulShort{short}, ns)
		items := getVulItemList(getFullAffectedVul(getAffectedVul(mv, features, ns), vfs), "redhat_csaf")

		got := map[string][]string{}
		for _, it := range items {
			got[it.PackageName] = append(got[it.PackageName], it.FixedVersion)
		}
		if tc.want == 0 {
			require.Empty(t, got, tc.installed)
			continue
		}
		require.Equal(t, map[string][]string{
			"curl":            {"8.12.1-9.el10_3"},
			"libcurl-minimal": {"8.12.1-9.el10_3"},
		}, got, tc.installed)
	}
}
