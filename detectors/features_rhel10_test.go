package detectors

import (
	"testing"

	"github.com/neuvector/neuvector/share/utils"
	"github.com/stretchr/testify/require"
)

func TestDetectRHEL10Namespace(t *testing.T) {
	ns := DetectNamespace(map[string]*FeatureFile{
		"usr/lib/os-release": {Data: []byte("NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nVERSION_ID=\"10.3\"\n")},
	})
	require.NotNil(t, ns)
	require.Equal(t, "rhel:10.3", ns.Name)
}

// UBI 10 images have no content manifest, so packages get the CPEs of the
// RHEL 10 BaseOS and AppStream repositories from the Red Hat CPE map.
func TestDetectRPMRHEL10DefaultCPEs(t *testing.T) {
	saved := rpms
	t.Cleanup(func() { rpms = saved })
	rpms = rpmsMap{Data: map[string]map[string][]string{
		"rhel-10-for-x86_64-baseos-rpms":     {"cpes": {"cpe:/o:redhat:enterprise_linux:10.3", "cpe:/o:redhat:enterprise_linux:10::baseos"}},
		"rhel-10-for-x86_64-appstream-rpms":  {"cpes": {"cpe:/o:redhat:enterprise_linux:10.3", "cpe:/a:redhat:enterprise_linux:10::appstream"}},
		"rhel-10-for-x86_64-baseos-eus-rpms": {"cpes": {"cpe:/o:redhat:enterprise_linux_eus:10.0"}},
	}}
	files := map[string]*FeatureFile{
		"var/lib/rpm/rpmdb.sqlite": {Data: []byte(`[{"n":"curl","v":"8.9.1","r":"5.el10"}]`)},
	}

	pkgs, err := detectRPM("rhel:10.3", files, "")
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	require.Equal(t, utils.NewSet(
		"cpe:/o:redhat:enterprise_linux:10.3",
		"cpe:/o:redhat:enterprise_linux:10::baseos",
		"cpe:/a:redhat:enterprise_linux:10::appstream"), pkgs[0].CPEs)

	// A bare VERSION_ID="10" gives namespace rhel:10, which is also routed
	// to the RHEL 10 CSAF rules and needs the same defaults.
	pkgs, err = detectRPM("rhel:10", files, "")
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	require.Equal(t, utils.NewSet(
		"cpe:/o:redhat:enterprise_linux:10.3",
		"cpe:/o:redhat:enterprise_linux:10::baseos",
		"cpe:/a:redhat:enterprise_linux:10::appstream"), pkgs[0].CPEs)

	// RHEL 9 keeps its built-in defaults.
	pkgs, err = detectRPM("rhel:9.6", files, "")
	require.NoError(t, err)
	require.True(t, pkgs[0].CPEs.Contains("cpe:/o:redhat:enterprise_linux:9::baseos"))
}
