package common

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNs2StringRedHatCSAF(t *testing.T) {
	for ns, want := range map[string][2]string{
		"redhat_csaf:rolling": {"Red Hat Hummingbird", "rolling"},
		"redhat_csaf:rhel10":  {"Red Hat Linux", "10"},
		"centos:9":            {"Red Hat Linux", "9"},
	} {
		os, ver := ns2String(ns)
		require.Equal(t, want, [2]string{os, ver}, ns)
	}
}
