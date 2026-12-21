package cvetools

import (
	"testing"

	"github.com/neuvector/neuvector/share/utils"
	"github.com/stretchr/testify/require"
)

// Cases from rpm's tests/rpmvercmp.at.
func TestRPMVerCmp(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "2.0", -1},
		{"2.0", "1.0", 1},
		{"2.0.1", "2.0.1", 0},
		{"2.0", "2.0.1", -1},
		{"2.0.1a", "2.0.1", 1},
		{"5.5p1", "5.5p2", -1},
		{"5.5p10", "5.5p1", 1},
		{"10xyz", "10.1xyz", -1},
		{"xyz10", "xyz10.1", -1},
		{"xyz.4", "8", -1},
		{"8", "xyz.4", 1},
		{"1b.fc17", "1.fc17", -1},
		{"1.fc17", "1g.fc17", -1},
		{"1.0010", "1.9", 1},
		{"1.05", "1.5", 0},
		{"2_0", "2.0", 0},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0~rc1~git123", "1.0~rc1", -1},
		{"1.0^", "1.0", 1},
		{"1.0^git1", "1.0^git2", -1},
		{"1.0^git1", "1.01", -1},
		{"1.0^20160101", "1.0.1", -1},
		{"1.0~rc1^git1", "1.0~rc1", 1},
		{"1.0^git1~pre", "1.0^git1", -1},
		{"1.1.hum1", "1.hum1", 1},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, rpmVerCmp(tt.a, tt.b), "%s vs %s", tt.a, tt.b)
		require.Equal(t, -tt.want, rpmVerCmp(tt.b, tt.a), "%s vs %s", tt.b, tt.a)
	}
}

func TestCompareRPMVersion(t *testing.T) {
	v := func(s string) utils.Version {
		ver, err := utils.NewVersion(s)
		require.NoError(t, err)
		return ver
	}
	require.Equal(t, 1, compareRPMVersion(v("261.2-1.1.hum1"), v("261.2-1.hum1")))
	require.Equal(t, -1, compareRPMVersion(v("1.7.2-4.hum1"), v("1.7.2-4.2.hum1")))
	require.Equal(t, 0, compareRPMVersion(v("1:3.5.1-2.hum1"), v("1:3.5.1-2.hum1")))
	require.Equal(t, 1, compareRPMVersion(v("1:1.0-1.hum1"), v("9.9-1.hum1")))
	require.Equal(t, -1, compareRPMVersion(v("1.0-1.hum1"), utils.MaxVersion))
	require.Equal(t, 1, compareRPMVersion(v("1.0-1.hum1"), utils.MinVersion))
}
