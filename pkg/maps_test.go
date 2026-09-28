package gomemdump

import "testing"

func TestMergeSegments(t *testing.T) {
	base := MapEntry{StartAddr: 0x1000, EndAddr: 0x2000, Perms: "r--p", Path: "/data/data/com.app/lib.so"}
	tests := []struct {
		name string
		next MapEntry
		want int
	}{
		{"native text", MapEntry{0x2000, 0x3000, 0x1000, "r-xp", base.Path}, 1},
		{"gap", MapEntry{0x4000, 0x5000, 0x3000, "r-xp", base.Path}, 2},
		{"different file offset", MapEntry{0x2000, 0x3000, 0x9000, "r-xp", base.Path}, 2},
		{"anonymous allocation", MapEntry{0x2000, 0x3000, 0, "r-xp", "[anon]"}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mergeSegments([]MapEntry{base, tt.next})
			if len(got) != tt.want {
				t.Fatalf("got %d segments, want %d", len(got), tt.want)
			}
			if tt.want == 1 && (!got[0].isExec() || got[0].Offset != 0 || got[0].EndAddr != 0x3000) {
				t.Fatalf("lost mapping metadata: %+v", got[0])
			}
		})
	}
	anon := []MapEntry{{0x1000, 0x2000, 0, "rw-p", "[anon]"}, {0x2000, 0x3000, 0, "r-xp", "[anon]"}}
	if len(mergeSegments(anon)) != 2 {
		t.Fatal("merged unrelated anonymous allocations")
	}
}

func TestParseMapLine(t *testing.T) {
	for _, line := range []string{"2000-1000 rw-p 0 00:00 0", "1000-1000 rw-p 0 00:00 0"} {
		if _, ok := parseMapLine(line); ok {
			t.Fatalf("accepted invalid range %q", line)
		}
	}
	e, ok := parseMapLine("1000-2000 r-xp 0 00:00 0 /memfd:jit-cache (deleted)")
	if !ok || e.Path != "/memfd:jit-cache" || !e.isAnon() {
		t.Fatalf("invalid parsed mapping: %+v", e)
	}
}

func TestFilterDoesNotRequireAppExecutableAnchor(t *testing.T) {
	entries := []MapEntry{
		{0x1000, 0x2000, 0, "r-xp", "[anon]"},
		{0x3000, 0x4000, 0, "r-xp", "/data/local/tmp/libtest.so"},
		{0x5000, 0x6000, 0, "r-xp", "/data/data/com.application/libforeign.so"},
		{0x7000, 0x8000, 0, "r--p", "/data/data/com.app/libnative.so"},
	}
	got := filterSegments(entries, "com.app", Options{})
	if len(got) != 3 || got[0] != entries[0] || got[1] != entries[1] || got[2] != entries[3] {
		t.Fatalf("wrong selected segments: %+v", got)
	}
}

func TestAppOwnershipUsesPackageDirectoryBoundaries(t *testing.T) {
	for _, tt := range []struct {
		path string
		want bool
	}{
		{"/data/data/com.app/lib.so", true},
		{"/data/user/0/com.app/lib.so", true},
		{"/data/user_de/10/com.app/lib.so", true},
		{"/data/app/~~hash/com.app-hash/base.apk", true},
		{"/data/app/com.app-1/base.apk", true},
		{"/data/local/tmp/lib.so", true},
		{"/data/data/com.application/lib.so", false},
		{"/data/user/0/com.other/com.app/lib.so", false},
		{"/tmp/data/user/0/com.app/classes.dex", false},
		{"/data/app/com.other-hash/com.app-hash/base.apk", false},
		{"/data/app/~~hash", false},
	} {
		if got := isAppOwnedPath(tt.path, "com.app"); got != tt.want {
			t.Errorf("ownership of %s: got %v, want %v", tt.path, got, tt.want)
		}
	}
}
