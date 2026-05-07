package gomemdump

import (
	"strings"

	"gomemdump/internal/logger"
)

// Rejection reason strings. Stable across calls; used for both debug logs
// and summary counters.
const (
	reasonOversized   = "oversized"
	reasonSystem      = "system"
	reasonNonData     = "non_data"
	reasonForeignPkg  = "foreign_pkg"
	reasonApkZip      = "apk_zip"
	reasonAnonNonExec = "anon_non_exec"
	reasonDexDisabled = "dex_disabled"
	reasonAotBundle   = "aot_bundle"
)

// filterSegments returns only the segments worth dumping.
//
// Diagnostic output (debug level):
//   - Per-segment rejection logs are only emitted for app-owned segments that
//     were dropped. These are the cases a user is most likely to investigate
//     ("why didn't my library dump?"). Non-app segments (/system, [vdso],
//     pre-start) are counted silently and summarised once at the end to keep
//     output actionable instead of flooding with kernel/system noise.
func filterSegments(entries []MapEntry, pkgName string, opts Options) []MapEntry {
	started := false
	out := make([]MapEntry, 0, len(entries))

	counts := map[string]int{}
	preStart, libFiltered := 0, 0

	for _, e := range entries {
		if !started {
			if strings.Contains(e.Path, pkgName) && e.isExec() {
				started = true
			} else {
				preStart++
				continue
			}
		}
		keep, reason := classifySegment(e, pkgName, opts)
		if !keep {
			counts[reason]++
			if shouldLogRejection(reason, e.Path) {
				logger.Debug("segment skipped",
					"reason", reason,
					"path", e.Path,
					"start_addr", e.StartAddr,
					"end_addr", e.EndAddr,
					"size", ToByteSize(e.size()),
					"perms", e.Perms,
				)
			}
			continue
		}
		if opts.LibFilter != "" && !strings.Contains(e.Path, opts.LibFilter) {
			libFiltered++
			logger.Debug("segment filtered",
				"reason", "lib_filter",
				"path", e.Path,
				"filter", opts.LibFilter,
			)
			continue
		}
		out = append(out, e)
	}

	logger.Debug("filter summary",
		"kept", len(out),
		"pre_start", preStart,
		"system", counts[reasonSystem],
		"oversized", counts[reasonOversized],
		"non_data", counts[reasonNonData],
		"foreign_pkg", counts[reasonForeignPkg],
		"apk_zip", counts[reasonApkZip],
		"anon_non_exec", counts[reasonAnonNonExec],
		"dex_disabled", counts[reasonDexDisabled],
		"aot_bundle", counts[reasonAotBundle],
		"lib_filtered", libFiltered,
	)

	return out
}

// shouldLogRejection decides whether a skipped segment is worth a per-line
// debug log. Only app-relevant anomalies qualify.
func shouldLogRejection(reason, path string) bool {
	switch reason {
	case reasonOversized, reasonApkZip:
		return true
	case reasonForeignPkg:
		return strings.Contains(path, "/data/")
	}
	return false
}

// classifySegment returns (keep, reason). When keep is false, reason names
// the rule that rejected it.
func classifySegment(e MapEntry, pkgName string, opts Options) (bool, string) {
	if e.size() >= MaxDumpSize {
		return false, reasonOversized
	}
	// DEX artifacts bypass the generic system-path reject and are instead
	// evaluated by the app-ownership rules below. Everything else still goes
	// through shouldSkip.
	if !isDexArtifact(e.Path) && shouldSkip(e.Path, e.StartAddr, e.EndAddr) {
		return false, reasonSystem
	}
	if e.isAnon() {
		if e.isExec() {
			return true, ""
		}
		return false, reasonAnonNonExec
	}
	// File-backed from here down.
	if isDexArtifact(e.Path) {
		if !opts.DumpDex {
			return false, reasonDexDisabled
		}
		if !isAppOwnedDexPath(e.Path, pkgName) {
			// Not the user's app — foreign framework, WebView, system_ext...
			if strings.HasPrefix(e.Path, "/system/") || strings.HasPrefix(e.Path, "/system_ext/") || strings.HasPrefix(e.Path, "/apex/") {
				return false, reasonSystem
			}
			return false, reasonForeignPkg
		}
		// Skip the AOT bundle (base.odex/base.vdex/base.art). It is a
		// deterministic recompile of the APK's classes.dex; the valuable
		// artifacts are the raw classes*.dex inside the APK and any
		// Anonymous-DexFile@* mappings from dynamic loaders.
		if isAotBundle(e.Path) {
			return false, reasonAotBundle
		}
		return true, ""
	}
	// Non-DEX file-backed: must live in /data and belong to the app.
	if !isAppDataPath(e.Path) {
		return false, reasonNonData
	}
	if !strings.Contains(e.Path, pkgName) {
		return false, reasonForeignPkg
	}
	// Skip APK files mapped from offset 0 (the central directory / raw zip).
	if strings.HasSuffix(e.Path, ".apk") && e.Offset == 0 {
		return false, reasonApkZip
	}
	if !e.isExec() {
		return false, reasonAnonNonExec
	}
	return true, ""
}

// shouldSkip returns true for non-DEX segments that are never useful to dump.
// DEX/OAT paths are handled separately by classifySegment so that the user's
// own app-owned DEX survives the /system/ and /data/ filters.
func shouldSkip(path string, start, end uint64) bool {
	p := strings.ToLower(path)
	switch {
	case p == "[vdso]", p == "[vvar]", p == "[vectors]":
		return true
	case strings.HasPrefix(p, "/system/"), strings.HasPrefix(p, "/dev/"),
		strings.HasPrefix(p, "/apex/"), strings.HasPrefix(p, "/system_ext/"):
		return true
	case strings.Contains(p, ":dalvik-"), strings.Contains(p, "stack_depot"),
		strings.Contains(p, "/resources.arsc"), strings.Contains(p, "jit-zygote-cache"):
		return true
	}
	return !IsInMemRange(start, end)
}

// isDexArtifact matches paths that hold Dalvik bytecode or ART compilation
// output. Case-insensitive.
func isDexArtifact(path string) bool {
	p := strings.ToLower(path)
	return strings.HasSuffix(p, ".dex") ||
		strings.HasSuffix(p, ".oat") ||
		strings.HasSuffix(p, ".odex") ||
		strings.HasSuffix(p, ".vdex") ||
		strings.HasSuffix(p, ".art")
}

// isAppDataPath reports whether path lives in a tree the app can legitimately
// own non-DEX segments from.
func isAppDataPath(path string) bool {
	return strings.HasPrefix(path, "/data/data/") ||
		strings.HasPrefix(path, "/data/app/") ||
		strings.HasPrefix(path, "/data/user/")
}

// isAotBundle matches the app-level AOT artifacts ART produces at install
// time: /oat/<arch>/base.{odex,vdex,art}. These are deterministic recompiles
// of the APK's classes*.dex — dumping them adds no information over pulling
// the APK and reading its DEX directly. Anonymous-DexFile@* and other
// dynamic-loaded DEX are NOT matched here.
func isAotBundle(path string) bool {
	base := path
	if idx := strings.LastIndexByte(path, '/'); idx >= 0 {
		base = path[idx+1:]
	}
	return strings.Contains(path, "/oat/") && strings.HasPrefix(base, "base.")
}

// isAppOwnedDexPath reports whether a DEX/OAT/ODEX/VDEX/ART path is owned by
// the target app and therefore worth dumping. Kept narrow on purpose:
//
//  1. /data/app/<hash>/<pkg>-<hash>/...  — installed APK's compiled artifacts.
//  2. /data/data/<pkg>/... and /data/user/<uid>/<pkg>/... — app private
//     storage (DexClassLoader cache, Anonymous-DexFile dumps).
//  3. /data/local/tmp/... — dev/debug sideload or dynamic load target.
//  4. APK entries (zip-mapped, Offset>0) under the app's own /data/app dir —
//     catches classes.dex, classes2.dex loaded straight from the APK.
//
// Notably excluded: /data/dalvik-cache (shared boot classpath + system OAT),
// /system/framework, /system_ext, other package dirs under /data/app.
func isAppOwnedDexPath(path, pkgName string) bool {
	if pkgName == "" {
		return false
	}
	if strings.HasPrefix(path, "/data/local/tmp/") {
		return true
	}
	// /data/data/<pkg>/... or /data/user/<n>/<pkg>/...
	if strings.HasPrefix(path, "/data/data/"+pkgName+"/") ||
		strings.Contains(path, "/data/user/") && strings.Contains(path, "/"+pkgName+"/") {
		return true
	}
	// /data/app/<install-hash>/<pkg>-<hash>/... — the dir segment containing
	// pkgName must start with "<pkgName>-" to avoid matching other packages
	// that merely share a prefix.
	if strings.HasPrefix(path, "/data/app/") {
		if idx := strings.Index(path, "/"+pkgName+"-"); idx >= 0 {
			return true
		}
	}
	return false
}
