package scoring

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Build tools ask every repository they know for every package they need. That
// a company's own does not have most of them is the usual answer, and with a
// path for each it would look like somebody who tries out what there is. So the
// name of a package is a placeholder in the path, like a number or a digest.
//
// Only pip, Composer, Go, Maven (also Gradle) and NuGet ask like this. What
// stands before the repository stays as it is: otherwise anybody could try out
// folders and scripts by putting the name of a package behind them.
const aPackage = "{package}"

// script matches names of programs that many servers run whatever follows in
// the path.
var script = regexp.MustCompile(`(?i)\.(php[0-9]?|phtml|phar|f?cgi|pl|py|rb|lua|sh|exe|dll|as[pmh]x?|ashx|asmx|svc|axd|jsp[xf]?|jsf|do|action|cf[mc])$`)

// inRepository matches the folder of a Maven repository, or one above it.
var inRepository = regexp.MustCompile(`(?i)maven|^(m2|repository|repositories|artifactory|nexus|releases|snapshots)$`)

// moduleHost matches what the path of a Go module begins with.
var moduleHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)*\.[a-z]{2,}$`)

// hidePackage replaces the name of a package in the segments of a path, of
// which the first is empty. There may be fewer afterwards.
func hidePackage(segs []string) []string {
	n := len(segs)
	if n < 4 {
		return segs
	}
	file, parent, grand := segs[n-1], segs[n-2], segs[n-3]
	switch {
	case grand == "simple" && file == "": // PyPI
		if isPackageName(parent) {
			segs[n-2] = aPackage
		}
	case grand == "p2": // Composer
		if isPackageName(parent) && isPackageName(file) && strings.HasSuffix(file, ".json") {
			segs[n-2], segs[n-1] = aPackage, aPackage+".json"
		}
	case parent == "@v" || file == "@latest": // Go
		return hideModule(segs)
	case file == "index.json": // NuGet
		above := segs[n-4]
		if isPackageName(parent) && (strings.Contains(grand, "flatcontainer") || strings.HasPrefix(grand, "registration") ||
			(above == "nuget" || above == "v3") && slices.Contains([]string{"package", "content", "download", "metadata"}, grand)) {
			segs[n-2] = aPackage
		}
	default:
		return hideArtefact(segs)
	}
	return segs
}

// hideModule does it for a Go module, github.com/owner/name for example. Its host
// stays: there are not many, and a script or a file could have such a name.
func hideModule(segs []string) []string {
	n := len(segs)
	end, file := n-1, segs[n-1] // end of the module
	if file != "@latest" {
		end--
		if !isPackageName(file) || file != "list" && !slices.Contains([]string{".info", ".mod", ".zip"}, path.Ext(file)) {
			return segs
		}
	}
	start := slices.IndexFunc(segs, moduleHost.MatchString)
	if start < 1 || start >= end || !arePackageNames(segs[start:end]) {
		return segs
	}
	return append(slices.Clone(segs[:start+1]), aPackage)
}

// hideArtefact does it for Maven: group/name/version/name-version.pom, where
// the group may be several folders, or the list of versions of a name.
func hideArtefact(segs []string) []string {
	n := len(segs)
	file := segs[n-1]
	for _, sum := range []string{".sha1", ".sha256", ".sha512", ".md5", ".asc"} {
		file = strings.TrimSuffix(file, sum)
	}
	if file != "maven-metadata.xml" {
		name, version, ext := segs[n-3], strings.TrimSuffix(segs[n-2], "-SNAPSHOT"), path.Ext(file)
		if !strings.HasPrefix(file, name+"-"+version) || !slices.Contains([]string{".pom", ".jar", ".module", ".aar", ".klib"}, ext) || !isPackageName(file) {
			return segs
		}
		file = aPackage + ext
	}
	start := 1 + slices.IndexFunc(segs, inRepository.MatchString)
	if start < 2 || start >= n-1 || !arePackageNames(segs[start:n-1]) {
		return segs
	}
	return append(slices.Clone(segs[:start]), aPackage, file)
}

func arePackageNames(segs []string) bool {
	return !slices.ContainsFunc(segs, func(s string) bool { return !isPackageName(s) || script.MatchString(s) })
}

// isPackageName accepts letters, digits and what repositories allow besides,
// but not at the start, except for the ! that Go writes before a capital.
func isPackageName(s string) bool {
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '!':
		case i > 0 && strings.IndexByte("._-~+", c) >= 0:
		default:
			return false
		}
	}
	return s != "" && len(s) <= 128
}
