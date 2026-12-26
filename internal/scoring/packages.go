package scoring

import (
	"slices"
	"strings"
)

// packageLookup reports whether an escaped path asks a package repository
// whether it has something, in a way that only the protocol of pip, Composer,
// Go, Maven (also Gradle) or NuGet has. These ask every repository they know
// for every package they need. That one of them does not have it is the usual
// answer, and says nothing about who asks.
//
// Only plain names count, so that nothing else can be tried out in their place.
func packageLookup(path string) bool {
	dir, file := cutLast(strings.TrimSuffix(path, "/"))
	dir, parent := cutLast(dir)
	above, grand := cutLast(dir)
	switch {
	case !isPackageName(parent) && parent != "@v" || !isPackageName(file) && file != "@latest":
		return false
	case parent == "simple": // PyPI
		return strings.HasSuffix(path, "/")
	case strings.HasSuffix(path, "/"):
		return false
	case grand == "p2": // Composer
		return strings.HasSuffix(file, ".json")
	case parent == "@v": // Go
		return isPackageName(grand) && (file == "list" || hasSuffix(file, ".info", ".mod", ".zip"))
	case file == "@latest":
		return true
	case file == "index.json": // NuGet
		_, top := cutLast(above)
		return strings.Contains(grand, "flatcontainer") || strings.HasPrefix(grand, "registration") ||
			(top == "nuget" || top == "v3") && slices.Contains([]string{"package", "content", "download", "metadata"}, grand)
	}
	// Maven: group/name/version/name-version.pom, and a checksum or a signature
	// of it.
	for _, s := range []string{".sha1", ".sha256", ".sha512", ".md5", ".asc"} {
		file = strings.TrimSuffix(file, s)
	}
	return file == "maven-metadata.xml" ||
		isPackageName(grand) && strings.HasPrefix(file, grand+"-"+strings.TrimSuffix(parent, "-SNAPSHOT")) && hasSuffix(file, ".pom", ".jar", ".module", ".aar", ".klib")
}

func cutLast(path string) (dir, last string) {
	i := strings.LastIndexByte(path, '/')
	return path[:max(i, 0)], path[i+1:]
}

func hasSuffix(s string, suffixes ...string) bool {
	return slices.ContainsFunc(suffixes, func(x string) bool { return strings.HasSuffix(s, x) })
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
