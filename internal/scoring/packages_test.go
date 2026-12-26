package scoring

import "testing"

func TestPackageLookup(t *testing.T) {
	for _, p := range []string{
		"/simple/requests/",
		"/api/packages/acme/pypi/simple/charset-normalizer/",
		"/repository/pypi-internal/simple/2to3/",
		"/p2/symfony/console.json",
		"/api/packages/acme/composer/p2/monolog/monolog~dev.json",
		"/github.com/!burnt!sushi/toml/@v/list",
		"/goproxy/golang.org/x/text/@v/v0.3.7.info",
		"/github.com/a/b/@v/v2.0.0+incompatible.mod",
		"/github.com/a/b/@latest",
		"/maven2/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.pom",
		"/maven2/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0-sources.jar.sha1",
		"/repository/snapshots/com/acme/core/1.0-SNAPSHOT/core-1.0-20240101.120000-1.jar",
		"/repository/releases/com/acme/core/maven-metadata.xml.sha256",
		"/v3-flatcontainer/newtonsoft.json/index.json",
		"/v3/registration5-gz-semver2/serilog/index.json",
		"/api/packages/acme/nuget/package/serilog/index.json",
		"/repository/nuget-hosted/v3/content/serilog/index.json",
	} {
		if !packageLookup(p) {
			t.Errorf("%s is one", p)
		}
	}
	for _, p := range []string{
		"", "/", "//", "/simple/", "/simple", "/requests/",
		"/simple/requests",   // a page of that name
		"/simple/.git/",      // no package
		"/simple/%2e%2e/",    // nor this
		"/simple/a'or'1/",    //
		"/simple/a/b/",       //
		"/p2/a/.env.json",    //
		"/p2/a/b.php",        //
		"/p2/b.json",         //
		"/a/@v/config",       //
		"/@v/list",           //
		"/.env/@v/list",      //
		"/a/b/c.jar",         // Maven's names repeat the directories
		"/app/1.0/app.jar",   //
		"/app/1.0/x-1.0.jar", //
		"/backup/2024/backup-2024.zip",
		"/admin/index.json",
		"/api/v3/admin/index.json",
		"/content/admin/index.json",
		"/index.json",
	} {
		if packageLookup(p) {
			t.Errorf("%s is none", p)
		}
	}
}

// A repository that does not have a package says nothing about the client.
// Everything else that it refuses does.
func TestMissingPackagesAreNoFeedback(t *testing.T) {
	event := func(method, path, query string, status int) *Event {
		ev := &Event{Method: method}
		ev.SetText(path, query, nil)
		ev.SetStatus(status)
		return ev
	}
	const p = "/simple/requests/"
	for _, status := range []int{403, 404, 410} {
		if event("GET", p, "", status).Rejected() || event("HEAD", p, "", status).Rejected() {
			t.Errorf("%d counts", status)
		}
	}
	for name, ev := range map[string]*Event{
		"another error":   event("GET", p, "", 400),
		"a server error":  event("GET", p, "", 500),
		"a query":         event("GET", p, "q=1", 404),
		"another method":  event("POST", p, "", 404),
		"an ordinary 404": event("GET", "/complex/requests/", "", 404),
	} {
		if !ev.Rejected() {
			t.Errorf("%s does not count", name)
		}
	}
}
