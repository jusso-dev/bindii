package scoring

import "testing"

func TestPackagesInPaths(t *testing.T) {
	for in, want := range map[string]string{
		"/simple/requests/": "/simple/{package}/",
		"/simple/web.py/":   "/simple/{package}/",
		"/api/packages/acme/pypi/simple/charset-normalizer/":               "/api/packages/acme/pypi/simple/{package}/",
		"/p2/symfony/console.json":                                         "/p2/{package}/{package}.json",
		"/api/packages/acme/composer/p2/monolog/monolog~dev.json":          "/api/packages/acme/composer/p2/{package}/{package}.json",
		"/github.com/!burnt!sushi/toml/@v/list":                            "/github.com/{package}",
		"/goproxy/golang.org/x/text/@v/v0.3.7.info":                        "/goproxy/golang.org/{package}",
		"/go.starlark.net/@v/v2.0.0+incompatible.mod":                      "/go.starlark.net/{package}",
		"/github.com/a/b/@latest":                                          "/github.com/{package}",
		"/maven2/org/apache/maven/maven-core/3.12.0/maven-core-3.12.0.pom": "/maven2/{package}/{package}.pom",
		"/repository/libs/commons/lang3/3.12/lang3-3.12-sources.jar.sha1":  "/repository/{package}/{package}.jar",
		"/nexus/x/com/acme/core/1.0-SNAPSHOT/core-1.0-20240101.12-1.jar":   "/nexus/{package}/{package}.jar",
		"/api/packages/acme/maven/com/acme/core/maven-metadata.xml.sha256": "/api/packages/acme/maven/{package}/maven-metadata.xml",
		"/v3-flatcontainer/newtonsoft.json/index.json":                     "/v3-flatcontainer/{package}/index.json",
		"/v3/registration5-gz-semver2/serilog/index.json":                  "/v3/{b64}/{package}/index.json",
		"/api/packages/acme/nuget/package/serilog/index.json":              "/api/packages/acme/nuget/package/{package}/index.json",
		"/repository/nuget-hosted/v3/content/serilog/index.json":           "/repository/nuget-hosted/v3/content/{package}/index.json",
	} {
		if got, _ := NormalisePath(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for _, p := range []string{
		"/", "/simple/", "/simple", "/requests/",
		"/simple/requests",     // a page of that name
		"/simple/.git/",        // no package
		"/simple/a'or'1/",      //
		"/simple/a/b/",         //
		"/p2/a/.env.json",      //
		"/p2/a/b.php",          //
		"/p2/b.json",           //
		"/github.com/a/@v/env", //
		"/@v/list",             //
		"/admin/@v/list",       // no module
		"/admin.php/a/@v/list", // a script
		"/a/github.com/b.php/@v/list",
		"/maven/b/c.jar", // Maven's names repeat the folders
		"/maven/app/1.0/app.jar",
		"/maven/app/1.0/x-1.0.jar",
		"/maven/admin.php/1.0/admin.php-1.0.jar",
		"/maven/admin.asmx/1.0/admin.asmx-1.0.jar",
		"/maven/backup/v1/backup-v1.zip",
		"/app/1.0/app-1.0.jar", // not in a repository
		"/app/maven-metadata.xml",
		"/maven/maven-metadata.xml",
		"/admin/index.json",
		"/api/v3/admin/index.json",
		"/content/admin/index.json",
		"/index.json",
	} {
		if got, _ := NormalisePath(p); got != p {
			t.Errorf("%s: %s", p, got)
		}
	}
}
