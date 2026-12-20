package deception

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"
	"text/template"
	"time"

	"github.com/jusso-dev/bindii/decoys"
)

// Template is a decoy response template.
type Template struct {
	Name        string
	ContentType string
	tmpl        *template.Template
}

var contentTypes = map[string]string{
	"dotenv":       "text/plain; charset=utf-8",
	"git_config":   "text/plain; charset=utf-8",
	"wp_login":     "text/html; charset=utf-8",
	"actuator_env": "application/vnd.spring-boot.actuator.v3+json",
	"mcp_fake":     "application/json",
	"llm_fake":     "application/json",
	"listing":      "text/html; charset=utf-8",
	"generic_404":  "text/html; charset=utf-8",
}

// LoadTemplates parses the embedded templates.
func LoadTemplates() (map[string]*Template, error) {
	out := map[string]*Template{}
	err := fs.WalkDir(decoys.Templates, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".tmpl") {
			return err
		}
		data, err := fs.ReadFile(decoys.Templates, p)
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(p, ".tmpl")
		t, err := template.New(name).Option("missingkey=error").Parse(string(data))
		if err != nil {
			return fmt.Errorf("template %s: %w", name, err)
		}
		ct := contentTypes[name]
		if ct == "" {
			ct = "text/plain; charset=utf-8"
		}
		out[name] = &Template{Name: name, ContentType: ct, tmpl: t}
		return nil
	})
	return out, err
}

// renderData is passed to templates.
type renderData struct {
	Host   string
	Path   string
	Date   string
	Unix   int64
	canary func(n int) string
	issued []string
}

// Canary returns the n-th canary value for this response, issuing it on
// first use.
func (d *renderData) Canary(n int) string {
	if n < 1 || n > 32 {
		return ""
	}
	for len(d.issued) < n {
		d.issued = append(d.issued, d.canary(len(d.issued)+1))
	}
	return d.issued[n-1]
}

// Render executes the template. canary is called for each distinct canary
// index the template uses; nil means templates get plain random-looking
// placeholders without registry tracking.
func (t *Template) Render(host, path string, now time.Time, canary func(n int) string) ([]byte, []string, error) {
	d := &renderData{Host: sanitise(host, 255), Path: sanitise(path, 512), Date: now.UTC().Format("2006-01-02"), Unix: now.Unix(), canary: canary}
	var buf bytes.Buffer
	if err := t.tmpl.Execute(&buf, d); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), d.issued, nil
}

// sanitise keeps request-derived values safe to embed in text, HTML and
// JSON templates: printable ASCII without markup or quote characters.
func sanitise(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || strings.IndexByte(`<>"'&\`+"`", c) >= 0 {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
