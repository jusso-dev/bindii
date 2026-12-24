package rollout

import (
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// A minimal RFC 8941 structured field parser covering what HTTP Message
// Signatures need: dictionaries whose members are inner lists of strings
// (with parameters) or byte sequences, and bare items as parameter values.

var errSF = errors.New("malformed structured field")

type sfParam struct {
	Key string
	Val any // string (sf-string), sfToken, int64, bool, []byte
}

type sfToken string

type sfItem struct {
	Val    any
	Params []sfParam
}

type sfMember struct {
	Key    string
	Inner  []sfItem // set when the member is an inner list
	Item   *sfItem  // set when the member is a bare item
	Params []sfParam
}

type sfParser struct {
	s string
	i int
}

func (p *sfParser) ws() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *sfParser) sp() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func isLCAlpha(c byte) bool { return c >= 'a' && c <= 'z' }

// isTchar reports whether c is an RFC 9110 token character.
func isTchar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *sfParser) key() (string, error) {
	if p.i >= len(p.s) || (!isLCAlpha(p.s[p.i]) && p.s[p.i] != '*') {
		return "", errSF
	}
	st := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if isLCAlpha(c) || isDigit(c) || c == '_' || c == '-' || c == '.' || c == '*' {
			p.i++
			continue
		}
		break
	}
	return p.s[st:p.i], nil
}

func (p *sfParser) bare() (any, error) {
	if p.i >= len(p.s) {
		return nil, errSF
	}
	c := p.s[p.i]
	switch {
	case c == '"':
		p.i++
		var b strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			p.i++
			switch {
			case c == '\\':
				if p.i >= len(p.s) || (p.s[p.i] != '"' && p.s[p.i] != '\\') {
					return nil, errSF
				}
				b.WriteByte(p.s[p.i])
				p.i++
			case c == '"':
				return b.String(), nil
			case c < 0x20 || c > 0x7e:
				return nil, errSF
			default:
				b.WriteByte(c)
			}
		}
		return nil, errSF
	case c == ':':
		p.i++
		end := strings.IndexByte(p.s[p.i:], ':')
		if end < 0 {
			return nil, errSF
		}
		raw := p.s[p.i : p.i+end]
		p.i += end + 1
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, errSF
		}
		return b, nil
	case c == '?':
		if p.i+1 >= len(p.s) || (p.s[p.i+1] != '0' && p.s[p.i+1] != '1') {
			return nil, errSF
		}
		v := p.s[p.i+1] == '1'
		p.i += 2
		return v, nil
	case c == '-' || isDigit(c):
		st := p.i
		if c == '-' {
			p.i++
		}
		for p.i < len(p.s) && isDigit(p.s[p.i]) {
			p.i++
		}
		if p.i < len(p.s) && p.s[p.i] == '.' {
			return nil, errSF // decimals are not used by signatures
		}
		if p.i-st > 16 {
			return nil, errSF
		}
		n, err := strconv.ParseInt(p.s[st:p.i], 10, 64)
		if err != nil {
			return nil, errSF
		}
		return n, nil
	case isLCAlpha(c) || (c >= 'A' && c <= 'Z') || c == '*':
		st := p.i
		for p.i < len(p.s) {
			c := p.s[p.i]
			if isTchar(c) || c == ':' || c == '/' {
				p.i++
				continue
			}
			break
		}
		return sfToken(p.s[st:p.i]), nil
	}
	return nil, errSF
}

func (p *sfParser) params() ([]sfParam, error) {
	var out []sfParam
	for p.i < len(p.s) && p.s[p.i] == ';' {
		p.i++
		p.sp()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		var v any = true
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.i++
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		// A repeated key overwrites the earlier value (RFC 8941, 4.2.3.2).
		if i := slices.IndexFunc(out, func(p sfParam) bool { return p.Key == k }); i >= 0 {
			out[i].Val = v
			continue
		}
		out = append(out, sfParam{Key: k, Val: v})
		if len(out) > 32 {
			return nil, errSF
		}
	}
	return out, nil
}

func (p *sfParser) item() (sfItem, error) {
	v, err := p.bare()
	if err != nil {
		return sfItem{}, err
	}
	ps, err := p.params()
	return sfItem{Val: v, Params: ps}, err
}

// parseDict parses a dictionary field value.
func parseDict(s string) ([]sfMember, error) {
	p := &sfParser{s: s}
	p.sp()
	var out []sfMember
	for p.i < len(p.s) {
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		m := sfMember{Key: k}
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.i++
			if p.i < len(p.s) && p.s[p.i] == '(' {
				p.i++
				for {
					p.sp()
					if p.i >= len(p.s) {
						return nil, errSF
					}
					if p.s[p.i] == ')' {
						p.i++
						break
					}
					it, err := p.item()
					if err != nil {
						return nil, err
					}
					m.Inner = append(m.Inner, it)
					if len(m.Inner) > 64 {
						return nil, errSF
					}
					if p.i < len(p.s) && p.s[p.i] != ' ' && p.s[p.i] != ')' {
						return nil, errSF
					}
				}
				if m.Inner == nil {
					m.Inner = []sfItem{}
				}
				if m.Params, err = p.params(); err != nil {
					return nil, err
				}
			} else {
				it, err := p.item()
				if err != nil {
					return nil, err
				}
				m.Item = &it
			}
		} else {
			ps, err := p.params()
			if err != nil {
				return nil, err
			}
			m.Item = &sfItem{Val: true, Params: ps}
		}
		// A repeated key overwrites the earlier member (RFC 8941, 4.2.2).
		if i := slices.IndexFunc(out, func(o sfMember) bool { return o.Key == m.Key }); i >= 0 {
			out[i] = m
		} else {
			out = append(out, m)
		}
		if len(out) > 16 {
			return nil, errSF
		}
		p.ws()
		if p.i >= len(p.s) {
			break
		}
		if p.s[p.i] != ',' {
			return nil, errSF
		}
		p.i++
		p.ws()
		if p.i >= len(p.s) {
			return nil, errSF
		}
	}
	return out, nil
}

// serialise helpers (RFC 8941 section 4.1).

func serBare(b *strings.Builder, v any) {
	switch x := v.(type) {
	case string:
		b.WriteByte('"')
		for i := 0; i < len(x); i++ {
			if x[i] == '"' || x[i] == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(x[i])
		}
		b.WriteByte('"')
	case sfToken:
		b.WriteString(string(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case bool:
		if x {
			b.WriteString("?1")
		} else {
			b.WriteString("?0")
		}
	case []byte:
		b.WriteByte(':')
		b.WriteString(base64.StdEncoding.EncodeToString(x))
		b.WriteByte(':')
	}
}

func serParams(b *strings.Builder, ps []sfParam) {
	for _, p := range ps {
		b.WriteByte(';')
		b.WriteString(p.Key)
		if v, ok := p.Val.(bool); ok && v {
			continue
		}
		b.WriteByte('=')
		serBare(b, p.Val)
	}
}

// serInner serialises an inner list with its parameters.
func serInner(items []sfItem, ps []sfParam) string {
	var b strings.Builder
	b.WriteByte('(')
	for i, it := range items {
		if i > 0 {
			b.WriteByte(' ')
		}
		serBare(&b, it.Val)
		serParams(&b, it.Params)
	}
	b.WriteByte(')')
	serParams(&b, ps)
	return b.String()
}

func param(ps []sfParam, k string) (any, bool) {
	for _, p := range ps {
		if p.Key == k {
			return p.Val, true
		}
	}
	return nil, false
}
