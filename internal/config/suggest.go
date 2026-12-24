package config

import "strings"

// suggestKey returns the known key a mistyped one was probably meant to be,
// or "". Case and the choice of separator do not count as mistakes, so
// "trustedProxies" and "trusted-proxies" both suggest "trusted_proxies".
func suggestKey[V any](key string, known map[string]V) string {
	plain := func(s string) string {
		return strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(s))
	}
	typed := plain(key)
	// One mistake for each four letters, at most three: more is a guess.
	limit := min((len(typed)+3)/4, 3)
	best, bestDist := "", limit+1
	for k := range known {
		d := editDistance(typed, plain(k), limit)
		if d < bestDist || d == bestDist && d <= limit && k < best {
			best, bestDist = k, d
		}
	}
	return best
}

// editDistance is the number of single-byte insertions, deletions,
// replacements and swaps of neighbours between a and b, or limit+1 when it
// is more than limit.
func editDistance(a, b string, limit int) int {
	if len(a)-len(b) > limit || len(b)-len(a) > limit {
		return limit + 1
	}
	var before []int
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], before[j-2]+1)
			}
		}
		before, prev = prev, cur
	}
	return min(prev[len(b)], limit+1)
}
