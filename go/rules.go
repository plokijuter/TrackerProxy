package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var regexCache sync.Map // pattern -> *regexp.Regexp

func getRegexp(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	regexCache.Store(pattern, re)
	return re, nil
}

// DomainMatch checks if a domain matches a glob pattern like "*.example.com"
func DomainMatch(domain, pattern string) bool {
	if pattern == "" {
		return true
	}
	// filepath.Match doesn't handle "*.example.com" matching "sub.example.com"
	// but handles "*.com" matching "example.com". For our use case, implement
	// a simple glob: if pattern starts with "*.", match the suffix
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(domain, suffix) {
			return true
		}
		// Also match the exact domain without the wildcard prefix
		if domain == pattern[2:] {
			return true
		}
	}
	matched, _ := filepath.Match(pattern, domain)
	return matched
}

// MatchRule finds the first matching rule for a given domain and port
func MatchRule(domain string, port int, rules []Rule) *Rule {
	for i := range rules {
		r := &rules[i]
		// Check domain
		if r.Match.Domain != "" && !DomainMatch(domain, r.Match.Domain) {
			continue
		}
		// Check port
		if len(r.Match.Port) > 0 {
			found := false
			for _, p := range r.Match.Port {
				if p == port {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		return r
	}
	return nil
}

// MatchRuleURL checks if a URL matches a rule's URL regex
func MatchRuleURL(url string, rule *Rule) bool {
	if rule.Match.URLRegex == "" {
		return true
	}
	re, err := getRegexp(rule.Match.URLRegex)
	if err != nil {
		return false
	}
	return re.MatchString(url)
}

// MatchRuleMethod checks if an HTTP method matches a rule's method filter
func MatchRuleMethod(method string, rule *Rule) bool {
	if rule.Match.Method == "" {
		return true
	}
	return strings.EqualFold(method, rule.Match.Method)
}
