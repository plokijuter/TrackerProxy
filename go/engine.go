package main

import (
	"encoding/base64"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Exchange represents a single HTTP request/response pair
type Exchange struct {
	ID              int         `json:"id"`
	Timestamp       time.Time   `json:"timestamp"`
	ClientAddr      string      `json:"client_addr"`
	Protocol        string      `json:"protocol"` // "socks5", "http-connect", "http"
	Domain          string      `json:"domain"`
	Method          string      `json:"method"`
	URL             string      `json:"url"`
	RequestHeaders  http.Header `json:"request_headers"`
	RequestBody     []byte      `json:"-"`
	RequestBodyB64  string      `json:"request_body_b64,omitempty"`
	Status          int         `json:"status"`
	ResponseHeaders http.Header `json:"response_headers,omitempty"`
	ResponseBody    []byte      `json:"-"`
	ResponseBodyB64 string      `json:"response_body_b64,omitempty"`
	State           string      `json:"state"` // pending, intercepted, forwarded, dropped, completed, error
	Duration        int64       `json:"duration_ms"`
	Modified        bool        `json:"modified"`
	Error           string      `json:"error,omitempty"`
}

// ToSummary returns a lightweight version for list views
func (e *Exchange) ToSummary() map[string]interface{} {
	return map[string]interface{}{
		"id":          e.ID,
		"timestamp":   e.Timestamp,
		"protocol":    e.Protocol,
		"domain":      e.Domain,
		"method":      e.Method,
		"url":         e.URL,
		"status":      e.Status,
		"state":       e.State,
		"duration_ms": e.Duration,
		"modified":    e.Modified,
		"error":       e.Error,
	}
}

// ToDetail returns full details including bodies
func (e *Exchange) ToDetail() map[string]interface{} {
	m := e.ToSummary()
	m["request_headers"] = e.RequestHeaders
	m["response_headers"] = e.ResponseHeaders
	if len(e.RequestBody) > 0 {
		m["request_body_b64"] = base64.StdEncoding.EncodeToString(e.RequestBody)
	}
	if len(e.ResponseBody) > 0 {
		m["response_body_b64"] = base64.StdEncoding.EncodeToString(e.ResponseBody)
	}
	m["client_addr"] = e.ClientAddr
	return m
}

// Action is sent by the API to unblock a pending request
type Action struct {
	Type          string         `json:"type"` // "forward" or "drop"
	Modifications *Modifications `json:"modifications,omitempty"`
}

// Modifications that can be applied to a forwarded request
type Modifications struct {
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

// MatchReplaceRule is an auto-modify rule (managed via API)
type MatchReplaceRule struct {
	ID            int               `json:"id"`
	Name          string            `json:"name"`
	Enabled       bool              `json:"enabled"`
	DomainPattern string            `json:"domain_pattern,omitempty"`
	URLPattern    string            `json:"url_pattern,omitempty"`
	MethodFilter  string            `json:"method_filter,omitempty"`
	ReplaceHeaders map[string]string `json:"replace_headers,omitempty"`
	RemoveHeaders  []string          `json:"remove_headers,omitempty"`
}

// InterceptFilter defines criteria for which requests to intercept
type InterceptFilter struct {
	Domain      string `json:"domain,omitempty"`
	URLContains string `json:"url_contains,omitempty"`
	Method      string `json:"method,omitempty"`
}

// Stats tracks proxy statistics
type Stats struct {
	Requests    int64 `json:"requests"`
	Intercepted int64 `json:"intercepted"`
	Dropped     int64 `json:"dropped"`
	Errors      int64 `json:"errors"`
	Completed   int64 `json:"completed"`
}

// InterceptEngine manages history, pending requests, and rules
type InterceptEngine struct {
	mu               sync.RWMutex
	nextID           int
	history          []*Exchange
	historyMap       map[int]*Exchange
	maxHistory       int
	pending          map[int]chan Action
	interceptOn      bool
	filters          []InterceptFilter
	rules            []MatchReplaceRule
	nextRuleID       int
	interceptTimeout time.Duration
	stats            Stats
	subscribers      map[int]chan *Exchange
	nextSubID        int
	subMu            sync.RWMutex
	activeConns      atomic.Int64
}

// NewInterceptEngine creates a new engine
func NewInterceptEngine(maxHistory int, interceptTimeout time.Duration) *InterceptEngine {
	return &InterceptEngine{
		historyMap:       make(map[int]*Exchange),
		maxHistory:       maxHistory,
		pending:          make(map[int]chan Action),
		interceptTimeout: interceptTimeout,
		subscribers:      make(map[int]chan *Exchange),
	}
}

// CreateExchange adds a new exchange to history
func (e *InterceptEngine) CreateExchange(clientAddr, protocol, domain, method, url string,
	reqHeaders http.Header, reqBody []byte) *Exchange {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.nextID++
	ex := &Exchange{
		ID:             e.nextID,
		Timestamp:      time.Now(),
		ClientAddr:     clientAddr,
		Protocol:       protocol,
		Domain:         domain,
		Method:         method,
		URL:            url,
		RequestHeaders: reqHeaders,
		RequestBody:    reqBody,
		State:          "pending",
	}

	e.history = append(e.history, ex)
	e.historyMap[ex.ID] = ex

	// Trim old entries
	for len(e.history) > e.maxHistory {
		old := e.history[0]
		delete(e.historyMap, old.ID)
		e.history = e.history[1:]
	}

	atomic.AddInt64(&e.stats.Requests, 1)
	e.notify(ex)
	return ex
}

// GetExchange returns an exchange by ID
func (e *InterceptEngine) GetExchange(id int) *Exchange {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.historyMap[id]
}

// GetHistory returns paginated history with optional filters
func (e *InterceptEngine) GetHistory(offset, limit int, domainFilter, methodFilter string) (int, []*Exchange) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var filtered []*Exchange
	for i := len(e.history) - 1; i >= 0; i-- {
		ex := e.history[i]
		if domainFilter != "" && !DomainMatch(ex.Domain, domainFilter) {
			continue
		}
		if methodFilter != "" && ex.Method != methodFilter {
			continue
		}
		filtered = append(filtered, ex)
	}

	total := len(filtered)
	if offset >= total {
		return total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return total, filtered[offset:end]
}

// GetPending returns all pending exchanges
func (e *InterceptEngine) GetPending() []*Exchange {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var result []*Exchange
	for id := range e.pending {
		if ex, ok := e.historyMap[id]; ok {
			result = append(result, ex)
		}
	}
	return result
}

// ShouldIntercept checks if an exchange should be intercepted
func (e *InterceptEngine) ShouldIntercept(ex *Exchange) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if !e.interceptOn {
		return false
	}
	if len(e.filters) == 0 {
		return true // intercept all if no filters
	}
	for _, f := range e.filters {
		match := true
		if f.Domain != "" && !DomainMatch(ex.Domain, f.Domain) {
			match = false
		}
		if f.URLContains != "" && !containsString(ex.URL, f.URLContains) {
			match = false
		}
		if f.Method != "" && ex.Method != f.Method {
			match = false
		}
		if match {
			return true
		}
	}
	return false
}

// ApplyAutoRules applies match-replace rules to an exchange
func (e *InterceptEngine) ApplyAutoRules(ex *Exchange) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, rule := range e.rules {
		if !rule.Enabled {
			continue
		}
		if rule.DomainPattern != "" && !DomainMatch(ex.Domain, rule.DomainPattern) {
			continue
		}
		if rule.URLPattern != "" {
			re, err := getRegexp(rule.URLPattern)
			if err != nil || !re.MatchString(ex.URL) {
				continue
			}
		}
		if rule.MethodFilter != "" && ex.Method != rule.MethodFilter {
			continue
		}
		// Apply modifications
		for k, v := range rule.ReplaceHeaders {
			ex.RequestHeaders.Set(k, v)
			ex.Modified = true
		}
		for _, k := range rule.RemoveHeaders {
			ex.RequestHeaders.Del(k)
			ex.Modified = true
		}
	}
}

// WaitForAction blocks until the user sends an action via API or timeout
func (e *InterceptEngine) WaitForAction(id int, timeout time.Duration) (Action, error) {
	ch := make(chan Action, 1)

	e.mu.Lock()
	e.pending[id] = ch
	if ex, ok := e.historyMap[id]; ok {
		ex.State = "intercepted"
	}
	atomic.AddInt64(&e.stats.Intercepted, 1)
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		delete(e.pending, id)
		e.mu.Unlock()
	}()

	select {
	case action := <-ch:
		return action, nil
	case <-time.After(timeout):
		return Action{Type: "forward"}, nil // auto-forward on timeout
	}
}

// SetAction unblocks a pending request
func (e *InterceptEngine) SetAction(id int, action Action) bool {
	e.mu.RLock()
	ch, ok := e.pending[id]
	e.mu.RUnlock()
	if !ok {
		return false
	}
	select {
	case ch <- action:
		return true
	default:
		return false
	}
}

// CompleteExchange marks an exchange as completed with response data
func (e *InterceptEngine) CompleteExchange(id int, status int, respHeaders http.Header,
	respBody []byte, duration time.Duration, errMsg string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	ex, ok := e.historyMap[id]
	if !ok {
		return
	}
	ex.Status = status
	ex.ResponseHeaders = respHeaders
	if len(respBody) <= 1024*1024 { // cap at 1MB
		ex.ResponseBody = respBody
	}
	ex.Duration = duration.Milliseconds()
	if errMsg != "" {
		ex.State = "error"
		ex.Error = errMsg
		atomic.AddInt64(&e.stats.Errors, 1)
	} else {
		ex.State = "completed"
		atomic.AddInt64(&e.stats.Completed, 1)
	}
	e.notify(ex)
}

// DropExchange marks an exchange as dropped
func (e *InterceptEngine) DropExchange(id int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ex, ok := e.historyMap[id]; ok {
		ex.State = "dropped"
		atomic.AddInt64(&e.stats.Dropped, 1)
		e.notify(ex)
	}
}

// AddAutoRule adds a new auto-modify rule
func (e *InterceptEngine) AddAutoRule(rule MatchReplaceRule) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nextRuleID++
	rule.ID = e.nextRuleID
	if !rule.Enabled {
		rule.Enabled = true
	}
	e.rules = append(e.rules, rule)
	return rule.ID
}

// RemoveAutoRule removes a rule by ID
func (e *InterceptEngine) RemoveAutoRule(id int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, r := range e.rules {
		if r.ID == id {
			e.rules = append(e.rules[:i], e.rules[i+1:]...)
			return true
		}
	}
	return false
}

// GetAutoRules returns all auto-modify rules
func (e *InterceptEngine) GetAutoRules() []MatchReplaceRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	result := make([]MatchReplaceRule, len(e.rules))
	copy(result, e.rules)
	return result
}

// SetIntercept configures interception state
func (e *InterceptEngine) SetIntercept(enabled bool, filters []InterceptFilter) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.interceptOn = enabled
	e.filters = filters
}

// GetInterceptState returns interception state
func (e *InterceptEngine) GetInterceptState() (bool, []InterceptFilter) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	filters := make([]InterceptFilter, len(e.filters))
	copy(filters, e.filters)
	return e.interceptOn, filters
}

// GetStats returns current stats
func (e *InterceptEngine) GetStats() Stats {
	return Stats{
		Requests:    atomic.LoadInt64(&e.stats.Requests),
		Intercepted: atomic.LoadInt64(&e.stats.Intercepted),
		Dropped:     atomic.LoadInt64(&e.stats.Dropped),
		Errors:      atomic.LoadInt64(&e.stats.Errors),
		Completed:   atomic.LoadInt64(&e.stats.Completed),
	}
}

// Subscribe registers a WebSocket subscriber
func (e *InterceptEngine) Subscribe() (int, chan *Exchange) {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	e.nextSubID++
	ch := make(chan *Exchange, 100)
	e.subscribers[e.nextSubID] = ch
	return e.nextSubID, ch
}

// Unsubscribe removes a WebSocket subscriber
func (e *InterceptEngine) Unsubscribe(id int) {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	if ch, ok := e.subscribers[id]; ok {
		close(ch)
		delete(e.subscribers, id)
	}
}

// notify sends an exchange to all subscribers (non-blocking)
func (e *InterceptEngine) notify(ex *Exchange) {
	e.subMu.RLock()
	defer e.subMu.RUnlock()
	for _, ch := range e.subscribers {
		select {
		case ch <- ex:
		default: // drop if subscriber is slow
		}
	}
}

func containsString(s, substr string) bool {
	return len(s) >= len(substr) && (substr == "" || findSubstring(s, substr))
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
