package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// NewAPIServer creates and returns the API HTTP server
func NewAPIServer(engine *InterceptEngine, addr string, cfgHolder *ConfigHolder,
	startTime time.Time, logger *slog.Logger) *http.Server {

	mux := http.NewServeMux()

	// Status
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		stats := engine.GetStats()
		interceptOn, filters := engine.GetInterceptState()
		jsonReply(w, map[string]interface{}{
			"uptime_seconds":     int(time.Since(startTime).Seconds()),
			"active_connections": engine.activeConns.Load(),
			"stats":              stats,
			"intercept_enabled":  interceptOn,
			"intercept_filters":  filters,
			"rules_count":        len(engine.GetAutoRules()),
		})
	})

	// History list
	mux.HandleFunc("GET /api/history", func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 50
		}
		domain := r.URL.Query().Get("domain")
		method := r.URL.Query().Get("method")

		total, exchanges := engine.GetHistory(offset, limit, domain, method)
		summaries := make([]map[string]interface{}, len(exchanges))
		for i, ex := range exchanges {
			summaries[i] = ex.ToSummary()
		}
		jsonReply(w, map[string]interface{}{
			"total":    total,
			"offset":   offset,
			"limit":    limit,
			"items":    summaries,
		})
	})

	// History detail
	mux.HandleFunc("GET /api/history/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			jsonError(w, 400, "invalid id")
			return
		}
		ex := engine.GetExchange(id)
		if ex == nil {
			jsonError(w, 404, "exchange not found")
			return
		}
		jsonReply(w, ex.ToDetail())
	})

	// Pending
	mux.HandleFunc("GET /api/pending", func(w http.ResponseWriter, r *http.Request) {
		pending := engine.GetPending()
		summaries := make([]map[string]interface{}, len(pending))
		for i, ex := range pending {
			summaries[i] = ex.ToSummary()
		}
		jsonReply(w, summaries)
	})

	// Forward
	mux.HandleFunc("POST /api/forward/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			jsonError(w, 400, "invalid id")
			return
		}
		var action Action
		action.Type = "forward"
		if r.ContentLength > 0 {
			var mods Modifications
			if json.NewDecoder(r.Body).Decode(&mods) == nil {
				action.Modifications = &mods
			}
		}
		if engine.SetAction(id, action) {
			jsonReply(w, map[string]string{"status": "forwarded"})
		} else {
			jsonError(w, 404, "not pending")
		}
	})

	// Drop
	mux.HandleFunc("POST /api/drop/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			jsonError(w, 400, "invalid id")
			return
		}
		if engine.SetAction(id, Action{Type: "drop"}) {
			jsonReply(w, map[string]string{"status": "dropped"})
		} else {
			jsonError(w, 404, "not pending")
		}
	})

	// Replay
	mux.HandleFunc("POST /api/replay/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			jsonError(w, 400, "invalid id")
			return
		}
		ex := engine.GetExchange(id)
		if ex == nil {
			jsonError(w, 404, "exchange not found")
			return
		}
		// Replay in background
		go func() {
			cfg := cfgHolder.Get()
			profileName := "chrome_auto"
			for _, rule := range cfg.Rules {
				if DomainMatch(ex.Domain, rule.Match.Domain) && rule.TLSProfile != "" {
					profileName = rule.TLSProfile
					break
				}
			}
			status, headers, body, err := forwardRequest(
				ex.Method, ex.URL, ex.RequestHeaders, ex.RequestBody, profileName)
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			newEx := engine.CreateExchange(
				"replay", ex.Protocol, ex.Domain, ex.Method, ex.URL,
				ex.RequestHeaders, ex.RequestBody)
			engine.CompleteExchange(newEx.ID, status, headers, body, 0, errMsg)
		}()
		jsonReply(w, map[string]string{"status": "replaying"})
	})

	// Intercept control
	mux.HandleFunc("GET /api/intercept", func(w http.ResponseWriter, r *http.Request) {
		enabled, filters := engine.GetInterceptState()
		jsonReply(w, map[string]interface{}{
			"enabled": enabled,
			"filters": filters,
		})
	})

	mux.HandleFunc("POST /api/intercept", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled bool              `json:"enabled"`
			Filters []InterceptFilter `json:"filters"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, 400, "invalid JSON")
			return
		}
		engine.SetIntercept(req.Enabled, req.Filters)
		jsonReply(w, map[string]string{"status": "ok"})
	})

	// Rules
	mux.HandleFunc("GET /api/rules", func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, engine.GetAutoRules())
	})

	mux.HandleFunc("POST /api/rules", func(w http.ResponseWriter, r *http.Request) {
		var rule MatchReplaceRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			jsonError(w, 400, "invalid JSON")
			return
		}
		id := engine.AddAutoRule(rule)
		jsonReply(w, map[string]interface{}{"id": id, "status": "added"})
	})

	mux.HandleFunc("DELETE /api/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			jsonError(w, 400, "invalid id")
			return
		}
		if engine.RemoveAutoRule(id) {
			jsonReply(w, map[string]string{"status": "deleted"})
		} else {
			jsonError(w, 404, "rule not found")
		}
	})

	// Config
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, cfgHolder.Get())
	})

	mux.HandleFunc("PUT /api/config", func(w http.ResponseWriter, r *http.Request) {
		if err := cfgHolder.Reload(); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
		jsonReply(w, map[string]string{"status": "reloaded"})
	})

	// WebSocket live feed
	mux.HandleFunc("GET /api/ws", func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			logger.Error("WebSocket upgrade failed", "err", err)
			return
		}
		defer ws.Close()

		subID, ch := engine.Subscribe()
		defer engine.Unsubscribe(subID)

		logger.Info("WebSocket subscriber connected", "id", subID)

		// Read pump (handles pings/close)
		go func() {
			for {
				if _, _, err := ws.ReadMessage(); err != nil {
					break
				}
			}
		}()

		for ex := range ch {
			data, _ := json.Marshal(ex.ToSummary())
			if err := ws.WriteMessage(websocket.TextMessage, data); err != nil {
				break
			}
		}
	})

	// CORS preflight
	mux.HandleFunc("OPTIONS /api/", func(w http.ResponseWriter, r *http.Request) {
		setCORS(w)
		w.WriteHeader(204)
	})

	return &http.Server{
		Addr:    addr,
		Handler: corsMiddleware(mux),
	}
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setCORS(w)
		next.ServeHTTP(w, r)
	})
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}

func jsonReply(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// Ensure string formatting works
var _ = fmt.Sprintf
var _ = strings.Contains
