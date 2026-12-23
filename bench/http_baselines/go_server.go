package main

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"
)

const (
	defaultPort = 8080
	healthBody  = `{"status":"ok"}`
	jsonBody    = `{"status":"ok","msg":"hello"}`
	notFoundMsg = "Not Found"
)

func parsePort() (int, error) {
	raw := ""
	if len(os.Args) > 1 {
		raw = os.Args[1]
	} else if envPort := os.Getenv("PORT"); envPort != "" {
		raw = envPort
	}
	if raw == "" {
		return defaultPort, nil
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port: %q", raw)
	}
	return p, nil
}

func writeResponse(w http.ResponseWriter, status int, contentType, body string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Connection", "close")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func handler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/health":
			writeResponse(w, http.StatusOK, "application/json", healthBody)
			return
		case "/json":
			writeResponse(w, http.StatusOK, "application/json", jsonBody)
			return
		}
	}
	writeResponse(w, http.StatusNotFound, "text/plain", notFoundMsg)
}

func main() {
	port, err := parsePort()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", port),
		Handler:           http.HandlerFunc(handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    4096,
	}

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
