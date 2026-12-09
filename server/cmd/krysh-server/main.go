package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"krysh-server/internal/api"
	"krysh-server/internal/auth"
	"krysh-server/internal/store"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	listenAddr := envOr("KRYSH_LISTEN_ADDR", "127.0.0.1:8080")
	dataDir := envOr("KRYSH_DATA_DIR", "./data")
	secret := strings.TrimSpace(os.Getenv("KRYSH_TOKEN_SECRET"))
	if secret != "" && len(secret) < 32 {
		log.Fatalf("KRYSH_TOKEN_SECRET must be at least 32 bytes when set")
	}
	allowReg := strings.ToLower(envOr("KRYSH_ALLOW_REGISTER", "true")) != "false"
	var trustedProxies []string
	if rawProxies := strings.TrimSpace(os.Getenv("KRYSH_TRUSTED_PROXIES")); rawProxies != "" {
		for _, p := range strings.Split(rawProxies, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				trustedProxies = append(trustedProxies, trimmed)
			}
		}
	}

	st, err := store.OpenFileStore(dataDir)
	if err != nil {
		log.Fatalf("open store failed: %v", err)
	}
	if secret == "" {
		log.Println("WARN: KRYSH_TOKEN_SECRET not set; using ephemeral secret (tokens invalidate on restart)")
	}
	tm := auth.NewTokenManager(secret, 30*24*time.Hour)
	srv := api.NewServer(st, tm, api.Config{
		AllowRegister:  allowReg,
		TrustedProxies: trustedProxies,
	})

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("krysh-server listening on %s (data=%s, register=%v)", listenAddr, dataDir, allowReg)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down krysh-server...")
	srv.Close()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		log.Printf("http server shutdown error: %v", err)
	}
}
