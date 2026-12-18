package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	maxBodyBytes     = 1 << 20 // 1 MiB
	maxTimestampSkew = 300 * time.Second
)

// verifySignature checks X-Taskberg-Signature against
// "sha256=" + hex(hmac_sha256(secret, "<timestamp>." + rawBody)),
// rejecting timestamps more than maxTimestampSkew from now.
func verifySignature(secret string, h http.Header, raw []byte) bool {
	timestamp := h.Get("X-Taskberg-Timestamp")
	signature := h.Get("X-Taskberg-Signature")
	if timestamp == "" || signature == "" {
		return false
	}

	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	skew := time.Since(time.Unix(ts, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > maxTimestampSkew {
		return false
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(raw)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	return hmac.Equal([]byte(expected), []byte(signature))
}

type Config struct {
	WebhookSecretKey string
	SlackWebhook     *url.URL
}

type taskbergTicket struct {
	ID       string            `json:"id"`
	Key      string            `json:"key"`
	Title    string            `json:"title"`
	URL      string            `json:"url"`
	State    map[string]string `json:"state"`
	Reporter map[string]string `json:"reporter"`
}

type taskbergEventBody struct {
	Event  string         `json:"event"`
	Ticket taskbergTicket `json:"ticket"`
}

var (
	config Config
	// inflight tracks background Slack deliveries so shutdown can wait for them.
	inflight sync.WaitGroup
	// slackClient has a timeout so a hung Slack call can't block shutdown forever.
	slackClient = &http.Client{Timeout: 10 * time.Second}
)

func handleEvent(event string, ticket taskbergTicket) {
	var content string
	switch event {
	case "ticket.created":
		content = fmt.Sprintf("**New ticket from %s**\n[%s](%s) - %s", ticket.Reporter["name"], ticket.URL, ticket.Key, ticket.Title)
	}

	if content != "" {
		if err := postToSlack(config.SlackWebhook, content); err != nil {
			log.Printf("failed to post %s to Slack", event)
		}
	}
}

func main() {
	config = Config{}
	if v := os.Getenv("WEBHOOK_SECRET_KEY"); v != "" {
		config.WebhookSecretKey = v
	} else {
		panic("WEBHOOK_SECRET_KEY isn't set")
	}

	if v := os.Getenv("SLACK_WEBHOOK"); v != "" {
		url, err := url.Parse(v)
		if err != nil {
			panic(err)
		}
		config.SlackWebhook = url
	} else {
		panic("SLACK_WEBHOOK isn't set")
	}

	r := http.NewServeMux()
	r.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !verifySignature(config.WebhookSecretKey, r.Header, raw) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		body := &taskbergEventBody{}
		if err := json.Unmarshal(raw, body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "could not decode body",
			})
			return
		}
		log.Printf("received event %q", body.Event)

		w.WriteHeader(200)
		w.Write([]byte("ok"))

		inflight.Go(func() { handleEvent(body.Event, body.Ticket) })
	})

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("listening on %s", addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		log.Fatalf("server failed: %v", err)
	case <-ctx.Done():
		stop() // a second signal kills the process immediately
	}

	log.Println("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown failed: %v", err)
	}

	// Shutdown has returned, so no handler can start new work; wait for the
	// Slack deliveries already running, bounded by the same deadline.
	done := make(chan struct{})
	go func() {
		inflight.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-shutdownCtx.Done():
		log.Println("timed out waiting for in-flight Slack deliveries")
	}
}

func postToSlack(u *url.URL, txt string) error {
	body := struct {
		Blocks []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"blocks"`
	}{
		Blocks: []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}{
			{
				Type: "markdown",
				Text: txt,
			},
		}}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return err
	}

	r, err := http.NewRequest("POST", u.String(), bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}
	r.Header.Add("Content-Type", "application/json")

	res, err := slackClient.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("Non-200 status code from Slack: " + res.Status)
	}
	return nil
}
