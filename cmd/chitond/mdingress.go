package main

import (
	"context"
	"net/http"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/frontdoor"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/mdcompat"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// mdIngress is frontdoor as the MetaDefender emulation asks for it: mdcompat does not import frontdoor, so a
// submission of its own is turned into frontdoor's here.
type mdIngress struct{ *frontdoor.Server }

func (m mdIngress) Submit(ctx context.Context, p identity.Principal, s mdcompat.Submission) (string, error) {
	// Metadata that breaks a rule does not refuse a MetaDefender upload: it is dropped, and the file is scanned.
	var metadata map[string]string
	if s.Again {
		metadata, _ = frontdoor.ParseMetadata(s.Metadata) // dropped, logged and counted by the first call
	} else {
		metadata = m.DropBadMetadata(ctx, s.Metadata)
	}
	sub := frontdoor.Submission{
		Metadata: metadata, Via: frontdoor.ViaMetadefender, Name: s.Name, Group: s.Group, Body: s.Body, Length: s.Length,
		SetReadDeadline: s.SetReadDeadline, Passwords: s.Passwords, Resume: s.CallbackURL,
	}
	if s.DownloadFrom != "" {
		// The address is checked when the request is admitted, and the fetch sends it no credential.
		record, err := queue.Webhook{URL: s.DownloadFrom, CallbackURL: s.CallbackURL, KeyID: p.TokenID}.Encode()
		if err != nil {
			return "", err
		}
		sub.Webhook = &frontdoor.Hook{ExpiresAt: s.ExpiresAt, Record: record, URL: s.DownloadFrom}
	}
	return m.Server.Submit(ctx, p, sub)
}

func (m mdIngress) Status(ctx context.Context) mdcompat.Status {
	s := m.Server.Status(ctx)
	return mdcompat.Status{Up: s.Up, Admitted: s.Admitted, SignatureVersion: s.SignatureVersion}
}

// mountMetadefender serves the emulation under /metadefender/. It answers as an endpoint that is not there while
// metadefender.enabled is off, and reads the setting for each request, so that it takes effect with a reload.
func mountMetadefender(front *frontdoor.Server, settings func() config.Settings) {
	h := mdcompat.Handler(mdIngress{front}, settings)
	front.Mount("/metadefender/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !settings().MetadefenderEnabled {
			problem.Write(w, problem.New(problem.NotFound), config.RetryAfter)
			return
		}
		h.ServeHTTP(w, r)
	}))
}

// renderCallback is the body of the callback of a scan asked for in the MetaDefender dialect, for the worker, which
// does not import the package that knows it.
func renderCallback(settings func() config.Settings) func(*records.Scan) ([]byte, error) {
	return func(row *records.Scan) ([]byte, error) {
		return mdcompat.Render(row, queue.Progress{}, mdcompat.Options{PUAAllowed: settings().MetadefenderPUAAllowed})
	}
}
