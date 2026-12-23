package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"syscall"
)

type cimdFailure string

var errUpstreamRedirect = errors.New("upstream redirects and upgrades are not supported")

func (e cimdFailure) Error() string { return errClient.Error() }
func (e cimdFailure) Unwrap() error { return errClient }

// Log only fixed categories. Transport errors can contain URLs, addresses,
// certificate names, or values supplied by clients and upstreams.
func outboundReason(err error) string {
	var metadata cimdFailure
	var network net.Error
	var certificate *tls.CertificateVerificationError
	var tlsRecord tls.RecordHeaderError
	var tlsAlert tls.AlertError
	var dns *net.DNSError
	switch {
	case errors.As(err, &metadata):
		return string(metadata)
	case errors.Is(err, errClient):
		return "invalid_metadata"
	case errors.Is(err, errUpstreamRedirect):
		return "redirect_or_upgrade"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &certificate):
		return "tls_certificate"
	case errors.As(err, &tlsRecord), errors.As(err, &tlsAlert):
		return "tls_handshake"
	case errors.As(err, &dns):
		return "dns_lookup"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	default:
		return "transport"
	}
}

type proxyDiagnostics struct{ logger *log.Logger }

func (d proxyDiagnostics) Write(p []byte) (int, error) {
	d.logger.Print("MCP upstream response stream failed reason=stream_io")
	return len(p), nil
}
