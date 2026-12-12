// Package queue is the job record, the scripts that change it atomically, and the tasks: queuing them, the two task
// servers that run them, and the periodic tasks. It is the only package that imports asynq.
package queue

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// Options are the go-redis options for the deployment's Valkey: valkey.address, TLS from valkey.tls and valkey.ca,
// and a credentials provider that reads valkey.password_file for each new connection, so a rotated password is used
// without a restart.
func Options(dep *config.Deployment) (*redis.Options, error) {
	o := &redis.Options{
		Addr: dep.Valkey.Address,
		CredentialsProviderContext: func(context.Context) (string, string, error) {
			b, err := os.ReadFile(dep.Valkey.PasswordFile)
			if err != nil {
				return "", "", fmt.Errorf("valkey.password_file: %w", err)
			}
			return "", strings.TrimSpace(string(b)), nil
		},
	}
	if dep.Valkey.TLS == nil || *dep.Valkey.TLS {
		host, _, err := net.SplitHostPort(dep.Valkey.Address)
		if err != nil {
			return nil, fmt.Errorf("valkey.address: %w", err)
		}
		o.TLSConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if dep.Valkey.CA != "" {
			pem, err := os.ReadFile(dep.Valkey.CA)
			if err != nil {
				return nil, fmt.Errorf("valkey.ca: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("valkey.ca: no certificate found")
			}
			o.TLSConfig.RootCAs = pool
		}
	}
	return o, nil
}

// NewValkey is the client every Valkey user in the service shares, asynq included, with the hook that sets
// dependency_up{valkey}.
func NewValkey(dep *config.Deployment) (*redis.Client, error) {
	o, err := Options(dep)
	if err != nil {
		return nil, err
	}
	return newValkey(o), nil
}

func newValkey(o *redis.Options) *redis.Client {
	c := redis.NewClient(o)
	c.AddHook(observeHook{})
	return c
}

// observeHook reports every dial, command and pipeline to obs.Observe, which sets dependency_up to 1 on success and to
// 0 only on a network-level failure, and leaves it unchanged on an error Valkey answered and on context.Canceled.
type observeHook struct{}

func (observeHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := next(ctx, network, addr)
		obs.Observe("valkey", err)
		return c, err
	}
}

func (observeHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		obs.Observe("valkey", err)
		return err
	}
}

func (observeHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		err := next(ctx, cmds)
		obs.Observe("valkey", err)
		return err
	}
}

// Unavailable reports an error that means Valkey could not be reached: a network-level failure, or no connection free
// in the pool within its timeout. A handler that gets one from a queue call waits, then returns ErrNotYet. An error
// Valkey answered, and the caller's own cancellation, are not.
func Unavailable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var op *net.OpError
	var dns *net.DNSError
	var ne net.Error
	return errors.Is(err, redis.ErrPoolTimeout) || errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &op) ||
		errors.As(err, &dns) || errors.As(err, &ne) && ne.Timeout()
}
