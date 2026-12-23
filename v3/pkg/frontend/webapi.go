package frontend

import (
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/wrouesnel/gloauth/v3/internal/monitoring"
	_tls "github.com/wrouesnel/gloauth/v3/internal/tls"
	"github.com/wrouesnel/gloauth/v3/pkg/assets"
)

// serveMux is what the API's endpoints are registered on and served from: the
// default mux, which the binary also registers statsviz's on. Tests replace it,
// since endpoints can only be registered on a mux once.
var serveMux = func() *http.ServeMux { return http.DefaultServeMux }

// RunAPI provides a basic REST API.
func RunAPI(opts ...Option) {
	options := newOptions(opts...)
	log := options.Logger
	cfg := options.Config

	router := serveMux()

	assets.NewAPI(log).RegisterEndpoints(router)
	monitoring.NewAPI(log).RegisterEndpoints(router)

	if cfg.TLS {
		log.Info().Str("address", cfg.Listen).Msg("Starting HTTPS server")

		monitoring.NewCollector(fmt.Sprintf("https://%s/debug/vars", cfg.Listen))
		keypair, err := _tls.LoadKeypair(cfg.Cert, cfg.Key, log)
		if err != nil {
			log.Error().Err(err).Msg("error loading the HTTPS server's certificate")
			return
		}
		srv := &http.Server{Addr: cfg.Listen, Handler: router, TLSConfig: &tls.Config{GetCertificate: keypair.GetCertificate}} //nolint:gosec // as http.ListenAndServeTLS did
		if err := srv.ListenAndServeTLS("", ""); err != nil {
			log.Error().Err(err).Msg("error starting HTTPS server")
		}

		return
	}

	log.Info().Str("address", cfg.Listen).Msg("Starting HTTP server")
	monitoring.NewCollector(fmt.Sprintf("http://%s/debug/vars", cfg.Listen))

	if err := http.ListenAndServe(cfg.Listen, router); err != nil {
		log.Error().Err(err).Msg("error starting HTTP server")
	}

}
