package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/GeertJohan/yubigo"
	"github.com/arl/statsviz"
	docopt "github.com/docopt/docopt-go"
	"github.com/fsnotify/fsnotify"
	"github.com/jinzhu/copier"
	"github.com/wrouesnel/gloauth/v3/internal/monitoring"
	_tls "github.com/wrouesnel/gloauth/v3/internal/tls"
	"github.com/wrouesnel/gloauth/v3/internal/toml"
	"github.com/wrouesnel/gloauth/v3/internal/tracing"
	"github.com/wrouesnel/gloauth/v3/internal/version"
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/all"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/frontend"
	"github.com/wrouesnel/gloauth/v3/pkg/logging"
	"github.com/wrouesnel/gloauth/v3/pkg/server"
	"github.com/wrouesnel/gloauth/v3/pkg/stats"

	"github.com/rs/zerolog"
)

var usage = `gloauth: securely expose your LDAP for external auth, with a light OpenID Connect provider

Usage:
  gloauth [options] -c <file|s3 url>
  gloauth -h --help
  gloauth --version

Options:
  -c, --config <file>       Config file.
  -K <aws_key_id>           AWS Key ID.
  -S <aws_secret_key>       AWS Secret Key.
  -r <aws_region>           AWS Region [default: us-east-1].
  --aws_endpoint_url <url>  Custom S3 endpoint.
  --ldap <address>          Listen address for the LDAP server.
  --ldaps <address>         Listen address for the LDAPS server.
  --ldaps-cert <cert-file>  Path to cert file for the LDAPS server.
  --ldaps-key <key-file>    Path to key file for the LDAPS server.
  --check-config            Check configuration file and exit.
  --oidc-secret <client-id> Print the secret an OIDC application must use when
                            oidc.clientSecrets is "derived", and exit.
  -h, --help                Show this screen.
  --version                 Show version.
`

var (
	log      zerolog.Logger
	args     map[string]interface{}
	yubiAuth *yubigo.YubiAuth

	activeConfig = &config.Config{}
)

func main() {

	if err := parseArgs(); err != nil {
		fmt.Println("Could not parse command-line arguments") // coverage:ignore: parseArgs only fails on a mistake in the usage text; docopt exits itself on bad arguments
		fmt.Println(err)
		os.Exit(1)
	}
	checkConfig := false
	if cc, ok := args["--check-config"]; ok {
		if cc == true {
			checkConfig = true
		}
	}

	cfg, err := toml.NewConfig(checkConfig, getConfigLocation(), args)

	if err != nil {
		fmt.Println("Configuration file error")
		fmt.Println(err)
		os.Exit(1)
	}

	if checkConfig {
		fmt.Println("Config file seems ok (but I am not checking much at this time)")
		return
	}

	if clientID, ok := args["--oidc-secret"].(string); ok {
		printOIDCSecret(cfg, clientID)
		return
	}

	if err := copier.Copy(activeConfig, cfg); err != nil {
		log.Info().Err(err).Msg("Could not save reloaded config. Holding on to old config") // coverage:ignore: copier only fails on mismatched types, and these are both *config.Config
	}

	log = logging.InitLogging(activeConfig.Debug, activeConfig.Syslog, activeConfig.StructuredLog)

	if !checkConfig {
		if cfg.Debug {
			log.Info().Msg("Debugging enabled")
		}
		if cfg.Syslog {
			log.Info().Msg("Syslog enabled")
		}
	}

	log.Info().Msg("AP start")

	startService()
}

func startService() {
	// stats
	stats.General.Set("version", stats.Stringer(version.Version))

	// web API
	if activeConfig.API.Enabled {
		log.Info().Msg("Web API enabled")

		if activeConfig.API.Internals {
			statsviz.Register(
				http.DefaultServeMux,
				statsviz.Root("/internals"),
				statsviz.SendFrequency(1000*time.Millisecond),
			)
		}

		go frontend.RunAPI(
			frontend.Logger(log),
			frontend.Config(&activeConfig.API),
		)
	}

	monitor := monitoring.NewMonitor(&log)
	tracer := tracing.NewTracer(
		tracing.NewConfig(
			activeConfig.Tracing.Enabled,
			activeConfig.Tracing.GRPCEndpoint,
			activeConfig.Tracing.HTTPEndpoint,
			&log,
		),
	)

	startConfigWatcher()

	var err error
	var starttlsConfig *tls.Config
	if c := activeConfig.LDAP; c.Enabled && c.TLS {
		starttlsConfig, err = makeTLS(c.TLSCert, c.TLSKey, c.TLSCertPath, c.TLSKeyPath, c.LegacyTLS)

		if err != nil {
			// As for LDAPS: carrying on would serve passwords in the clear on a
			// server set up for TLS, while the root DSE still offers StartTLS.
			log.Error().Err(err).Msg("unable to configure TLS for StartTLS")
			os.Exit(1)
		}
	}

	var ldapstlsConfig *tls.Config
	if c := activeConfig.LDAPS; c.Enabled {
		ldapstlsConfig, err = makeTLS(c.Cert, c.Key, c.CertPath, c.KeyPath, c.LegacyTLS)

		if err != nil {
			log.Warn().Err(err).Msg("unable to configure TLS for LDAPS")
			os.Exit(1)
		}
	}

	ldapEnabled := activeConfig.LDAP.Enabled || activeConfig.LDAPS.Enabled
	if !ldapEnabled {
		// This process only serves OIDC, against another gloauth's LDAP server.
		runOIDC()
		return
	}

	s, err := server.NewServer(
		server.Logger(log),
		server.Config(activeConfig),
		server.StartTLSConfig(starttlsConfig),
		server.LDAPSTLSConfig(ldapstlsConfig),
		server.Monitor(monitor),
		server.Tracer(tracer),
	)

	if err != nil {
		log.Error().Err(err).Msg("could not create server")
		os.Exit(1)
	}

	if activeConfig.LDAP.Enabled {
		go func() {
			if err := s.ListenAndServe(); err != nil {
				log.Error().Err(err).Msg("could not start LDAP server")
				os.Exit(1)
			}
		}()
	}

	if activeConfig.LDAPS.Enabled {
		go func() {
			if err := s.ListenAndServeTLS(); err != nil {
				log.Error().Err(err).Msg("could not start LDAPS server")
				os.Exit(1)
			}
		}()
	}

	if activeConfig.OIDC.Enabled {
		go runOIDC()
	}

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)

	// Block until we receive our signal.
	<-c

	// Doesn't block if no connections, but will otherwise wait
	// until the timeout deadline.
	s.Shutdown()

	// Optionally, you could run srv.Shutdown in a goroutine and block on
	// <-ctx.Done() if your application should wait for other services
	// to finalize based on context cancellation.
	log.Info().Msg("AP exit")
	os.Exit(0)
}

func startConfigWatcher() {
	configFileLocation := getConfigLocation()
	if !activeConfig.WatchConfig || strings.HasPrefix(configFileLocation, "s3://") {
		return
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Error().Err(err).Msg("could not start config-watcher") // coverage:ignore: only fails when the system is out of inotify instances
		return
	}

	ticker := time.NewTicker(1 * time.Second)
	go func() {
		isChanged, isRemoved := false, false
		for {
			select {
			case event := <-watcher.Events:
				log.Info().Str("e", event.Op.String()).Msg("watcher got event")
				if event.Op&fsnotify.Write == fsnotify.Write {
					isChanged = true
				} else if event.Op&fsnotify.Remove == fsnotify.Remove { // vim edit file with rename/remove
					isChanged, isRemoved = true, true
				} else if event.Op&fsnotify.Create == fsnotify.Create { // only when watching a directory
					isChanged = true
				}
			case err := <-watcher.Errors:
				log.Error().Err(err).Msg("watcher error") // coverage:ignore: inotify only reports errors such as its event queue overflowing
			case <-ticker.C:
				// wakeup, try finding removed config
			}
			if _, err := os.Stat(configFileLocation); !os.IsNotExist(err) && (isRemoved || isChanged) {
				if isRemoved {
					log.Info().Str("file", configFileLocation).Msg("rewatching config")
					watcher.Add(configFileLocation) // overwrite
					isChanged, isRemoved = true, false
				}
				if isChanged {

					cfg, err := toml.NewConfig(false, configFileLocation, args)

					if err != nil {
						log.Info().Err(err).Msg("Could not reload config. Holding on to old config")
					} else {
						log.Info().Msg("Config was reloaded")

						if err := copier.Copy(activeConfig, cfg); err != nil {
							log.Info().Err(err).Msg("Could not save reloaded config. Holding on to old config") // coverage:ignore: copier only fails on mismatched types, and these are both *config.Config
						}
					}
					isChanged = false
				}
			}
		}
	}()

	watcher.Add(configFileLocation)
}

func parseArgs() error {
	var err error

	if args, err = docopt.Parse(usage, nil, true, version.GetVersion(), false); err != nil {
		return err // coverage:ignore: docopt exits itself on bad arguments, so only a mistake in the usage text gets here
	}

	return nil
}

func getConfigLocation() string {
	return args["--config"].(string)
}

// makeTLS configures TLS with a certificate and key, reloading them when they change
// if they were read from files.
func makeTLS(cert, key, certPath, keyPath string, legacy bool) (*tls.Config, error) {
	if certPath != "" && keyPath != "" {
		return _tls.MakeTLSFromFiles(certPath, keyPath, legacy, log)
	}
	return _tls.MakeTLS([]byte(cert), []byte(key), legacy)
}
