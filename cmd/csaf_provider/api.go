// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2026 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2026 Intevation GmbH <https://intevation.de>

//go:build api_only

package main

import (
	"fmt"
	"net"
	"net/http"
)

const (
	providerHost = "CSAF_PROVIDER_HOST"
	providerPort = "CSAF_PROVIDER_PORT"

	defaultProviderHost = "localhost"
	defaultProviderPort = "8080"
)

func noAuth(fn http.HandlerFunc) http.HandlerFunc { return fn }

func run() error {
	var (
		host = getenv(providerHost, defaultProviderHost)
		port = getenv(providerPort, defaultProviderPort)
	)
	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("loading config failed: %w", err)
	}
	c := controller{cfg: cfg}
	pim := newPathInfoMux()
	c.bindAPI(pim, noAuth)
	return http.ListenAndServe(net.JoinHostPort(host, port), pim)
}

func route(req *http.Request) string {
	return req.URL.Path
}
