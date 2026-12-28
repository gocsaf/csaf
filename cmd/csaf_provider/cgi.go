// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2021, 2026 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2021, 2026 Intevation GmbH <https://intevation.de>

//go:build !api_only

package main

import (
	"fmt"
	"net/http"
	"net/http/cgi"
	"os"

	"github.com/gocsaf/csaf/v3/util"
)

const cgiRequired = "The csaf_provider is a cgi binary and is designed to be served via a web server."

func ensureCGI() {
	if _, ok := os.LookupEnv("REQUEST_METHOD"); !ok {
		fmt.Println(cgiRequired)
		fmt.Println("Version: " + util.SemVersion)
		os.Exit(1)
	}
}

func run() error {

	ensureCGI()

	cfg, err := loadConfig()
	if err != nil {
		cgi.Serve(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, "Something went wrong. Check server logs for more details",
				http.StatusInternalServerError)
		}))
		return err
	}

	c, err := newController(cfg)
	if err != nil {
		return err
	}
	pim := newPathInfoMux()
	c.bind(pim)

	return cgi.Serve(pim)
}

func route(*http.Request) string {
	return os.Getenv("PATH_INFO")
}
