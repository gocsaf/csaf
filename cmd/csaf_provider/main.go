// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2021 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2021 Intevation GmbH <https://intevation.de>

// Package main implements the csaf_provider.
package main

import (
	"fmt"
	"log"

	"github.com/jessevdk/go-flags"

	"github.com/gocsaf/csaf/v3/util"
)

type options struct {
	Version bool `long:"version" description:"Display version of the binary"`
}

func main() {
	var opts options
	parser := flags.NewParser(&opts, flags.Default)
	parser.Parse()
	if opts.Version {
		fmt.Println(util.SemVersion)
		return
	}
	if err := run(); err != nil {
		log.Fatalf("error: %v\n", err)
	}
}
