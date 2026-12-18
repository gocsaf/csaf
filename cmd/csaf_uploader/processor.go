// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2022, 2023 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2022, 2023 Intevation GmbH <https://intevation.de>

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/gopenpgp/v2/armor"
	"github.com/ProtonMail/gopenpgp/v2/constants"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/gocsaf/csaf/v3/internal/misc"
	"github.com/gocsaf/csaf/v3/util"
)

type processor struct {
	cfg *config
}

// httpClient initializes the http.Client according to the "Insecure" flag
// and the TLS client files for authentication and returns it.
func (p *processor) httpClient() *http.Client {
	var client http.Client
	var tlsConfig tls.Config

	if p.cfg.Insecure {
		tlsConfig.InsecureSkipVerify = true
	}

	if len(p.cfg.clientCerts) != 0 {
		tlsConfig.Certificates = p.cfg.clientCerts
	}

	client.Transport = &http.Transport{
		TLSClientConfig: &tlsConfig,
		Proxy:           http.ProxyFromEnvironment,
	}

	return &client
}

// writeStrings prints the passed messages under the specific passed header.
func writeStrings(header string, messages []string) {
	if len(messages) > 0 {
		fmt.Println(header)
		for _, msg := range messages {
			fmt.Printf("\t%s\n", msg)
		}
	}
}

// create sends an request to create the initial files and directories
// on the server. It prints the response messages.
func (p *processor) create(ctx context.Context) error {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		p.cfg.URL+"/api/create",
		nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-CSAF-PROVIDER-AUTH", p.cfg.cachedAuth)

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var createError error
	if resp.StatusCode != http.StatusOK {
		createError = fmt.Errorf("create failed: %s", resp.Status)
	}

	var result struct {
		Message string   `json:"message"`
		Errors  []string `json:"errors"`
	}

	if err := misc.StrictJSONParse(resp.Body, &result); err != nil {
		return err
	}

	if result.Message != "" {
		fmt.Printf("\t%s\n", result.Message)
	}

	writeStrings("Errors:", result.Errors)

	return createError
}

// checkFile runs validations if enabled in the config file
func (p *processor) checkFile(
	eval *util.PathEval,
	filename string,
	data []byte,
) error {
	if p.cfg.NoSchemaCheck {
		return nil
	}
	var doc any
	if err := misc.StrictJSONParse(bytes.NewReader(data), &doc); err != nil {
		return err
	}
	errs, err := csaf.ValidateCSAF(doc)
	if err != nil {
		return err
	}
	if len(errs) > 0 {
		writeStrings("Errors:", errs)
		return errors.New("local schema check failed")
	}

	if err := util.IDMatchesFilename(eval, doc, filepath.Base(filename)); err != nil {
		return err
	}
	return nil
}

// createSignature creates a signature if keyring or SigningTool are added in the config
// or if ExternalSigned is set to true in the config.
func (p *processor) createSignature(filename string, data []byte) (string, error) {
	if p.cfg.keyRing != nil {
		sig, err := p.cfg.keyRing.SignDetached(crypto.NewPlainMessage(data))
		if err != nil {
			return "", err
		}
		armored, err := armor.ArmorWithTypeAndCustomHeaders(
			sig.Data, constants.PGPSignatureHeader, "", "")
		if err != nil {
			return "", err
		}
		return armored, nil
	}

	switch {
	case p.cfg.SigningTool != "":
		signature, err := p.signExternally(data)
		if err != nil {
			return "", err
		}
		return signature, nil

	case p.cfg.ExternalSigned:
		signature, err := os.ReadFile(filename + ".asc")
		if err != nil {
			return "", err
		}
		return string(signature), nil
	}
	return "", nil
}

type uploadMetadata struct {
	Passphrase string `json:"passphrase,omitempty"`
	TLP        string `json:"tlp,omitempty"`
}

func (p *processor) createMetadata() ([]byte, error) {
	var metadata uploadMetadata
	metadata.TLP = p.cfg.TLP
	if p.cfg.keyRing == nil && p.cfg.Passphrase != nil {
		metadata.Passphrase = *p.cfg.Passphrase
	}
	return json.Marshal(metadata)
}

type pathDirEntry struct {
	path  string
	entry fs.DirEntry
}

func walkFiles(
	ctx context.Context,
	cancel func(),
	jsons chan<- pathDirEntry,
	files []string,
) error {
	defer close(jsons)
	errorf := cancelErrorf(cancel)
	walk := func(path string, dirEntry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !dirEntry.Type().IsRegular() {
			return nil
		}
		if !strings.EqualFold(filepath.Ext(dirEntry.Name()), ".json") {
			return nil
		}
		select {
		case jsons <- pathDirEntry{
			path:  path,
			entry: dirEntry,
		}:
		case <-ctx.Done():
			return errors.New("locally canceled")
		}
		return nil
	}
	for _, file := range files {
		if err := filepath.WalkDir(file, walk); err != nil {
			return errorf("walking files failed: %w", err)
		}
	}
	return nil
}

func cancelErrorf(cancel func()) func(string, ...any) error {
	return func(format string, a ...any) error {
		cancel()
		return fmt.Errorf(format, a...)
	}
}

type streamWriter interface {
	io.WriteCloser
	CloseWithError(error) error
}

func (p *processor) streamFiles(
	ctx context.Context,
	cancel func(),
	jsons <-chan pathDirEntry,
	metadata []byte,
	stream streamWriter,
) error {
	var (
		gzipWriter = gzip.NewWriter(stream)
		tarWriter  = tar.NewWriter(gzipWriter)
	)
	defer func() {
		stream.CloseWithError(errors.Join(
			tarWriter.Close(),
			gzipWriter.Close()))
	}()

	header := &tar.Header{
		Name: "metadata",
		Size: int64(len(metadata)),
	}

	errorf := cancelErrorf(cancel)

	if err := tarWriter.WriteHeader(header); err != nil {
		return errorf(
			"failed to write metadata header to tar writer %w", err)
	}

	if _, err := tarWriter.Write(metadata); err != nil {
		return errorf(
			"failed to write metadata to tar writer %w", err)
	}

	eval := util.NewPathEval()

	for {
		select {
		case <-ctx.Done():
			return nil
		case pde, ok := <-jsons:
			if !ok {
				return nil
			}
			// Check file name
			if !util.ConformingFileName(pde.entry.Name()) {
				return errorf("%q is not a conforming file name", pde.entry.Name())
			}

			fileContent, err := os.ReadFile(pde.path)
			if err != nil {
				return errorf("could not read file %w", err)
			}

			if err = p.checkFile(eval, pde.path, fileContent); err != nil {
				return errorf("failed to check file %w", err)
			}

			fi, err := pde.entry.Info()
			if err != nil {
				return errorf("cannot stat file %w", err)
			}

			header := &tar.Header{
				Name:    pde.entry.Name(),
				Size:    fi.Size(),
				Mode:    int64(fi.Mode()),
				ModTime: fi.ModTime(),
			}
			if err := tarWriter.WriteHeader(header); err != nil {
				return errorf("failed to write file header to tar writer %w", err)
			}

			if _, err := tarWriter.Write(fileContent); err != nil {
				return errorf("failed to write file to tar writer %w", err)
			}

			signature, err := p.createSignature(pde.path, fileContent)
			if err != nil {
				return errorf("failed to create signature %w", err)
			}
			if signature != "" {
				header := &tar.Header{
					Name: pde.path + ".asc",
					Size: int64(len(signature)),
				}
				if err := tarWriter.WriteHeader(header); err != nil {
					return errorf(
						"failed to write signature header to tar writer %w", err)
				}
				if _, err := io.WriteString(tarWriter, signature); err != nil {
					return errorf("failed to write signature to tar writer %w", err)
				}
			}
		} // select
	} // for all files
}

// process attemps to upload files to the server via tar stream.
// It prints the response messages.
func (p *processor) process(ctx context.Context, files []string) error {

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	metadata, err := p.createMetadata()
	if err != nil {
		log.Printf("failed to create metadata %v", err)
		return err
	}
	var (
		jsons     = make(chan pathDirEntry)
		streamErr = make(chan error, 1)
		walkErr   = make(chan error, 1)
	)

	go func() {
		defer close(walkErr)
		walkErr <- walkFiles(cctx, cancel, jsons, files)
	}()

	go func() {
		defer close(streamErr)
		streamErr <- p.streamFiles(cctx, cancel, jsons, metadata, pw)
	}()

	errorf := cancelErrorf(cancel)

	req, err := http.NewRequestWithContext(
		cctx,
		"POST",
		p.cfg.URL+"/api/bulk_upload",
		pr)
	if err != nil {
		return errors.Join(
			errorf("failed to create request %w", err),
			<-streamErr,
			<-walkErr)
	}

	req.Header.Set("X-CSAF-PROVIDER-AUTH", p.cfg.cachedAuth)
	req.Header.Set("Content-Type", "application/gzip")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return errors.Join(
			errorf("failed to send request %w", err),
			<-streamErr,
			<-walkErr)
	}
	defer resp.Body.Close()

	var uploadErr error
	if resp.StatusCode != http.StatusOK {
		uploadErr = errorf("upload failed: %s", resp.Status)
	}

	// We expect a JSON answer so all other is not valid.
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		var sb strings.Builder
		if _, err := io.Copy(&sb, resp.Body); err != nil {
			return errors.Join(
				errorf("reading non-JSON reply from server failed: %w", err),
				<-streamErr,
				<-walkErr)
		}
		return errors.Join(
			errorf("non-JSON reply from server: %v", sb.String()),
			uploadErr,
			<-streamErr,
			<-walkErr)
	}

	return errors.Join(
		dumpUploadResults(resp.Body),
		uploadErr,
		<-streamErr,
		<-walkErr)
}

func dumpUploadResults(r io.Reader) error {
	type FileResult struct {
		Name        string   `json:"name"`
		ReleaseDate string   `json:"release_date"`
		Warnings    []string `json:"warnings"`
	}
	var result struct {
		FileResults []FileResult `json:"file_results"`
		Errors      []string     `json:"errors"`
	}
	if err := misc.StrictJSONParse(r, &result); err != nil {
		return err
	}
	for _, result := range result.FileResults {
		if result.Name != "" {
			fmt.Printf("Name: %s\n", result.Name)
		}
		if result.ReleaseDate != "" {
			fmt.Printf("Release date: %s\n", result.ReleaseDate)
		}
		writeStrings("Warnings:", result.Warnings)
	}
	writeStrings("Errors:", result.Errors)
	return nil
}

func (p *processor) signExternally(data []byte) (string, error) {
	if p.cfg.SigningTool == "" {
		return "", errors.New("no signing tool specified")
	}
	ctx := context.Background()
	if p.cfg.SigningToolTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.cfg.SigningToolTimeout)
		defer cancel()
	}
	var output bytes.Buffer
	cmd := exec.CommandContext(ctx, p.cfg.SigningTool)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = &output
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = 500 * time.Millisecond
	// Create a process group to be killed.
	if p.cfg.SigningToolTimeout > 0 {
		prepareKillingProcessGroup(cmd)
	}
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("running signing tool failed: %w", err)
	}
	return output.String(), nil
}

func (p *processor) run(args []string) error {

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	if p.cfg.Action == "create" {
		if err := p.create(ctx); err != nil {
			return err
		}
	}

	if len(args) == 0 {
		log.Println("No CSAF files given.")
	}

	if err := p.process(ctx, args); err != nil {
		log.Println("process returned err")
		return err
	}

	return nil
}
