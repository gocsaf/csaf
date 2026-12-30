// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2022 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2022 Intevation GmbH <https://intevation.de>

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/gopenpgp/v2/armor"
	"github.com/ProtonMail/gopenpgp/v2/constants"
	"github.com/ProtonMail/gopenpgp/v2/crypto"

	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/gocsaf/csaf/v3/util"
)

const dateFormat = time.RFC3339

type (
	FileResult struct {
		Name        string   `json:"name"`
		ReleaseDate string   `json:"release_date"`
		Warnings    []string `json:"warnings"`
	}
	Result struct {
		FileResults []FileResult `json:"file_results"`
		Error       []string     `json:"-"`
	}
)

// loadCSAF loads the csaf file from the request, calls the "UploadLimter" function to
// set the upload limit size of the file and the refines
// the filename. It returns the filename, file content in a buffer of bytes
// and an error.
func (c *controller) loadCSAF(r *http.Request) ([]byte, string, any, error) {
	file, handler, err := r.FormFile("csaf")
	if err != nil {
		return nil, "", nil, err
	}
	defer file.Close()
	// We reject everything which is not announced as JSON.
	if handler.Header.Get("Content-Type") != "application/json" {
		return nil, "", nil, errors.New("expected content type 'application/json'")
	}
	if !util.ConformingFileName(handler.Filename) {
		return nil, "", nil, errors.New("given csaf filename is not conforming")
	}
	var (
		buf     bytes.Buffer
		content any
	)
	tr := io.TeeReader(c.cfg.uploadLimiter(file), &buf)
	if err := json.NewDecoder(tr).Decode(&content); err != nil {
		return nil, "", nil, err
	}
	return buf.Bytes(), util.CleanFileName(handler.Filename), content, nil
}

type (
	signaturePassphrase interface {
		signature() string
		passphrase() string
	}
	requestSignaturePassphrase struct{ *http.Request }
	plainSignaturePassphrase   struct {
		sign string
		pass string
	}
)

func (rsp requestSignaturePassphrase) signature() string {
	return rsp.FormValue("signature")
}

func (rsp requestSignaturePassphrase) passphrase() string {
	return rsp.FormValue("passphrase")
}

func (psp plainSignaturePassphrase) signature() string {
	return psp.sign
}

func (psp plainSignaturePassphrase) passphrase() string {
	return psp.pass
}

func (c *controller) handleSignature(
	sp signaturePassphrase,
	data []byte,
) (string, *crypto.Key, error) {

	var (
		sigText = sp.signature()
		passwd  = sp.passphrase()
	)

	if c.cfg.UploadSignature && sigText == "" {
		return "", nil, errors.New("missing signature in request")
	}

	// Was the signature given?
	if sigText != "" {
		pgpSig, err := crypto.NewPGPSignatureFromArmored(sigText)
		if err != nil {
			return "", nil, err
		}

		// Use the public key
		key, err := loadCryptoKeyFromFile(c.cfg.OpenPGPPublicKey)
		if err != nil {
			return "", nil, err
		}

		signRing, err := crypto.NewKeyRing(key)
		if err != nil {
			return "", nil, err
		}

		if err := signRing.VerifyDetached(
			crypto.NewPlainMessage(data),
			pgpSig, crypto.GetUnixTime(),
		); err != nil {
			return "", nil, err
		}

		return sigText, key, nil
	}

	// Sign ourself

	// Use the private key
	key, err := loadCryptoKeyFromFile(c.cfg.OpenPGPPrivateKey)
	if err != nil {
		return "", nil, err
	}

	if !c.cfg.NoPassphrase && passwd != "" {
		if key, err = key.Unlock([]byte(passwd)); err != nil {
			return "", nil, err
		}
	}

	signRing, err := crypto.NewKeyRing(key)
	if err != nil {
		return "", nil, err
	}

	sig, err := signRing.SignDetached(crypto.NewPlainMessage(data))
	if err != nil {
		return "", nil, err
	}

	armored, err := armor.ArmorWithTypeAndCustomHeaders(
		sig.Data, constants.PGPSignatureHeader, "", "")
	return armored, key, err
}

func (c *controller) tlpParam(r *http.Request) (tlp, error) {
	t := tlp(strings.ToLower(r.FormValue("tlp")))
	if c.cfg.allowedTLP(t) {
		return t, nil
	}
	return "", fmt.Errorf("unsupported TLP type '%s'", t)
}

// getDynamicCategories returns dynamic categories of a CSAF doc
func (c *controller) getDynamicCategories(content any, pe *util.PathEval) []string {
	var dynamicCategories []string
	if catExprs := c.cfg.DynamicCategories(); len(catExprs) > 0 {
		matcher := util.StringTreeMatcher(&dynamicCategories)

		for _, expr := range catExprs {
			// Compile first to check that the expression is okay.
			if _, err := pe.Compile(expr); err != nil {
				log.Printf("Compiling category expression %q failed: %v\n",
					expr, err)
				continue
			}
			// Ignore errors here as they result from not matching.
			pe.Extract(expr, matcher, true, content)
		}
	}
	return dynamicCategories
}

// doLocalValidation validates a CSAF doc against the JSON schema.
func (c *controller) doLocalValidation(content any) error {
	if !c.cfg.NoValidation {
		validationErrors, err := csaf.ValidateCSAF(content)
		if err != nil {
			return err
		}

		if len(validationErrors) > 0 {
			return multiError(validationErrors)
		}
	}
	return nil
}

// doRemoteValidation validates a CSAF doc against a remote validator.
func (c *controller) doRemoteValidation(content any, rv csaf.RemoteValidator) error {
	if c.cfg.RemoteValidator != nil {
		rvr, err := rv.Validate(content)
		if err != nil {
			return err
		}
		if !rvr.Valid {
			return errors.New("does not validate against remote validator")
		}
	}
	return nil
}

func (c *controller) runValidations(content any, rv csaf.RemoteValidator) error {
	if err := c.doLocalValidation(content); err != nil {
		return err
	}

	if c.cfg.RemoteValidator != nil {
		if err := c.doRemoteValidation(content, rv); err != nil {
			return err
		}
	}
	return nil
}

// createYearlySubfolder creates a subfolder for the given year inside the passed folder.
func (c *controller) createYearlySubfolder(folder string, year string) (string, error) {
	subDir := filepath.Join(folder, year)

	// Create folder if it does not exists.
	if _, err := os.Stat(subDir); err != nil {
		if os.IsNotExist(err) {
			if err := os.Mkdir(subDir, 0755); err != nil {
				return "", err
			}
		} else {
			return "", err
		}
	}

	return subDir, nil
}

type warnings []string

func (w *warnings) warn(msg string) {
	*w = append(*w, msg)
}

// create calls the "ensureFolders" functions to create the directories and files.
// It returns a struct by success, otherwise an error.
func (c *controller) create(*http.Request) (any, error) {
	if err := ensureFolders(c.cfg); err != nil {
		return nil, err
	}
	return &struct {
		Message string `json:"message"`
		Error   bool   `json:"-"`
	}{
		Message: "Everything is setup fine now.",
	}, nil
}

func (c *controller) upload(r *http.Request) (any, error) {

	data, newCSAF, content, err := c.loadCSAF(r)
	if err != nil {
		return nil, err
	}

	var validator csaf.RemoteValidator
	if c.cfg.RemoteValidator != nil {
		validator, err = c.cfg.RemoteValidator.Open()
		if err != nil {
			return nil, fmt.Errorf("opening remote validator failed: %w", err)
		}
	}

	if err = c.runValidations(content, validator); err != nil {
		return nil, err
	}

	// Extract informations from the document.
	pe := util.NewPathEval()

	ex, err := csaf.NewAdvisorySummary(pe, content)
	if err != nil {
		return nil, err
	}

	if util.CleanFileName(ex.ID) != newCSAF {
		return nil, fmt.Errorf("ID %q does not match filename %s",
			ex.ID, newCSAF)
	}

	// Check if we have to search for dynamic categories.
	dynamicCategories := c.getDynamicCategories(content, pe)

	t, err := c.tlpParam(r)
	if err != nil {
		return nil, err
	}

	// Extract real TLP from document.
	if t == tlpCSAF {
		if t = tlp(strings.ToLower(ex.TLPLabel)); !t.valid() || t == tlpCSAF {
			return nil, fmt.Errorf(
				"valid TLP label missing in document (found '%s')", t)
		}
	}

	armored, key, err := c.handleSignature(requestSignaturePassphrase{r}, data)
	if err != nil {
		return nil, err
	}

	var warns warnings

	transaction := func(
		newFolder func(tlp) (string, error),
		pmd *csaf.ProviderMetadata,
	) error {
		folder, err := newFolder(t)
		if err != nil {
			return err
		}
		// extend the ROLIE feed.
		ts := string(t)
		feedName := "csaf-feed-tlp-" + ts + ".json"

		feed := filepath.Join(folder, feedName)
		rolie, err := c.getROLIE(t, feedName, feed)
		if err != nil {
			return fmt.Errorf("getting ROLIE failed: %w", err)
		}
		if err := c.extendROLIE(rolie, newCSAF, t, ex); err != nil {
			return fmt.Errorf("extending ROLIE failed: %w", err)
		}
		if err := finalizeROLIE(rolie, feed); err != nil {
			return fmt.Errorf("finalizing ROLIE failed: %w", err)
		}

		// if we have found dynamic categories merge them into
		// the existing once.
		if len(dynamicCategories) > 0 {
			if err := c.mergeCategories(folder, t, dynamicCategories); err != nil {
				return fmt.Errorf("merging categories failed: %w", err)
			}
		}

		year := strconv.Itoa(ex.InitialReleaseDate.Year())

		subDir, err := c.createYearlySubfolder(folder, year)
		if err != nil {
			return fmt.Errorf("creating sub folder failed: %w", err)
		}

		fname := filepath.Join(subDir, newCSAF)

		if err := writeHashedFile(fname, newCSAF, data, armored); err != nil {
			return fmt.Errorf("writing hashed file failed: %w", err)
		}

		// Only write index.txt and changes.csv if configured.
		if c.cfg.WriteIndices {
			summaries := []summaryPath{{
				Filename: fname,
				Summary:  *ex,
			}}
			if err := updateIndices(folder, summaries); err != nil {
				return fmt.Errorf("updating indices failed: %w", err)
			}
		}

		// Take over publisher
		switch {
		case pmd.Publisher == nil:
			warns.warn("Publisher in provider metadata is not initialized. Forgot to configure?")
			if c.cfg.DynamicProviderMetaData {
				warns.warn("Taking publisher from CSAF")
				pmd.Publisher = ex.Publisher
			}
		case !pmd.Publisher.Equals(ex.Publisher):
			warns.warn("Publishers in provider metadata and CSAF do not match.")
		}

		fingerprint := strings.ToUpper(key.GetFingerprint())
		pmd.SetPGP(fingerprint, c.cfg.openPGPPublicURL(fingerprint))

		return nil
	}

	if err := doTransaction(c.cfg, transaction); err != nil {
		return nil, err
	}

	fileResult := FileResult{
		Name:        newCSAF,
		ReleaseDate: ex.CurrentReleaseDate.Format(dateFormat),
		Warnings:    warns,
	}
	result := Result{
		FileResults: []FileResult{fileResult},
	}

	return &result, nil
}

type UploadMetadata struct {
	Passphrase string `json:"passphrase,omitempty"`
	TLP        string `json:"tlp,omitempty"`
}

func readFile(r io.Reader) ([]byte, any, error) {
	var (
		content any
		data    bytes.Buffer
	)
	tr := io.TeeReader(r, &data)
	if err := json.NewDecoder(tr).Decode(&content); err != nil {
		return nil, nil, err
	}
	return data.Bytes(), content, nil
}

// readMetadata reads the first file of a tar stream of a bulk request to receive the meta data
// about the uploaded files.
func (c *controller) readMetadata(tr *tar.Reader) (*UploadMetadata, error) {
	_, err := tr.Next()
	if errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("request does not contain metadata: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("extracting metadata failed: %w", err)
	}

	data, err := io.ReadAll(c.cfg.uploadLimiter(tr))
	if err != nil {
		return nil, fmt.Errorf("cannot read metadata: %w", err)
	}
	var content UploadMetadata
	err = json.Unmarshal(data, &content)
	if err != nil {
		return nil, fmt.Errorf("cannot unmarshal metadata: %w", err)
	}
	return &content, nil
}

// readSignature reads the signature of a CSAF file from a tar stream
func (c *controller) readSignature(tr *tar.Reader) ([]byte, error) {
	return io.ReadAll(c.cfg.uploadLimiter(tr))
}

// cleanupFilename transforms the filename from the header of a file from a tar stream and
// checks if it is valid.
func cleanupFilename(name string) (string, error) {
	// Get header of document file
	bn := filepath.Base(name)
	if !util.ConformingFileName(bn) {
		return "", fmt.Errorf("%q is not a conforming file name", bn)
	}
	return util.CleanFileName(bn), nil
}

func (c *controller) dataFromFile(
	name string,
	tr io.Reader,
	pe *util.PathEval,
	rv csaf.RemoteValidator,
) ([]byte, any, *csaf.AdvisorySummary, string, error) {

	cleanFilename, err := cleanupFilename(name)
	if err != nil {
		return nil, nil, nil, "", err
	}

	data, content, err := readFile(c.cfg.uploadLimiter(tr))
	if err != nil {
		return nil, nil, nil, "", err
	}

	if err = c.runValidations(content, rv); err != nil {
		return nil, nil, nil, "", err
	}

	// Extract informations from the document.
	ex, err := csaf.NewAdvisorySummary(pe, content)
	if err != nil {
		return nil, nil, nil, "", err
	}

	if util.CleanFileName(ex.ID) != cleanFilename {
		return nil, nil, nil, "", fmt.Errorf("ID %q does not match filename %s",
			ex.ID, cleanFilename)
	}
	return data, content, ex, cleanFilename, nil
}

func (c *controller) bulkUpload(r *http.Request) (any, error) {
	// We reject everything which is not announced as tar archive.
	if r.Header.Get("Content-Type") != "application/gzip" {
		return nil, errors.New("expected content type 'application/gzip'")
	}

	gzipReader, err := gzip.NewReader(r.Body)
	if err != nil {
		return nil, fmt.Errorf("wrapping gzip around request body failed: %w", err)
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)

	metadata, err := c.readMetadata(tarReader)
	if err != nil {
		return nil, fmt.Errorf("reading metadata failed: %w", err)
	}
	passphrase := metadata.Passphrase

	summaries := map[string]summaryPaths{}
	result := Result{}
	pe := util.NewPathEval()

	var rv csaf.RemoteValidator
	if c.cfg.RemoteValidator != nil {
		rv, err = c.cfg.RemoteValidator.Open()
		if err != nil {
			return nil, fmt.Errorf("opening remote validator failed: %w", err)
		}
		if rv == nil {
			return nil, errors.New("failed to initialize remote validator")
		}
	}

	transaction := func(
		newFolder func(tlp) (string, error),
		pmd *csaf.ProviderMetadata,
	) error {
		rolies := map[string]*csaf.ROLIEFeed{}

		var hdr *tar.Header
		for stop := false; !stop; {
			if hdr == nil {
				var err error
				hdr, err = tarReader.Next()
				if err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					return fmt.Errorf("reading header from tar failed: %w", err)
				}
			}
			data, content, ex, cleanFilename, err := c.dataFromFile(
				hdr.Name, tarReader, pe, rv)
			if err != nil {
				return fmt.Errorf("untaring %q failed: %w", hdr.Name, err)
			}

			var (
				ts = strings.ToLower(ex.TLPLabel)
				t  = tlp(ts)
			)
			if !t.valid() || t == tlpCSAF {
				return fmt.Errorf("invalid tlp label in %q", cleanFilename)
			}
			// A TLP was forced, so block mismatching ones from docs.
			if metadata.TLP != string(tlpCSAF) && ts != metadata.TLP {
				return fmt.Errorf("mismatching tlp label in %q", cleanFilename)
			}
			if !c.cfg.allowedTLP(t) {
				return fmt.Errorf("TLP %s is not accepted by this provider", ts)
			}
			folder, err := newFolder(t)
			if err != nil {
				return fmt.Errorf("new folder for %s failed: %w", t, err)
			}
			feedName := "csaf-feed-tlp-" + ts + ".json"
			feed := filepath.Join(folder, feedName)

			// Load the ROLIE feed.
			rolie := rolies[feed]
			if rolie == nil { // we have not loaded it, yet
				if rolie, err = c.getROLIE(t, feedName, feed); err != nil {
					return fmt.Errorf("loading rolie failed: %w", err)
				}
				rolies[feed] = rolie
			}

			var warns warnings

			summaries[ts] = append(summaries[ts], summaryPath{
				Filename: cleanFilename,
				Summary:  *ex,
			})

			// Check if we have to search for dynamic categories.
			dynamicCategories := c.getDynamicCategories(content, pe)

			var signature []byte

			// Check if we have a signature
			switch hdr, err = tarReader.Next(); {
			case err != nil:
				if !errors.Is(err, io.EOF) {
					return fmt.Errorf("tar stream is broken: %w", err)
				}
				// No more files
				if c.cfg.UploadSignature {
					return errors.New("missing signature")
				}
				hdr, stop = nil, true
			case strings.EqualFold(filepath.Ext(hdr.Name), ".asc"):
				// Fetch the signature
				if signature, err = c.readSignature(tarReader); err != nil {
					return fmt.Errorf("reading signature failed: %w", err)
				}
			case c.cfg.UploadSignature:
				return errors.New("missing signature")
			}

			armored, key, err := c.handleSignature(plainSignaturePassphrase{
				sign: string(signature),
				pass: passphrase,
			}, data)
			if err != nil {
				return fmt.Errorf("handling signature failed: %w", err)
			}

			// extend the ROLIE feed.
			if err := c.extendROLIE(rolie, cleanFilename, t, ex); err != nil {
				return fmt.Errorf("extending ROLIE failed: %w", err)
			}

			// If we have found dynamic categories merge them into
			// the existing once.
			if len(dynamicCategories) > 0 {
				if err := c.mergeCategories(folder, t, dynamicCategories); err != nil {
					return fmt.Errorf("merging categories failed: %w", err)
				}
			}

			// Create yearly subfolder
			year := strconv.Itoa(ex.InitialReleaseDate.Year())

			subDir, err := c.createYearlySubfolder(folder, year)
			if err != nil {
				return fmt.Errorf("creating yearly subfolder failed: %w", err)
			}

			fname := filepath.Join(subDir, cleanFilename)

			if err := writeHashedFile(fname, cleanFilename, data, armored); err != nil {
				return fmt.Errorf("writing files failed: %w", err)
			}

			if len(result.FileResults) == 0 {
				fingerprint := strings.ToUpper(key.GetFingerprint())
				pmd.SetPGP(fingerprint, c.cfg.openPGPPublicURL(fingerprint))

				if pmd.Publisher == nil {
					warns.warn("Publisher in provider metadata is not initialized. Forgot to configure?")
					// Take over publisher
					if c.cfg.DynamicProviderMetaData {
						warns.warn("Taking publisher from CSAF")
						pmd.Publisher = ex.Publisher
					}
				}
			} else if !pmd.Publisher.Equals(ex.Publisher) {
				warns.warn("Publishers in provider metadata and CSAF do not match.")
			}

			fileResult := FileResult{
				Name:        cleanFilename,
				ReleaseDate: ex.CurrentReleaseDate.Format(dateFormat),
				Warnings:    warns,
			}
			result.FileResults = append(result.FileResults, fileResult)
			// Force loading next advisory only if there was a signature.
			if len(signature) > 0 {
				hdr = nil
			}
		} // for all advisories in stream.

		for feed, rolie := range rolies {
			if err := finalizeROLIE(rolie, feed); err != nil {
				return fmt.Errorf("finalizing ROLIE failed: %w", err)
			}
		}

		// Only write index.txt and changes.csv if configured.
		if c.cfg.WriteIndices {
			for t, sums := range summaries {
				folder, err := newFolder(tlp(t))
				if err != nil {
					return fmt.Errorf("new folder in writing indices failed: %w", err)
				}
				if err := updateIndices(folder, sums); err != nil {
					return fmt.Errorf("updating indices failed: %w", err)
				}
			}
		}
		return nil
	}
	if err := doTransaction(c.cfg, transaction); err != nil {
		fmt.Fprintf(os.Stderr, "transaction failed: %v\n", err)
		return &result, err
	}
	return &result, nil
}
