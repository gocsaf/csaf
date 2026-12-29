// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2021 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2021 Intevation GmbH <https://intevation.de>

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/gocsaf/csaf/v3/util"
)

func doTransaction(
	cfg *config,
	fn func(func(tlp) (string, error), *csaf.ProviderMetadata) error,
) error {

	wellknown := filepath.Join(cfg.Web, ".well-known", "csaf")

	metadata := filepath.Join(wellknown, "provider-metadata.json")

	pmd, err := func() (*csaf.ProviderMetadata, error) {
		f, err := os.Open(metadata)
		if err != nil {
			if os.IsNotExist(err) {
				return csaf.NewProviderMetadataDomain(cfg.CanonicalURLPrefix, cfg.modelTLPs()), nil
			}
			return nil, err
		}
		defer f.Close()
		return csaf.LoadProviderMetadata(f)
	}()

	if err != nil {
		return err
	}

	newFolders := map[tlp]string{}

	newFolder := func(t tlp) (string, error) {
		folder := newFolders[t]
		if folder != "" {
			return folder, nil
		}
		webTLP := filepath.Join(wellknown, string(t))
		oldDir, err := filepath.EvalSymlinks(webTLP)
		if err != nil {
			return "", fmt.Errorf("old dir lstat in new folder failed %s: %w", webTLP, err)
		}
		folderTLP := filepath.Join(cfg.Folder, string(t))
		newDir, err := util.MakeUniqDir(folderTLP)
		if err != nil {
			return "", err
		}
		// Copy old content into new.
		if err := util.DeepCopy(newDir, oldDir); err != nil {
			os.RemoveAll(newDir)
			return "", err
		}
		newFolders[t] = newDir
		return newDir, nil
	}

	removeAllNewFolders := func() {
		for _, path := range newFolders {
			os.RemoveAll(path)
		}
	}

	// Work with new folder.
	if err := fn(newFolder, pmd); err != nil {
		removeAllNewFolders()
		return err
	}

	// Write back provider metadata if its dynamic.
	if cfg.DynamicProviderMetaData {
		newMetaName, newMetaFile, err := util.MakeUniqFile(metadata)
		if err != nil {
			removeAllNewFolders()
			return err
		}

		if _, err := pmd.WriteTo(newMetaFile); err != nil {
			newMetaFile.Close()
			os.Remove(newMetaName)
			removeAllNewFolders()
			return err
		}

		if err := newMetaFile.Close(); err != nil {
			os.Remove(newMetaName)
			removeAllNewFolders()
			return err
		}

		if err := os.Rename(newMetaName, metadata); err != nil {
			removeAllNewFolders()
			return err
		}
	}

	var errs []error
	// Switch directories.
	for t, newDir := range newFolders {
		webTLP := filepath.Join(wellknown, string(t))
		oldDir, err := filepath.EvalSymlinks(webTLP)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		symlink := filepath.Join(newDir, string(t))
		if err := os.Symlink(newDir, symlink); err != nil {
			removeAllNewFolders()
			errs = append(errs, err)
			break
		}
		if err := os.Rename(symlink, webTLP); err != nil {
			removeAllNewFolders()
			errs = append(errs, err)
			continue
		}
		errs = append(errs, os.RemoveAll(oldDir))
	}
	return errors.Join(errs...)
}
