// This file is Free Software under the Apache-2.0 License
// without warranty, see README.md and LICENSES/Apache-2.0.txt for details.
//
// SPDX-License-Identifier: Apache-2.0
//
// SPDX-FileCopyrightText: 2021 German Federal Office for Information Security (BSI) <https://www.bsi.bund.de>
// Software-Engineering: 2021 Intevation GmbH <https://intevation.de>

package main

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/gocsaf/csaf/v3/util"
)

type (
	summaryPath struct {
		Filename string
		Summary  csaf.AdvisorySummary
	}
	summaryPaths []summaryPath
)

func (s *summaryPath) yearFilename() string {
	return strconv.Itoa(s.Summary.InitialReleaseDate.Year()) + "/" + s.Filename
}

func loadIndex(filename string) ([]string, error) {
	f, err := os.Open(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	lines := make([]string, 0, 1_024)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}

func updateIndex(dir string, summaries []summaryPath) error {
	indexFile := filepath.Join(dir, "index.txt")
	lines, err := loadIndex(indexFile)
	if err != nil {
		return err
	}
	for _, s := range summaries {
		lines = append(lines, s.yearFilename())
	}
	if len(lines) == 0 {
		return nil
	}
	slices.Sort(lines)
	// Remove duplicates.
	lines = slices.Compact(lines)
	// Create new to break hard link.
	f, err := os.Create(indexFile)
	if err != nil {
		return err
	}
	out := bufio.NewWriter(f)
	for _, line := range lines {
		fmt.Fprintln(out, line)
	}
	return errors.Join(out.Flush(), f.Close())
}

type change struct {
	time time.Time
	path string
}

func (c change) pathCompare(b change) int {
	return strings.Compare(c.path, b.path)
}

func (c change) reverseTime(b change) int {
	return b.time.Compare(c.time)
}

func (c change) equalPath(b change) bool {
	return c.path == b.path
}

const (
	pathColumn = 0
	timeColumn = 1
)

func loadChanges(filename string) ([]change, error) {
	f, err := os.Open(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = 2
	r.ReuseRecord = true
	changes := make([]change, 0, 1_024)
	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		t, err := time.Parse(dateFormat, record[timeColumn])
		if err != nil {
			return nil, err
		}
		changes = append(changes, change{
			time: t,
			path: record[pathColumn],
		})
	}
	// Sort by name to find replacements.
	slices.SortFunc(changes, change.pathCompare)
	return slices.CompactFunc(changes, change.equalPath), nil
}

func updateChanges(dir string, summaries []summaryPath) error {
	changesFile := filepath.Join(dir, "changes.csv")
	changes, err := loadChanges(changesFile)
	if err != nil {
		return err
	}
	insert := make([]change, 0, len(summaries))
	for _, s := range summaries {
		yf := s.yearFilename()
		if index, found := slices.BinarySearchFunc(
			changes,
			change{path: yf},
			change.pathCompare,
		); found {
			// check we need to replace it.
			if t := s.Summary.CurrentReleaseDate; !t.Equal(changes[index].time) {
				changes[index].time = t
			}
		} else { // new
			insert = append(insert, change{
				time: s.Summary.CurrentReleaseDate,
				path: yf,
			})
		}
	}
	changes = append(changes, insert...)
	if len(changes) == 0 {
		return nil
	}
	// Sort in reverse order
	slices.SortFunc(changes, change.reverseTime)
	// Create new to break hard link.
	o, err := os.Create(changesFile)
	if err != nil {
		return err
	}
	c := util.NewFullyQuotedCSWWriter(o)
	record := make([]string, 2)
	for _, ch := range changes {
		record[timeColumn] = ch.time.Format(dateFormat)
		record[pathColumn] = ch.path
		if err := c.Write(record); err != nil {
			return errors.Join(o.Close(), err)
		}
	}
	c.Flush()
	return errors.Join(c.Error(), o.Close())
}

func updateIndices(dir string, summaries []summaryPath) error {
	if err := updateIndex(dir, summaries); err != nil {
		return err
	}
	return updateChanges(dir, summaries)
}
