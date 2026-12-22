If coming from v3 and migrating to v4, review the following things:

### API changes

- Fix parsing and serialization of product groups (`#783`).
- Correct product identification `hashes` to contain an array of objects, each containing `filename` and `file_hashes`.
- Correct the spelling of `Acknowledgment` and `Acknowledgments`, including the JSON property `acknowledgments` (`#817`).
- Correct `CVSS3.EenvironmentalScore` to `CVSS3.EnvironmentalScore`.
- Extend validation of the affected fields.

### Migrating from v3

Code using the corrected model fields needs these adjustments:

- Rename `Acknowledgement` and `Acknowledgements` to `Acknowledgment` and `Acknowledgments`, including struct fields.
- Change `ProductIdentificationHelper.Hashes` from a single `*csaf.Hashes` to a slice, allowing checksums for multiple files.
- For `Flag.GroupIDs`, `Remediation.GroupIds` and `Threat.GroupIds`, replace `*csaf.ProductGroups` with `*csaf.ProductGroupIDs`, a list of group IDs.
- Rename `CVSS3.EenvironmentalScore` to `CVSS3.EnvironmentalScore`.

Complete list of changes:
| v3 | v4 |
| --- | --- |
| `Acknowledgement` | `Acknowledgment` |
| `Acknowledgements []*Acknowledgement` | `Acknowledgments []*Acknowledgment` |
| `Document.Acknowledgements *Acknowledgements` | `Document.Acknowledgments *Acknowledgments` |
| `Vulnerability.Acknowledgements Acknowledgements` | `Vulnerability.Acknowledgments Acknowledgments` |
| JSON property `acknowledgements` | JSON property `acknowledgments` |
| `ProductIdentificationHelper.Hashes *Hashes` | `ProductIdentificationHelper.Hashes []*Hashes` |
| `ProductGroups struct { ProductGroupIDs []*ProductGroupID }` | `ProductGroups []*ProductGroup` |
| - | `ProductGroupIDs []*ProductGroupID` |
| `Flag.GroupIDs *ProductGroups` | `Flag.GroupIDs *ProductGroupIDs` |
| `Remediation.GroupIds *ProductGroups` | `Remediation.GroupIds *ProductGroupIDs` |
| `Threat.GroupIds *ProductGroups` | `Threat.GroupIds *ProductGroupIDs` |
| `CVSS3.EenvironmentalScore *float64` | `CVSS3.EnvironmentalScore *float64` |


Review stored JSON that uses the affected fields. The corrections also change their JSON representation, and validation now rejects some previously accepted invalid data.
