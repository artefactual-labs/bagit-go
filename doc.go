// Package bagit inspects, verifies, creates, updates, and extracts [BagIt] bags.
//
// A bag stores its payload in data/ and lists file checksums in manifests.
// Files outside data/ are called tag files. They include the declaration
// (bagit.txt), metadata, and the manifests themselves.
//
// # Opening a bag
//
// Pass [Open] an [io/fs.FS] rooted at the bag directory. For a local bag,
// use [os.OpenRoot] and pass root.FS(). For a ZIP file, pass an
// [archive/zip.Reader], using [io/fs.Sub] if a directory wraps the bag.
// Keep the source open and stable while using the [Bag].
//
// Open checks the declaration. You can inspect [Bag.Metadata], [Bag.Manifests],
// and [Bag.TagFiles] before the payload is complete. [Bag.FetchEntries]
// identifies outstanding files listed in fetch.txt. Your application decides
// whether and how to retrieve them. The package never follows URLs in a bag.
//
// # Verification
//
//   - [Bag.CheckPayloadOxum] compares the recorded byte and file counts with
//     the payload. It cannot detect a change that preserves the file size.
//   - [Bag.CheckCompleteness] checks the inventory, manifest coverage, and
//     Payload-Oxum if present, without reading payload contents.
//   - [Bag.Verify] checks completeness and every listed checksum, returning
//     the first error.
//   - [Bag.VerifyWithReport] collects inventory and checksum discrepancies.
//     A nil error means the comparison finished. For full verification, also
//     require [VerificationReport.OK] and [VerificationReport.ChecksumsChecked].
//
// Matching checksums establish agreement with the manifests. They do not
// authenticate the sender. For additional exchange requirements such as
// mandatory metadata fields, see [go.artefactual.dev/bagit/profile].
//
// # Copying and writing bags
//
// [Bag.Payload] exposes data/ through the source filesystem. Symlinks may
// resolve outside data/. Use [Bag.ExtractPayload] for a verified copy or
// [Bag.Extract] to copy the entire bag, including unlisted tag files.
//
// [Create] builds a new bag from a payload filesystem. Both
// creation and extraction require a new destination with an existing parent.
// Use a sibling directory to keep the output separate from the source.
// Keep it private until the operation succeeds. An interruption can leave
// an incomplete directory. [CreateInPlace] moves an existing directory's
// contents into data/ without copying the payload.
//
// Both creators hash the payload once by default. They check completeness,
// compare the written manifests with those hashes, and verify listed tag
// checksums. Set VerifyPayload in [CreateOptions] to read the staged payload
// again and verify its contents before the bag is published.
//
// To update a bag, call [Bag.SnapshotForUpdate] before editing a private
// working copy. Pass the complete set of [Changes] to [UpdateBaseline.Update].
// It checks unchanged files against the original checksums and rebuilds
// affected manifests. An unlisted tag file can change without detection.
// A failed update can leave the copy partially modified. Keep the original
// until you have verified and published the updated bag.
//
// # Compatibility
//
// The package reads BagIt 0.93 through 0.97 and 1.0. It writes new bags in UTF-8
// using version 1.0 or 0.97. It supports SHA-224, SHA-256, SHA-384, SHA-512,
// SHA-1, and MD5 manifests. New bags default to SHA-512. In Go's strict FIPS
// mode, the package returns [ErrUnsupportedAlgorithm] for SHA-1 and MD5.
//
// In BagIt 1.0, [RFC 8493] requires every payload manifest to list every
// payload file. In earlier versions, each file must appear in at least one
// payload manifest. In both cases, [Bag.Verify] checks every listed checksum.
//
// When [bagit-python] writes a filename such as 100%.txt literally in a
// BagIt 1.0 manifest, use [OpenWithOptions] with OpenOptions.PathEscaping
// set to [PathEscapingLineBreaksOnly]. Choose this based on the producer's
// convention because 100%25.txt can mean two different filenames.
//
// The reader accepts UTF-8, ASCII, ISO-8859-1, and UTF-16 text tag files.
// Filesystem paths must be UTF-8 regardless of the tag encoding. To decode
// raw filenames in a known encoding, use [OpenDirectory]. When resolving
// manifest and fetch paths, the reader prefers exact matches and falls back to
// Unicode NFC only for an unambiguous match. [Bag.PathConflicts] reports
// potential collisions on other filesystems.
//
// # Concurrency and resource limits
//
// Goroutines can share a [Bag] if its filesystem supports concurrent reads.
// Verification streams each payload file once for all its checksums. It reads
// one file at a time by default. Set OpenOptions.VerificationWorkers to bound
// parallel reads per verification. Operations check for context cancellation
// between filesystem calls. A blocked read can delay cancellation.
//
// For untrusted inputs, set MaxTagFileBytes in [OpenOptions] to limit each
// standard text tag file. The default limits only bagit.txt to 64 KiB.
// Exceeding the limit returns [ErrTagFileTooLarge]. See the [OpenDirectory]
// example for handling an oversized tag file. Limit archive entries, expanded
// sizes, and total I/O separately when reading archives.
//
// Verification keeps an index of paths and digests. Use MaxExamples in
// [ReportOptions] to limit the detail returned in each category. The verifier
// still tracks distinct paths to compute exact counts.
//
// # Errors
//
// Use [errors.Is] to classify errors and [errors.As] to inspect a [BagError],
// [ChecksumError], or [io/fs.PathError]. [ErrInvalidBag] indicates malformed or
// incomplete contents or a checksum mismatch. Unsupported versions, encodings,
// and algorithms have their own sentinels. A missing declaration matches both
// [ErrInvalidBag] and [io/fs.ErrNotExist]. Check for bag problems before treating
// a filesystem error as an operational failure. Use [context.Canceled] and
// [context.DeadlineExceeded] to recognize cancellation and deadline errors.
//
// [BagIt]: https://www.rfc-editor.org/rfc/rfc8493.html#section-1
// [RFC 8493]: https://www.rfc-editor.org/rfc/rfc8493.html
// [bagit-python]: https://github.com/LibraryOfCongress/bagit-python
package bagit
