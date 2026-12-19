# Security

## Reporting a vulnerability

Email [security@artefactual.com] privately with `bagit` in the subject. Please
keep vulnerability details out of public issues and pull requests.

Include the affected revision, Go version, operating system, and the impact you
observed. A small Go program and a synthetic bag are helpful. Omit real
deposits, credentials, and identifying metadata.

During development, please report problems with `main` or the latest release
candidate. There are no maintained stable branches yet.

## Handling untrusted deposits

- Keep the input stable in a private directory. Use `os.OpenRoot` and
  `bagit.OpenDirectory`. Verify before publishing or processing the contents.
- For fixity, require a nil error from `Verify` or
  `err == nil && report.OK() && report.ChecksumsChecked` from
  `VerifyWithReport`. A completeness check can pass even when file contents have
  changed. Check profile requirements separately. With
  `profile.ValidateAllWithReport`, require a nil error and `report.OK()`. Limit
  retained findings with `MaxExamples` and `MaxIssues`, respectively.
- Set `MaxTagFileBytes` and bound verification concurrency. Limit the total
  bytes, file count, archive expansion, and profile JSON size in your
  application. Cancellation can take effect only between filesystem calls.
- Choose trusted profile sources and check each identifier against the expected
  URI. Use strict profile reading to catch unknown rules. Review any `fetch.txt`
  URLs against your own retrieval policy. The library never downloads these
  resources.
- Authenticate the source separately. Anyone who can replace both the files and
  their manifests can make them agree. Tag files omitted from the tag manifests
  have no verified checksum.

See the [intake example] and [package documentation] for the limits of these
checks.

[intake example]: example_test.go
[package documentation]: doc.go
[security@artefactual.com]: mailto:security@artefactual.com
