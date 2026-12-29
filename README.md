<div align="center">

# `go.artefactual.dev/bagit`

Read, write, and verify [BagIt] bags in Go.

[Docs] · [Examples] · [Profiles]

</div>

> [!NOTE]
> We're focusing on beta releases for now. The API may change between betas.
> We'd like to hear how the library works in your projects before we finalize
> the API and publish the first release candidate.
>
> We developed this library with AI assistance. We'll complete a full human
> review before releasing v1.0.0.

## Why we built this

At [Artefactual], we work with bags in several Go projects. We use
[bagit-python] in [Archivematica] and built [bagit-gython] to call it from Go.

We wanted a native Go library that follows the BagIt specification closely,
reads older bags, and lets us verify large collections without shipping a Python
runtime.

## Compatibility

The library reads and verifies bags in BagIt versions 0.93 through 0.97 and 1.0.
It creates new bags in 0.97 or 1.0.

We test against the [Library of Congress conformance suite] on Linux, macOS, and
Windows. In our [interoperability tests], this library and [bagit-python] each
verify bags created by the other.

## Documentation

Start with the [examples] or browse the [Go API] on pkg.go.dev. To check a bag
against a recipient's [BagIt Profile], use the [profile package].

To browse the documentation locally, run `go doc -http` from the repository
root.

## Feedback

We welcome feedback on the API, implementation, and compatibility with other
BagIt tools. Please [report security issues privately].

## License

This library is licensed under the [Apache License 2.0].

[apache license 2.0]: LICENSE
[archivematica]: https://www.archivematica.org/
[artefactual]: https://www.artefactual.com/
[bagit]: https://www.rfc-editor.org/rfc/rfc8493.html#section-1
[bagit profile]: https://bagit-profiles.github.io/bagit-profiles-specification/
[bagit-gython]: https://github.com/artefactual-labs/bagit-gython
[bagit-python]: https://github.com/LibraryOfCongress/bagit-python
[docs]: #documentation
[examples]: example_test.go
[go api]: https://pkg.go.dev/go.artefactual.dev/bagit
[interoperability tests]: compatibility_test.go
[library of congress conformance suite]: https://github.com/LibraryOfCongress/bagit-conformance-suite
[profile package]: https://pkg.go.dev/go.artefactual.dev/bagit/profile
[profiles]: profile/doc.go
[report security issues privately]: SECURITY.md
