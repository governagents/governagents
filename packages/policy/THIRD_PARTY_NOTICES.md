# Third-party notices: @governagents/policy

This file holds the licence notice for every third-party source vendored into this package.

No third-party rule, rule file or corpus case is included today. The secret detectors were written from the providers' public documentation.

## Adding a source

Each source that is added gets:

1. a directory `vendor/secret-rules/<source>/` holding the upstream rule files at a recorded commit and the upstream `LICENSE` file, unchanged;
2. a section below, headed `## <source>`, with the project URL, the commit and the full licence notice copied from that `LICENSE`.

`test/secret-sources.test.ts` fails when a vendored directory has no `LICENSE` file or no section here.
