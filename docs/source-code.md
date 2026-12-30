# Source Code

Andaru is free software, and so are the programs it ships with. Many of them are under the GNU GPL, LGPL or AGPL, or the
MPL, which give you the right to their source code. This page says where it is.

## The notice

Every Andaru image and install ISO carries a notice that names each package in it, with its exact version and the
address of its source. The image build writes it from the package database, so it always matches the image it is in:

| Where | File |
| --- | --- |
| On a box, and in the image | `/usr/share/licenses/andaru/SOURCES.txt` |
| On the install ISO | `/SOURCES.txt` |
| Among the files of a [release](https://github.com/andaru-project/andaru/releases) | `andaru-<version>-x86_64-SOURCES.txt` and `andaru-<version>-aarch64-SOURCES.txt` |

To read it from an image without installing it (a nightly's is `ghcr.io/andaru-project/andaru-nightly:<version>`):

```sh
podman run --rm ghcr.io/andaru-project/andaru:<version> cat /usr/share/licenses/andaru/SOURCES.txt
```

## What is where

- **Andaru:** [andaru-project/andaru](https://github.com/andaru-project/andaru), at the release's tag.
- **pfBlockerNG:** [pfBlockerNG/pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG), at the commit the notice names.
- **All other packages** are Fedora's. The source of each is its source RPM, at the address the notice gives on
  Fedora's servers.
- **Go modules and npm packages** built into Andaru and pfBlockerNG are in the image by name and version, with their
  license texts, under `/usr/share/licenses/andaru/` and `/usr/share/licenses/pfblockerng/`.

Fedora may remove old source RPMs. A release that is not a prerelease therefore has copies of them among its files, in
parts: `andaru-<version>-sources.tar.00` and so on. They are listed in the release's signed `SHA256SUMS`, which
[Getting Started](getting-started.md) shows how to check. To unpack them:

```sh
cat andaru-<version>-sources.tar.* | tar -xf -
```

License texts are in the image, under `/usr/share/licenses/` and `/usr/share/doc/`. Those of the standalone Netplane
binaries are in `netplane-<version>-linux-amd64-licenses.tar.gz` and `netplane-<version>-linux-arm64-licenses.tar.gz`,
among the files of the release.
