# Contributing

This repository is a mirror. The package is developed in authxi's main repository and copied here on every change, so
commits here only come from that sync.

- **Issues** are welcome here: bugs, questions and feature requests.
- **Pull requests** are welcome too. A maintainer reviews it here and applies the change upstream; it then arrives in
  the next sync with you credited, and the pull request is closed.
- For security issues, see [SECURITY.md](SECURITY.md).

To work on the package:

```sh
composer install
vendor/bin/phpunit
```

Releases are tagged upstream and arrive here as `vX.Y.Z` tags, which Packagist reads. Leave `CHANGELOG.md` as it is.
