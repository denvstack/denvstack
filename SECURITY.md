# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Email **info@denvstack.com** with "denvstack security" in the subject. Include the client
version (`denvstack version`), your operating system, what you found and, if you can, the steps
to reproduce it. You can also use GitHub's private vulnerability reporting on this repository
(Security > Report a vulnerability) once it is enabled.

We aim to acknowledge a report within three working days and to agree a disclosure date with you
once we understand the issue. We credit reporters in the release notes unless you ask us not to.

## Supported versions

Only the latest release receives security fixes while the client is below 1.0.

## Scope

In scope: this client (`denvstack`), its handling of the device key, the refresh credential and
the passphrase, its release artefacts and their signatures.

For the DenvStack platform itself (the website and the services behind a face), use the same
address; those components are not in this repository.

## What the client is designed to protect

See the README sections "How it keeps your secrets safe" and "Threat notes". In short: the
device's private key never leaves the computer, the refresh credential is stored sealed to that
key and is single use, and nothing the client prints contains a token, a device code, the key or
the passphrase. A report that any of these does not hold is a vulnerability.
