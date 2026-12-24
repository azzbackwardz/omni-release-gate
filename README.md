# OMNI Release Gate
**Public demonstration — v0.1.0**

Release Gate generates deterministic SHA-256 inventories of software release folders and verifies those inventories against subsequent local copies. The public demonstration is a small, standalone, standard-library Python CLI intended for evaluation on a stable local directory. It detects changed, missing and unexpected files; its output is machine-readable JSON with a failing exit status when verification fails.

## Quick start

Python 3.9 or newer; no API keys, internet access or third-party dependencies required.

```sh
python release_gate.py self-test
python release_gate.py create ./dist ./manifest.json
python release_gate.py verify ./dist ./manifest.json
```

Keep the manifest outside the input directory, retain it independently, and compare against a trusted baseline. The CLI refuses to overwrite existing manifests.

## Verified locally
The standalone demonstration passed its 10 built-in checks: creation, valid verification, overwrite refusal, same-size tamper detection, missing-file and extra-file detection, restoration, rejection of self-referential manifests, path-traversal rejection and duplicate-key rejection.

## Scope and limits
This demonstration does not authenticate manifest authorship, sign artifacts, scan vulnerabilities, certify an enterprise deployment, enforce production policy, or protect against concurrent hostile filesystem modification. Use an isolated, stable directory; do not process untrusted live trees. The earlier OMNI commercial package is separate and is not included here.

## Commercial interest
For commercial evaluation, integration requests or licensing inquiries, open an issue in this repository. Do not attach credentials, private source code, sensitive release contents or customer data. Paid delivery and buyer access are not enabled from this demonstration.

© 2026 SirFixAll LLC / AZZBACKWARDZ. All rights reserved.
