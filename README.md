[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-protocol

Wire format, domain tags, sizes and API types shared by every anon-fb service and client.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.

## Layout

| Path | Contents |
| --- | --- |
| `constants.go` | Domain tags, suite id, every fixed size |
| `header.go` | The 51-byte envelope header: version, suite, rid, H(pk_E) |
| `fingerprint.go` | H(pk_E), which also matches a key file to its round (D25) |
| `message.go` | The feedback message check: 1 to 2047 printable ASCII bytes |
| `envelope.go` | The envelope c = hdr ‖ c0 ‖ ct, the signed bytes, receipt d and staging digest e |
| `aad.go` | The AAD layouts of x_i, k_eph and staged records |
| `wire.go` | JSON request and response types; `SubmitRequestSize`, the submit body size for a ring of n members |
| `errors.go` | API error codes |
| `api/openapi.yaml` | HTTP API of round, enrollment and submission services: every status and error code |
| `openapi_test.go` | Keeps the OpenAPI file in step with `errors.go` and `wire.go` |
| `testdata/golden-v1.json` | One item through every protocol step; its README says how it was checked |

Suite 1 is ML-KEM-1024, HKDF-SHA3-256, AES-256-GCM and LSAG over edwards25519.
Any change to a tag or a size is a protocol version change: bump `Version`.
The package itself uses only the standard library; its tests also use
crypto-envelope and crypto-lrs.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
