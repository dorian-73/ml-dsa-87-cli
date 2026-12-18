# ML-DSA-87 CLI

Lightweight command-line utility to generate ML-DSA-87 keys, sign files, and verify signatures.

## Usage

Build:

```sh
cargo build --release
cargo test
```

Generate a keypair (defaults: `secret.age` and `public.key` in the current directory):

```sh
ml-dsa-87-cli generate-keypair
```

Sign a message file using the seed:

```sh
ml-dsa-87-cli sign --secret secret.age --message message.txt --signature message.sig
```

Verify the signature against the public key and the exact message bytes:

```sh
ml-dsa-87-cli verify --public public.key --message message.txt --signature message.sig
```

## File formats and handling

- `secret.age`: the 32-byte ML-DSA-87 signing seed, encrypted with `age` by password.
- `public.key`: the encoded ML-DSA-87 public key, stored as raw binary.
- `*.sig`: the encoded ML-DSA-87 signature, stored as raw binary.
- The message is signed and verified as-is, byte for byte; the tool does not normalize text or append a newline.

## Security status

This project is experimental. Before relying on it for important data, independently review the implementation and its cryptographic dependencies, test interoperability with another ML-DSA-87 implementation, and assess deployment-specific security requirements. This tool does not encrypt messages or authenticate public keys for you.

## License

Licensed under the GNU General Public License, version 3 or (at your option) any later version. See [LICENSE](LICENSE) and the [official license text](https://www.gnu.org/licenses/gpl-3.0.txt).
