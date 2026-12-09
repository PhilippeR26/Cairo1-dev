//! Test tool of the OZslhBlake2s128s package: signs, verifies and hashes with the SLH-BLAKE2s-128s
//! code of `ledger_core`, unmodified. One request per stdin line, one answer per stdout line:
//! `ok <body>` or `err <message>`. Byte strings are lowercase hex without `0x`. Test keys only.

use std::io::{self, BufRead, Write};

use ledger_core::slh_blake2s::Blake2sSlh;
use ledger_core::slh_dsa::{
    Adrs, Node, SecretKey, SlhHash, keygen_internal, pure_message, sign_internal, verify_internal,
};
use ledger_core::{Authorization, PublicKey, Signature, SignatureScheme, SigningKey, TxHash};

/// The context of every account signature: `M = 0x00 || 29 || CONTEXT || hash`.
const CONTEXT: &[u8] = b"STARKNET/ACCOUNT-SIGNATURE/v0";

/// Bytes of a signature: R, 14 × 13 FORS nodes, 7 × 44 hypertree nodes, 16 bytes each.
const SIGNATURE_BYTES: usize = 7_856;

/// Lowercase hex of `bytes`.
fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of a hex string; an odd length or a non-hex digit is an error.
fn decode(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err(format!("odd hex length {}", hex.len()));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| format!("bad hex at {i}")))
        .collect()
}

/// Exactly `LEN` bytes from hex; `name` labels the error.
fn fixed<const LEN: usize>(hex: &str, name: &str) -> Result<[u8; LEN], String> {
    let bytes = decode(hex)?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{name}: {len} bytes, expected {LEN}"))
}

/// A 7,856-byte signature from hex.
fn signature_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = decode(hex)?;
    if bytes.len() != SIGNATURE_BYTES {
        return Err(format!(
            "signature: {} bytes, expected {SIGNATURE_BYTES}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// The secret key of a 48-byte seed, built as `SigningKey::slh_blake2s_128s` builds it:
/// SK.seed, SK.prf, PK.seed, then PK.root from `keygen_internal`.
fn secret_key(seed: &[u8; 48]) -> SecretKey {
    let mut key = SecretKey {
        sk_seed: [0; 16],
        sk_prf: [0; 16],
        pk_seed: [0; 16],
        pk_root: [0; 16],
    };
    key.sk_seed.copy_from_slice(&seed[..16]);
    key.sk_prf.copy_from_slice(&seed[16..32]);
    key.pk_seed.copy_from_slice(&seed[32..]);
    key.pk_root = keygen_internal::<Blake2sSlh>(&key.sk_seed, &key.pk_seed);
    key
}

/// The signed message `M` of a 32-byte hash.
fn message(hash: &[u8; 32]) -> Result<Vec<u8>, String> {
    pure_message(CONTEXT, hash).ok_or_else(|| "context over 255 bytes".to_string())
}

/// Signs `M` with `opt_rand`, and checks the signature before returning it.
fn sign_checked(key: &SecretKey, hash: &[u8; 32], opt_rand: &Node) -> Result<String, String> {
    let message = message(hash)?;
    let signature = sign_internal::<Blake2sSlh>(&message, key, opt_rand);
    if !verify_internal::<Blake2sSlh>(&message, &signature, &key.pk_seed, &key.pk_root) {
        return Err("the new signature does not verify".into());
    }
    Ok(encode(&signature))
}

/// An address from its 6 decimal fields: layer, tree, type, key pair, chain or height, hash or
/// index.
fn adrs(fields: &[&str]) -> Result<Adrs, String> {
    let word = |i: usize| {
        fields[i]
            .parse::<u32>()
            .map_err(|_| format!("address field {i}"))
    };
    Ok(Adrs {
        layer: word(0)?,
        tree: fields[1]
            .parse::<u64>()
            .map_err(|_| "address field 1".to_string())?,
        kind: word(2)?,
        keypair: word(3)?,
        chain_or_height: word(4)?,
        hash_or_index: word(5)?,
    })
}

fn bit(value: bool) -> String {
    if value { "1".into() } else { "0".into() }
}

/// Answers one request.
fn handle(line: &str) -> Result<String, String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["pk", seed] => {
            let key = secret_key(&fixed::<48>(seed, "seed")?);
            Ok(encode(&[key.pk_seed, key.pk_root].concat()))
        }
        ["sign", seed, hash] => {
            let key = secret_key(&fixed::<48>(seed, "seed")?);
            let opt_rand = key.pk_seed;
            sign_checked(&key, &fixed::<32>(hash, "hash")?, &opt_rand)
        }
        ["sign-randomized", seed, hash, opt_rand] => {
            let key = secret_key(&fixed::<48>(seed, "seed")?);
            sign_checked(
                &key,
                &fixed::<32>(hash, "hash")?,
                &fixed::<16>(opt_rand, "opt_rand")?,
            )
        }
        ["sign-foreign", seed, hash] => {
            let signing_key = SigningKey::slh_blake2s_128s(&fixed::<48>(seed, "seed")?);
            let authorization = signing_key
                .authorize_tx(&TxHash::from(fixed::<32>(hash, "hash")?))
                .map_err(|error| format!("{error:?}"))?;
            Ok(encode(authorization.signature().as_bytes()))
        }
        ["verify", pk, hash, signature] => {
            let pk = fixed::<32>(pk, "pk")?;
            let message = message(&fixed::<32>(hash, "hash")?)?;
            let signature = signature_bytes(signature)?;
            let pk_seed: Node = pk[..16].try_into().expect("16 bytes");
            let pk_root: Node = pk[16..].try_into().expect("16 bytes");
            Ok(bit(verify_internal::<Blake2sSlh>(
                &message, &signature, &pk_seed, &pk_root,
            )))
        }
        ["verify-foreign", pk, hash, signature] => {
            let scheme = SignatureScheme::SlhBlake2s128s;
            let pk = PublicKey::new(scheme, &fixed::<32>(pk, "pk")?)
                .map_err(|error| format!("{error:?}"))?;
            let signature = Signature::new(scheme, &signature_bytes(signature)?)
                .map_err(|error| format!("{error:?}"))?;
            let authorization =
                Authorization::new(pk, signature).map_err(|error| format!("{error:?}"))?;
            let tx_hash = TxHash::from(fixed::<32>(hash, "hash")?);
            Ok(bit(authorization.verify_tx_signature(&tx_hash).is_ok()))
        }
        ["f", pk_seed, a0, a1, a2, a3, a4, a5, value] => {
            let pk_seed = fixed::<16>(pk_seed, "pk_seed")?;
            let adrs = adrs(&[a0, a1, a2, a3, a4, a5])?;
            Ok(encode(&Blake2sSlh::f(
                &pk_seed,
                &adrs,
                &fixed::<16>(value, "value")?,
            )))
        }
        ["h", pk_seed, a0, a1, a2, a3, a4, a5, left, right] => {
            let pk_seed = fixed::<16>(pk_seed, "pk_seed")?;
            let adrs = adrs(&[a0, a1, a2, a3, a4, a5])?;
            let left = fixed::<16>(left, "left")?;
            Ok(encode(&Blake2sSlh::h(
                &pk_seed,
                &adrs,
                &left,
                &fixed::<16>(right, "right")?,
            )))
        }
        ["t", pk_seed, a0, a1, a2, a3, a4, a5, values] => {
            let pk_seed = fixed::<16>(pk_seed, "pk_seed")?;
            let adrs = adrs(&[a0, a1, a2, a3, a4, a5])?;
            let bytes = decode(values)?;
            if bytes.is_empty() || bytes.len() % 16 != 0 {
                return Err(format!(
                    "values: {} bytes, expected a multiple of 16",
                    bytes.len()
                ));
            }
            let nodes: Vec<Node> = bytes
                .chunks(16)
                .map(|chunk| chunk.try_into().expect("16 bytes"))
                .collect();
            Ok(encode(&Blake2sSlh::t(&pk_seed, &adrs, &nodes)))
        }
        ["hmsg", randomizer, pk_seed, pk_root, hash] => {
            let randomizer = fixed::<16>(randomizer, "R")?;
            let pk_seed = fixed::<16>(pk_seed, "pk_seed")?;
            let pk_root = fixed::<16>(pk_root, "pk_root")?;
            let message = message(&fixed::<32>(hash, "hash")?)?;
            Ok(encode(&Blake2sSlh::h_msg(
                &randomizer,
                &pk_seed,
                &pk_root,
                &message,
            )))
        }
        _ => Err(format!("unknown request or wrong field count: {line:?}")),
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin is readable");
        let answer = match handle(line.trim()) {
            Ok(body) => format!("ok {body}"),
            Err(message) => format!("err {message}"),
        };
        writeln!(stdout, "{answer}").expect("stdout is writable");
        stdout.flush().expect("stdout is writable");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Key A of the reference data: 0x0a × 16 ‖ 0x1a × 16 ‖ 0x2a × 16.
    fn seed_a() -> String {
        format!("{}{}{}", "0a".repeat(16), "1a".repeat(16), "2a".repeat(16))
    }

    /// 'BENCH_MSG' as 32 big-endian bytes.
    fn hash() -> String {
        format!("{:0>64}", "42454e43485f4d5347")
    }

    fn ask(line: String) -> String {
        handle(&line).unwrap()
    }

    #[test]
    fn context_is_29_bytes() {
        assert_eq!(CONTEXT.len(), 29);
    }

    #[test]
    fn pk_matches_the_ledger_signing_key() {
        let seed: [u8; 48] = decode(&seed_a()).unwrap().try_into().unwrap();
        let expected = encode(SigningKey::slh_blake2s_128s(&seed).public_key().as_bytes());
        assert_eq!(ask(format!("pk {}", seed_a())), expected);
    }

    #[test]
    fn sign_verifies_and_is_deterministic() {
        let pk = ask(format!("pk {}", seed_a()));
        let signature = ask(format!("sign {} {}", seed_a(), hash()));
        assert_eq!(signature.len(), 2 * 7856);
        assert_eq!(ask(format!("sign {} {}", seed_a(), hash())), signature);
        assert_eq!(ask(format!("verify {pk} {} {signature}", hash())), "1");
        let randomized = ask(format!(
            "sign-randomized {} {} {}",
            seed_a(),
            hash(),
            "5a".repeat(16)
        ));
        assert_ne!(randomized, signature);
        assert_eq!(ask(format!("verify {pk} {} {randomized}", hash())), "1");
    }

    #[test]
    fn foreign_signature_needs_the_foreign_context() {
        let pk = ask(format!("pk {}", seed_a()));
        let foreign = ask(format!("sign-foreign {} {}", seed_a(), hash()));
        assert_eq!(
            ask(format!("verify-foreign {pk} {} {foreign}", hash())),
            "1"
        );
        assert_eq!(ask(format!("verify {pk} {} {foreign}", hash())), "0");
    }

    #[test]
    fn changed_signature_fails() {
        let pk = ask(format!("pk {}", seed_a()));
        let mut signature = ask(format!("sign {} {}", seed_a(), hash())).into_bytes();
        let last = signature.len() - 1;
        signature[last] = if signature[last] == b'0' { b'1' } else { b'0' };
        let signature = String::from_utf8(signature).unwrap();
        assert_eq!(ask(format!("verify {pk} {} {signature}", hash())), "0");
    }

    #[test]
    fn bad_requests_are_errors() {
        assert!(handle("").is_err());
        assert!(handle("unknown 00").is_err());
        assert!(handle(&format!("sign 00 {}", hash())).is_err());
        assert!(handle(&format!("verify 00 {} 00", hash())).is_err());
    }
}
