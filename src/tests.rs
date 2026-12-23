use crate::*;
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hmac::{Hmac, Mac};
use secp256k1::{SecretKey, XOnlyPublicKey, SECP256K1};
use sha2::Sha256;

// We use the test vectors from Paul Miller's javascript so we don't accidently
// mistype anything
const JSON_VECTORS: &str = include_str!("nip44.vectors.json");

#[test]
fn test_valid_get_conversation_key() {
    let json: serde_json::Value = serde_json::from_str(JSON_VECTORS).unwrap();

    // v2.valid.get_conversation_key[]
    for vectorobj in json
        .as_object()
        .unwrap()
        .get("v2")
        .unwrap()
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_object()
        .unwrap()
        .get("get_conversation_key")
        .unwrap()
        .as_array()
        .unwrap()
    {
        let vector = vectorobj.as_object().unwrap();

        let sec1 = {
            let sec1hex = vector.get("sec1").unwrap().as_str().unwrap();
            let sec1bytes = hex::decode(sec1hex).unwrap();
            SecretKey::from_byte_array(sec1bytes.try_into().unwrap()).unwrap()
        };
        let pub2 = {
            let pub2hex = vector.get("pub2").unwrap().as_str().unwrap();
            let pub2bytes = hex::decode(pub2hex).unwrap();
            XOnlyPublicKey::from_byte_array(pub2bytes.try_into().unwrap()).unwrap()
        };
        let conversation_key: [u8; 32] = {
            let ckeyhex = vector.get("conversation_key").unwrap().as_str().unwrap();
            hex::decode(ckeyhex).unwrap().try_into().unwrap()
        };
        let note = vector.get("note").unwrap().as_str().unwrap();

        let computed_conversation_key = get_conversation_key(sec1, pub2);

        assert_eq!(
            conversation_key, computed_conversation_key,
            "Conversation key failure on {}",
            note
        );
    }
}

#[test]
fn test_valid_calc_padded_len() {
    let json: serde_json::Value = serde_json::from_str(JSON_VECTORS).unwrap();

    for elem in json
        .as_object()
        .unwrap()
        .get("v2")
        .unwrap()
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_object()
        .unwrap()
        .get("calc_padded_len")
        .unwrap()
        .as_array()
        .unwrap()
    {
        let len = elem[0].as_number().unwrap().as_u64().unwrap() as usize;
        let pad = elem[1].as_number().unwrap().as_u64().unwrap() as usize;
        assert_eq!(calc_padding(len), pad);
    }
}

#[test]
fn test_valid_encrypt_decrypt() {
    let json: serde_json::Value = serde_json::from_str(JSON_VECTORS).unwrap();

    for (i, vectorobj) in json
        .as_object()
        .unwrap()
        .get("v2")
        .unwrap()
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_object()
        .unwrap()
        .get("encrypt_decrypt")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let vector = vectorobj.as_object().unwrap();

        let sec1 = {
            let sec1hex = vector.get("sec1").unwrap().as_str().unwrap();
            let sec1bytes = hex::decode(sec1hex).unwrap();
            SecretKey::from_byte_array(sec1bytes.try_into().unwrap()).unwrap()
        };
        let sec2 = {
            let sec2hex = vector.get("sec2").unwrap().as_str().unwrap();
            let sec2bytes = hex::decode(sec2hex).unwrap();
            SecretKey::from_byte_array(sec2bytes.try_into().unwrap()).unwrap()
        };
        let conversation_key: [u8; 32] = {
            let ckeyhex = vector.get("conversation_key").unwrap().as_str().unwrap();
            hex::decode(ckeyhex).unwrap().try_into().unwrap()
        };
        let nonce: [u8; 32] = {
            let noncehex = vector.get("nonce").unwrap().as_str().unwrap();
            hex::decode(noncehex).unwrap().try_into().unwrap()
        };
        let plaintext = vector.get("plaintext").unwrap().as_str().unwrap();
        let ciphertext = vector.get("ciphertext").unwrap().as_str().unwrap();

        // Test conversation key
        let computed_conversation_key =
            get_conversation_key(sec1, sec2.x_only_public_key(SECP256K1).0);
        assert_eq!(
            computed_conversation_key, conversation_key,
            "Conversation key failure on ValidSec #{}",
            i
        );

        // Test encryption with an overridden nonce
        let computed_ciphertext =
            encrypt_inner(&conversation_key, plaintext, Some(&nonce)).unwrap();
        assert_eq!(
            computed_ciphertext, ciphertext,
            "Encryption does not match on ValidSec #{}",
            i
        );

        // Test decryption
        let computed_plaintext = decrypt(&conversation_key, ciphertext).unwrap();
        assert_eq!(
            computed_plaintext, plaintext,
            "Decryption does not match on ValidSec #{}",
            i
        );
    }
}

//TBD?
//#[test]
//fn test_valid_encrypt_decrypt_long_msg() {
//}

//TBD?
//#[test]
//fn test_invalid_encrypt_msg_lengths() {
//}

//TBD?
//#[test]
//fn test_invalid_decrypt_msg_lengths() {
//}

#[test]
fn test_invalid_get_conversation_key() {
    let json: serde_json::Value = serde_json::from_str(JSON_VECTORS).unwrap();

    for vectorobj in json
        .as_object()
        .unwrap()
        .get("v2")
        .unwrap()
        .as_object()
        .unwrap()
        .get("invalid")
        .unwrap()
        .as_object()
        .unwrap()
        .get("get_conversation_key")
        .unwrap()
        .as_array()
        .unwrap()
    {
        let vector = vectorobj.as_object().unwrap();

        let sec1result = {
            let sec1hex = vector.get("sec1").unwrap().as_str().unwrap();
            let sec1bytes = hex::decode(sec1hex).unwrap();
            SecretKey::from_byte_array(sec1bytes.try_into().unwrap())
        };
        let pub2result = {
            let pub2hex = vector.get("pub2").unwrap().as_str().unwrap();
            let pub2bytes = hex::decode(pub2hex).unwrap();
            XOnlyPublicKey::from_byte_array(pub2bytes.try_into().unwrap())
        };
        let note = vector.get("note").unwrap().as_str().unwrap();

        assert!(
            sec1result.is_err() || pub2result.is_err(),
            "One of the keys should have failed: {}",
            note
        );
    }
}

#[test]
fn test_invalid_decrypt() {
    let json: serde_json::Value = serde_json::from_str(JSON_VECTORS).unwrap();

    let known_errors = [
        Error::UnsupportedFutureVersion,
        Error::UnknownVersion,
        Error::Base64Decode(base64::DecodeError::InvalidByte(2, 209)),
        Error::InvalidMac,
        Error::InvalidMac,
        Error::InvalidPadding,
        Error::InvalidPadding,
        Error::InvalidPadding,
        Error::InvalidPadding,
    ];

    for (i, vectorobj) in json
        .as_object()
        .unwrap()
        .get("v2")
        .unwrap()
        .as_object()
        .unwrap()
        .get("invalid")
        .unwrap()
        .as_object()
        .unwrap()
        .get("decrypt")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let vector = vectorobj.as_object().unwrap();
        let conversation_key: [u8; 32] = {
            let ckeyhex = vector.get("conversation_key").unwrap().as_str().unwrap();
            hex::decode(ckeyhex).unwrap().try_into().unwrap()
        };
        //let nonce: [u8; 32] = {
        //    let noncehex = vector.get("nonce").unwrap().as_str().unwrap();
        //    hex::decode(noncehex).unwrap().try_into().unwrap()
        //};
        // let plaintext = vector.get("plaintext").unwrap().as_str().unwrap();
        let ciphertext = vector.get("ciphertext").unwrap().as_str().unwrap();
        let note = vector.get("note").unwrap().as_str().unwrap();

        let result = decrypt(&conversation_key, ciphertext);
        assert!(result.is_err(), "Should not have decrypted: {}", note);

        let err = result.unwrap_err();
        assert_eq!(
            err, known_errors[i],
            "Unexpected error in invalid decrypt #{}",
            i
        );
    }
}

// Build a payload with a *valid* MAC over an arbitrary (possibly malformed)
// ciphertext buffer, as a hostile peer who knows the conversation key could.
fn forge_payload(conversation_key: &[u8; 32], nonce: &[u8; 32], buffer: &[u8]) -> String {
    let keys = get_message_keys(conversation_key, nonce).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&keys.auth()).unwrap();
    mac.update(nonce);
    mac.update(buffer);
    let mac_bytes = mac.finalize().into_bytes();
    let mut pre_base64: Vec<u8> = vec![2];
    pre_base64.extend_from_slice(nonce);
    pre_base64.extend_from_slice(buffer);
    pre_base64.extend_from_slice(&mac_bytes);
    base64::engine::general_purpose::STANDARD.encode(&pre_base64)
}

#[test]
fn test_decrypt_empty_ciphertext_errors() {
    let conversation_key = [1u8; 32];
    assert!(decrypt(&conversation_key, "").is_err());
}

#[test]
fn test_decrypt_truncated_ciphertext_errors() {
    let conversation_key = [1u8; 32];
    for declen in [1usize, 2, 32, 33, 34, 40, 64, 65, 66, 98] {
        let mut bytes = vec![2u8];
        bytes.resize(declen, 0);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert!(
            decrypt(&conversation_key, &b64).is_err(),
            "payload with decoded length {} should error, not panic",
            declen
        );
    }
}

#[test]
fn test_decrypt_forged_short_buffer_errors() {
    let conversation_key = [1u8; 32];
    let nonce = [2u8; 32];
    for buflen in [0usize, 1] {
        let payload = forge_payload(&conversation_key, &nonce, &vec![0u8; buflen]);
        assert!(
            decrypt(&conversation_key, &payload).is_err(),
            "valid-MAC payload with {}-byte buffer should error, not panic",
            buflen
        );
    }
}

#[test]
fn test_decrypt_forged_extended_length_marker_errors() {
    // A buffer that decrypts to leading 0x0000 selects the extended (u32)
    // length encoding, whose length field needs 6 bytes of buffer.
    let conversation_key = [1u8; 32];
    let nonce = [2u8; 32];
    let keys = get_message_keys(&conversation_key, &nonce).unwrap();
    for buflen in [2usize, 5] {
        let mut buffer = vec![0u8; buflen];
        let mut cipher = ChaCha20::new(&keys.encryption().into(), &keys.nonce().into());
        cipher.apply_keystream(&mut buffer);
        let payload = forge_payload(&conversation_key, &nonce, &buffer);
        assert!(
            decrypt(&conversation_key, &payload).is_err(),
            "valid-MAC payload with {}-byte buffer should error, not panic",
            buflen
        );
    }
}

// Run this with `cargo test --release --  --ignored --no-capture`
#[ignore]
#[test]
fn bench_encryption_inner() {
    const SEC1HEX: &str = "dc4b57c5fe856584b01aab34dad7454b0f715bdfab091bf0dbbe12f65c778838";
    const SEC2HEX: &str = "3072ab28ed7d5c2e4f5efbdcde5fb11455ab7f976225d1779a1751eb6400411a";

    let sec1bytes = hex::decode(SEC1HEX).unwrap();
    let sec1 = SecretKey::from_byte_array(sec1bytes.try_into().unwrap()).unwrap();

    let sec2bytes = hex::decode(SEC2HEX).unwrap();
    let sec2 = SecretKey::from_byte_array(sec2bytes.try_into().unwrap()).unwrap();

    let (pub2, _) = sec2.x_only_public_key(SECP256K1);

    let shared = get_conversation_key(sec1, pub2);

    // Bench a maximum length message
    let message: Vec<u8> = std::iter::repeat_n(0, 65536 - 128).collect();
    let message = unsafe { String::from_utf8_unchecked(message) };
    let start = std::time::Instant::now();
    let rounds = 32768;
    for _ in 0..rounds {
        std::hint::black_box({
            let encrypted = encrypt(&shared, &message).unwrap();
            decrypt(&shared, &encrypted).unwrap()
        });
    }
    let elapsed = start.elapsed();
    let total_nanos = elapsed.as_nanos();
    let nanos_per_roundtrip = total_nanos / rounds as u128;
    let nanosx10_per_roundtrip_per_char_long = 10 * nanos_per_roundtrip / message.len() as u128;

    // Bench a minimal length message
    let message = "a";
    let start = std::time::Instant::now();
    let rounds = 32768;
    for _ in 0..rounds {
        std::hint::black_box({
            let encrypted = encrypt(&shared, message).unwrap();
            decrypt(&shared, &encrypted).unwrap()
        });
    }
    let elapsed = start.elapsed();
    let total_nanos = elapsed.as_nanos();
    let nanos_per_roundtrip = total_nanos / rounds as u128;
    let nanosx10_per_roundtrip_per_char_short = 10 * nanos_per_roundtrip / message.len() as u128;

    // This is approximate math, assuming overhead is negligable on the long message, which
    // is approximately true.
    let percharx10 = nanosx10_per_roundtrip_per_char_long;
    let overheadx10 = nanosx10_per_roundtrip_per_char_short - percharx10;

    println!(
        "{}.{}ns plus {}.{}ns per character (encrypt and decrypt)",
        overheadx10 / 10,
        overheadx10 % 10,
        percharx10 / 10,
        percharx10 % 10
    );
}

// Encrypt an arbitrary, already padded buffer and give it a *valid* MAC.
fn forge_padded(conversation_key: &[u8; 32], nonce: &[u8; 32], mut padded: Vec<u8>) -> String {
    let keys = get_message_keys(conversation_key, nonce).unwrap();
    let mut cipher = ChaCha20::new(&keys.encryption().into(), &keys.nonce().into());
    cipher.apply_keystream(&mut padded);
    forge_payload(conversation_key, nonce, &padded)
}

// The extended length is an attacker controlled u32. Adding the 6 byte prefix
// to it overflows a 32-bit usize, which used to slip past the bounds check and
// panic. This can only fail on 32-bit targets, so CI also runs the tests on
// i686.
#[test]
fn test_decrypt_forged_huge_extended_length_errors() {
    for claimed in [u32::MAX, u32::MAX - 5, u32::MAX - 6, 1 << 31, 65536] {
        let mut padded = vec![0u8; 38];
        padded[2..6].copy_from_slice(&claimed.to_be_bytes());
        let payload = forge_padded(&[1; 32], &[2; 32], padded);
        assert_eq!(
            decrypt(&[1; 32], &payload),
            Err(Error::InvalidPadding),
            "claimed length {}",
            claimed
        );
    }
}

// NIP-44 only allows the extended prefix for lengths of 65536 and up, so that
// a plaintext has exactly one valid length encoding.
#[test]
fn test_decrypt_non_canonical_extended_length_errors() {
    for len in [0usize, 1, 5, 65535] {
        let mut padded = vec![0u8; 2];
        padded.extend_from_slice(&(len as u32).to_be_bytes());
        padded.extend(std::iter::repeat_n(b'a', len));
        padded.resize(6 + calc_padding(len), 0);
        let payload = forge_padded(&[1; 32], &[2; 32], padded);
        assert_eq!(
            decrypt(&[1; 32], &payload),
            Err(Error::InvalidPadding),
            "extended prefix with length {}",
            len
        );
    }
}

#[test]
fn test_roundtrip_around_extended_length_threshold() {
    for len in [65535usize, 65536, 65537] {
        let message = "a".repeat(len);
        let payload = encrypt(&[1; 32], &message).unwrap();
        assert_eq!(decrypt(&[1; 32], &payload).unwrap(), message);
    }
}

// Errors get logged, so they must not carry the decrypted message.
#[test]
fn test_decrypt_invalid_utf8_error_hides_plaintext() {
    let mut padded = vec![0, 8];
    padded.extend_from_slice(b"secret!\xff");
    padded.resize(34, 0);
    let err = decrypt(&[1; 32], &forge_padded(&[1; 32], &[2; 32], padded)).unwrap_err();
    assert!(matches!(err, Error::Utf8Decode(_)));
    // "secret" as Debug prints a byte slice
    let debug = format!("{:?}", err);
    assert!(!debug.contains("115, 101, 99"), "leaked: {}", debug);
}
