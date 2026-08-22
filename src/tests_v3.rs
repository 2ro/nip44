use crate::v3::{calc_padded_len_v3, encrypt_v3_inner, get_message_keys_v3, parse_v3};
use crate::*;
use base64::Engine;
use hmac::{Hmac, Mac};
use secp256k1::{SecretKey, XOnlyPublicKey, SECP256K1};
use sha2::{Digest, Sha256};

// These are the official NIP-44 v3 test vectors, copied from the
// specification repository (test-vectors.json).
const JSON_VECTORS_V3: &str = include_str!("nip44v3.vectors.json");

fn vectors(class: &str) -> Vec<serde_json::Value> {
    let json: serde_json::Value = serde_json::from_str(JSON_VECTORS_V3).unwrap();
    json.as_object()
        .unwrap()
        .get(class)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn hex_field(vector: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(vector.get(field).unwrap().as_str().unwrap()).unwrap()
}

fn str_field<'a>(vector: &'a serde_json::Value, field: &str) -> &'a str {
    vector.get(field).unwrap().as_str().unwrap()
}

fn u64_field(vector: &serde_json::Value, field: &str) -> u64 {
    vector.get(field).unwrap().as_u64().unwrap()
}

fn secret_key_field(vector: &serde_json::Value, field: &str) -> SecretKey {
    SecretKey::from_byte_array(hex_field(vector, field).try_into().unwrap()).unwrap()
}

// Derive the v3 conversation key from the perspective of both parties,
// verify they agree, and return them.
fn conversation_keys(vector: &serde_json::Value) -> [[u8; 32]; 2] {
    let sec1 = secret_key_field(vector, "secret1");
    let sec2 = secret_key_field(vector, "secret2");
    let key1 = get_conversation_key_v3(sec1, sec2.x_only_public_key(SECP256K1).0);
    let key2 = get_conversation_key_v3(sec2, sec1.x_only_public_key(SECP256K1).0);
    assert_eq!(
        key1, key2,
        "Both parties must derive the same conversation key"
    );
    [key1, key2]
}

// Verify the parsed payload components and the derived message keys against
// the vector fields shared by encrypt_decrypt and decrypt_only.
fn check_parsing_and_keys(i: usize, vector: &serde_json::Value, conversation_key: &[u8; 32]) {
    let nonce: [u8; 32] = hex_field(vector, "nonce").try_into().unwrap();
    let kind = u64_field(vector, "kind") as u32;
    let scope = hex_field(vector, "scope_hex");
    let ciphertext = str_field(vector, "ciphertext");

    // Check that the parser finds the correct nonce, kind and scope
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(ciphertext)
        .unwrap();
    let parsed = parse_v3(&decoded).unwrap();
    assert_eq!(parsed.nonce, nonce, "Nonce parse failure on #{}", i);
    assert_eq!(parsed.kind, kind, "Kind parse failure on #{}", i);
    assert_eq!(parsed.scope, scope, "Scope parse failure on #{}", i);

    // Check key derivation
    let keys = get_message_keys_v3(conversation_key, &nonce).unwrap();
    assert_eq!(
        keys.prk.to_vec(),
        hex_field(vector, "prk"),
        "PRK failure on #{}",
        i
    );
    assert_eq!(
        keys.encryption.to_vec(),
        hex_field(vector, "encryption_key"),
        "Encryption key failure on #{}",
        i
    );
    assert_eq!(
        keys.mac.to_vec(),
        hex_field(vector, "mac_key"),
        "MAC key failure on #{}",
        i
    );
}

#[test]
fn test_v3_encrypt_decrypt() {
    for (i, vector) in vectors("encrypt_decrypt").iter().enumerate() {
        let nonce: [u8; 32] = hex_field(vector, "nonce").try_into().unwrap();
        let kind = u64_field(vector, "kind") as u32;
        let scope = hex_field(vector, "scope_hex");
        let plaintext = hex_field(vector, "plaintext_hex");
        let ciphertext = str_field(vector, "ciphertext");

        for conversation_key in conversation_keys(vector) {
            check_parsing_and_keys(i, vector, &conversation_key);

            // Test decryption
            let computed_plaintext =
                decrypt_v3(&conversation_key, ciphertext, kind, &scope).unwrap();
            assert_eq!(
                computed_plaintext, plaintext,
                "Decryption does not match on #{}",
                i
            );

            // Test decryption without context verification
            let (computed_plaintext, computed_kind, computed_scope) =
                decrypt_v3_unverified_context(&conversation_key, ciphertext).unwrap();
            assert_eq!(computed_plaintext, plaintext);
            assert_eq!(computed_kind, kind);
            assert_eq!(computed_scope, scope);

            // Test encryption with an overridden nonce
            let computed_ciphertext =
                encrypt_v3_inner(&conversation_key, &plaintext, kind, &scope, Some(&nonce))
                    .unwrap();
            assert_eq!(
                computed_ciphertext, ciphertext,
                "Encryption does not match on #{}",
                i
            );
        }
    }
}

#[test]
fn test_v3_decrypt_only() {
    for (i, vector) in vectors("decrypt_only").iter().enumerate() {
        let kind = u64_field(vector, "kind") as u32;
        let scope = hex_field(vector, "scope_hex");
        let plaintext = hex_field(vector, "plaintext_hex");
        let ciphertext = str_field(vector, "ciphertext");
        let note = str_field(vector, "note");

        for conversation_key in conversation_keys(vector) {
            check_parsing_and_keys(i, vector, &conversation_key);

            let computed_plaintext =
                decrypt_v3(&conversation_key, ciphertext, kind, &scope).unwrap();
            assert_eq!(
                computed_plaintext, plaintext,
                "Decryption does not match on #{}: {}",
                i, note
            );
        }
    }
}

#[test]
fn test_v3_long_encrypt_decrypt() {
    for (i, vector) in vectors("long_encrypt_decrypt").iter().enumerate() {
        let nonce: [u8; 32] = hex_field(vector, "nonce").try_into().unwrap();
        let kind = u64_field(vector, "kind") as u32;
        let scope = hex_field(vector, "scope_hex");
        let pattern = hex_field(vector, "pattern_hex");
        let repeat = u64_field(vector, "repeat") as usize;
        let ciphertext_sha256 = hex_field(vector, "ciphertext_sha256");

        let plaintext = pattern.repeat(repeat);

        for conversation_key in conversation_keys(vector) {
            // Encrypt and check the hash of the ciphertext
            let computed_ciphertext =
                encrypt_v3_inner(&conversation_key, &plaintext, kind, &scope, Some(&nonce))
                    .unwrap();
            let hash = Sha256::digest(computed_ciphertext.as_bytes());
            assert_eq!(
                hash.as_slice(),
                ciphertext_sha256,
                "Ciphertext hash does not match on #{}",
                i
            );

            // Decrypt what we encrypted
            let computed_plaintext =
                decrypt_v3(&conversation_key, &computed_ciphertext, kind, &scope).unwrap();
            assert_eq!(
                computed_plaintext, plaintext,
                "Decryption does not match on #{}",
                i
            );
        }
    }
}

#[test]
fn test_v3_padded_length() {
    let mut count = 0;
    for elem in vectors("padded_length") {
        let len = elem[0].as_u64().unwrap() as usize;
        let padded = elem[1].as_u64().unwrap() as usize;
        assert_eq!(
            calc_padded_len_v3(len),
            padded,
            "Padded length failure for len {}",
            len
        );
        count += 1;
    }
    assert_eq!(count, 176);
}

#[test]
fn test_v3_invalid_decryption() {
    for (i, vector) in vectors("invalid_decryption").iter().enumerate() {
        let secret = secret_key_field(vector, "secret");
        let public =
            XOnlyPublicKey::from_byte_array(hex_field(vector, "public").try_into().unwrap())
                .unwrap();
        let kind = u64_field(vector, "kind") as u32;
        let scope = hex_field(vector, "scope_hex");
        let ciphertext = str_field(vector, "ciphertext");
        let why = str_field(vector, "why");

        let conversation_key = get_conversation_key_v3(secret, public);
        let result = decrypt_v3(&conversation_key, ciphertext, kind, &scope);
        assert!(result.is_err(), "Should not have decrypted #{}: {}", i, why);

        let err = result.unwrap_err();
        let matches = match why {
            "invalid MAC" => err == Error::InvalidMac,
            "invalid padding" => err == Error::InvalidPadding,
            "unsupported future version" => err == Error::UnsupportedFutureVersion,
            "unsupported version 0" | "unsupported version 2" | "unsupported version 4" => {
                err == Error::UnknownVersion
            }
            "empty payload" | "payload only has 1 byte" => err == Error::PayloadTooShort,
            "scope length out-of-bounds" => err == Error::ScopeLengthOutOfBounds,
            "ciphertext too short" => err == Error::CiphertextTooShort,
            "invalid base64 (trailing)" | "invalid base64 (middle)" => {
                matches!(err, Error::Base64Decode(_))
            }
            "context mismatch (kind)" => err == Error::KindMismatch,
            "context mismatch (scope)" => err == Error::ScopeMismatch,
            "invalid scope (not valid utf8)" => err == Error::ScopeInvalidUtf8,
            other => panic!("Unhandled why in invalid decrypt #{}: {}", i, other),
        };
        assert!(
            matches,
            "Unexpected error in invalid decrypt #{} ({}): {:?}",
            i, why, err
        );
    }
}

const TEST_CONVERSATION_KEY: [u8; 32] = [7; 32];
const TEST_NONCE: [u8; 32] = [9; 32];

// Manually assemble a v3 payload from an already-padded buffer, with a valid
// MAC, so that we can test padding validation.
fn assemble_v3_payload(
    conversation_key: &[u8; 32],
    nonce: &[u8; 32],
    kind: u32,
    scope: &[u8],
    mut padded_plaintext: Vec<u8>,
) -> String {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20;

    let keys = get_message_keys_v3(conversation_key, nonce).unwrap();
    let mut cipher = ChaCha20::new(&keys.encryption.into(), &[0u8; 12].into());
    cipher.apply_keystream(&mut padded_plaintext);
    let mut mac = Hmac::<Sha256>::new_from_slice(&keys.mac).unwrap();
    mac.update(nonce);
    mac.update(&kind.to_be_bytes());
    mac.update(&(scope.len() as u32).to_be_bytes());
    mac.update(scope);
    mac.update(&padded_plaintext);
    let mac_bytes = mac.finalize().into_bytes();

    let mut pre_base64: Vec<u8> = vec![3];
    pre_base64.extend_from_slice(nonce);
    pre_base64.extend_from_slice(&mac_bytes);
    pre_base64.extend_from_slice(&kind.to_be_bytes());
    pre_base64.extend_from_slice(&(scope.len() as u32).to_be_bytes());
    pre_base64.extend_from_slice(scope);
    pre_base64.extend_from_slice(&padded_plaintext);
    base64::engine::general_purpose::STANDARD.encode(&pre_base64)
}

// Invalid MACs and invalid padding must produce errors, not panics, and the
// checks must run in constant time (both use constant_time_eq).
#[test]
fn test_v3_invalid_mac_and_padding_return_errors() {
    // Tamper with each byte of the MAC of a valid payload
    let payload = encrypt_v3(&TEST_CONVERSATION_KEY, b"pay 5 grin to goblin", 13, b"").unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&payload)
        .unwrap();
    for i in 33..65 {
        let mut tampered = decoded.clone();
        tampered[i] ^= 0x01;
        let tampered_payload = base64::engine::general_purpose::STANDARD.encode(&tampered);
        assert_eq!(
            decrypt_v3(&TEST_CONVERSATION_KEY, &tampered_payload, 13, b""),
            Err(Error::InvalidMac),
            "Tampered MAC byte {} must yield InvalidMac",
            i
        );
    }

    // Valid MAC over a message with a nonzero padding byte
    let mut padded: Vec<u8> = vec![0; 32];
    padded[0..4].copy_from_slice(&5u32.to_be_bytes());
    padded[4..9].copy_from_slice(b"hello");
    padded[31] = 1; // nonzero padding
    let payload = assemble_v3_payload(&TEST_CONVERSATION_KEY, &TEST_NONCE, 1, b"", padded);
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b""),
        Err(Error::InvalidPadding)
    );

    // Valid MAC over a message whose length prefix exceeds the message
    let mut padded: Vec<u8> = vec![0; 32];
    padded[0..4].copy_from_slice(&29u32.to_be_bytes()); // 29 + 4 > 32
    let payload = assemble_v3_payload(&TEST_CONVERSATION_KEY, &TEST_NONCE, 1, b"", padded);
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b""),
        Err(Error::InvalidPadding)
    );

    // Valid MAC over a message whose length prefix is the maximum u32
    let mut padded: Vec<u8> = vec![0; 32];
    padded[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
    let payload = assemble_v3_payload(&TEST_CONVERSATION_KEY, &TEST_NONCE, 1, b"", padded);
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b""),
        Err(Error::InvalidPadding)
    );
}

#[test]
fn test_v3_context_and_input_validation() {
    let payload = encrypt_v3(&TEST_CONVERSATION_KEY, b"data", 1059, b"scope").unwrap();

    // Correct context decrypts
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1059, b"scope").unwrap(),
        b"data"
    );

    // Wrong context is rejected, kind checked before scope
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 13, b"scope"),
        Err(Error::KindMismatch)
    );
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 13, b"other"),
        Err(Error::KindMismatch)
    );
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1059, b"other"),
        Err(Error::ScopeMismatch)
    );

    // Non-UTF8 scopes are rejected on both encrypt and decrypt
    assert_eq!(
        encrypt_v3(&TEST_CONVERSATION_KEY, b"data", 1, b"\xff"),
        Err(Error::ScopeInvalidUtf8)
    );
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1059, b"\xff"),
        Err(Error::ScopeInvalidUtf8)
    );
}

#[test]
fn test_v3_roundtrip_edge_cases() {
    // Binary (non-UTF8) plaintext
    let plaintext: Vec<u8> = vec![0xff, 0x00, 0xfe, 0x80, 0x01];
    let payload = encrypt_v3(&TEST_CONVERSATION_KEY, &plaintext, 1, b"").unwrap();
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b"").unwrap(),
        plaintext
    );

    // Empty plaintext
    let payload = encrypt_v3(&TEST_CONVERSATION_KEY, b"", 1, b"").unwrap();
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b"").unwrap(),
        b""
    );

    // Kinds above 65535 must be supported
    let payload = encrypt_v3(&TEST_CONVERSATION_KEY, b"big kind", u32::MAX, b"").unwrap();
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, u32::MAX, b"").unwrap(),
        b"big kind"
    );
    let (_, kind, _) = decrypt_v3_unverified_context(&TEST_CONVERSATION_KEY, &payload).unwrap();
    assert_eq!(kind, u32::MAX);
}

#[test]
fn test_payload_version_dispatch() {
    // v2
    let conversation_key: [u8; 32] = [1; 32];
    let v2_payload = encrypt(&conversation_key, "hello").unwrap();
    assert_eq!(payload_version(&v2_payload), Ok(2));
    assert_eq!(decrypt(&conversation_key, &v2_payload).unwrap(), "hello");

    // v3
    let v3_payload = encrypt_v3(&TEST_CONVERSATION_KEY, b"hello", 1, b"").unwrap();
    assert_eq!(payload_version(&v3_payload), Ok(3));

    // Non-base64 encodings are an unknown future version
    assert_eq!(
        payload_version("#extension"),
        Err(Error::UnsupportedFutureVersion)
    );

    // Empty and unknown-version payloads
    assert_eq!(payload_version(""), Err(Error::PayloadTooShort));
    let unknown = base64::engine::general_purpose::STANDARD.encode([1u8; 77]);
    assert_eq!(payload_version(&unknown), Err(Error::UnknownVersion));
}

// A truncated or otherwise malformed payload must always produce an error,
// never a panic. This mirrors the v2 regression tests in tests.rs, with the
// minimum derived from the v3 wire format rather than v2's 99 bytes:
// version(1) + nonce(32) + mac(32) + kind(4) + scope_len(4) + ciphertext(4).
#[test]
fn test_v3_decrypt_truncated_payload_errors() {
    // The empty string cannot be sliced at all
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, "", 1, b""),
        Err(Error::PayloadTooShort)
    );
    assert_eq!(
        decrypt_v3_unverified_context(&TEST_CONVERSATION_KEY, ""),
        Err(Error::PayloadTooShort)
    );

    // Every decoded length from 1 byte to well past the 77 byte minimum
    for declen in 1..=120usize {
        let mut bytes = vec![0u8; declen];
        bytes[0] = 3;
        let payload = base64::engine::general_purpose::STANDARD.encode(&bytes);

        let result = decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 0, b"");
        assert!(
            result.is_err(),
            "payload with decoded length {} should error, not panic",
            declen
        );
        if declen < 77 {
            assert_eq!(
                result,
                Err(Error::PayloadTooShort),
                "payload with decoded length {} is below the v3 minimum",
                declen
            );
        }
        assert!(
            decrypt_v3_unverified_context(&TEST_CONVERSATION_KEY, &payload).is_err(),
            "unverified decrypt of decoded length {} should error, not panic",
            declen
        );
    }

    // Truncating a real payload at every prefix length must error too. The
    // decoded bytes are cut and re-encoded, so that base64 decoding always
    // succeeds and the parser itself is what is being exercised.
    let payload = encrypt_v3(&TEST_CONVERSATION_KEY, b"pay 5 grin to goblin", 13, b"scope").unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&payload)
        .unwrap();
    for cut in 0..decoded.len() {
        let truncated = base64::engine::general_purpose::STANDARD.encode(&decoded[..cut]);
        assert!(
            decrypt_v3(&TEST_CONVERSATION_KEY, &truncated, 13, b"scope").is_err(),
            "payload truncated to {} bytes should error, not panic",
            cut
        );
    }
    // The untruncated payload still decrypts, so the sweep above is not
    // passing for some unrelated reason.
    assert_eq!(
        decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 13, b"scope").unwrap(),
        b"pay 5 grin to goblin"
    );
}

// A hostile peer who holds the conversation key can forge a payload with a
// valid MAC over an undersized ciphertext buffer, which is the v3 analogue of
// the forged valid-MAC payloads in the v2 regression tests. Nothing here may
// panic while reading the 4 byte length prefix or slicing the padding.
#[test]
fn test_v3_forged_valid_mac_short_ciphertext() {
    // Under 4 bytes there is no room for the length prefix at all. With an
    // empty scope such a payload is also under the 77 byte minimum, so the
    // length check catches it before the MAC is even considered.
    for buflen in 0..4usize {
        let payload = assemble_v3_payload(
            &TEST_CONVERSATION_KEY,
            &TEST_NONCE,
            1,
            b"",
            vec![0u8; buflen],
        );
        assert_eq!(
            decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b""),
            Err(Error::PayloadTooShort),
            "valid-MAC payload with a {} byte buffer must be rejected",
            buflen
        );
    }

    // A 4 byte scope pads the same payloads back over the 77 byte minimum, so
    // the undersized ciphertext is what has to reject them, again before the
    // MAC is considered.
    for buflen in 0..4usize {
        let payload = assemble_v3_payload(
            &TEST_CONVERSATION_KEY,
            &TEST_NONCE,
            1,
            b"pad4",
            vec![0u8; buflen],
        );
        assert_eq!(
            decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b"pad4"),
            Err(Error::CiphertextTooShort),
            "valid-MAC payload with a {} byte buffer must be rejected",
            buflen
        );
    }

    // From 4 bytes up the buffer is parsed. These buffers are all shorter than
    // anything encrypt_v3 produces, whose padding floor is 32 bytes, so this
    // also records that decrypt_v3 is deliberately lenient about the padded
    // length and only rejects a length prefix that overruns the buffer.
    for buflen in 4..8usize {
        let mut padded = vec![0u8; buflen];
        let payload =
            assemble_v3_payload(&TEST_CONVERSATION_KEY, &TEST_NONCE, 1, b"", padded.clone());
        assert!(
            decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b"")
                .unwrap()
                .is_empty(),
            "a zero length prefix in a {} byte buffer yields an empty plaintext",
            buflen
        );

        // A length prefix that runs past the end of the buffer is bad padding
        padded[0..4].copy_from_slice(&(buflen as u32).to_be_bytes());
        let payload = assemble_v3_payload(&TEST_CONVERSATION_KEY, &TEST_NONCE, 1, b"", padded);
        assert_eq!(
            decrypt_v3(&TEST_CONVERSATION_KEY, &payload, 1, b""),
            Err(Error::InvalidPadding),
            "an overrunning length prefix in a {} byte buffer must be rejected",
            buflen
        );
    }
}

// The scope length is attacker controlled and is used to slice the payload,
// so every value it can claim for a payload of a given size must error rather
// than panic, whether it fits, leaves too little ciphertext, or runs past the
// end of the payload entirely.
#[test]
fn test_v3_scope_length_boundaries() {
    // 90 bytes leaves 17 bytes after the 73 byte header, so scope lengths up
    // to 13 leave a parseable ciphertext, 14 to 17 leave one that is too
    // short, and anything above 17 runs off the end.
    let mut decoded = vec![0u8; 90];
    decoded[0] = 3;
    for scope_len in 0..=24u32 {
        decoded[69..73].copy_from_slice(&scope_len.to_be_bytes());
        let payload = base64::engine::general_purpose::STANDARD.encode(&decoded);
        assert!(
            decrypt_v3_unverified_context(&TEST_CONVERSATION_KEY, &payload).is_err(),
            "scope length {} should error, not panic",
            scope_len
        );
    }

    // A scope length that cannot be a valid usize offset at all
    decoded[69..73].copy_from_slice(&u32::MAX.to_be_bytes());
    let payload = base64::engine::general_purpose::STANDARD.encode(&decoded);
    assert_eq!(
        decrypt_v3_unverified_context(&TEST_CONVERSATION_KEY, &payload),
        Err(Error::ScopeLengthOutOfBounds)
    );
}
