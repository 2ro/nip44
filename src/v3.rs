//! NIP-44 v3 encryption and decryption.
//!
//! Implements the draft NIP-44 v3 specification. Differences from v2:
//! - Version byte is `0x03`.
//! - Message keys are derived per-message with HKDF using the salt
//!   `"nip44-v3\x00" || nonce` and the raw ECDH shared secret as IKM.
//! - The cipher is ChaCha20 with an all-zeroes 96-bit nonce and the
//!   plaintext carries a 4-byte big-endian length prefix.
//! - The event `kind` and a `scope` byte string are carried in the payload
//!   and authenticated by the MAC (context binding).

use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, TryRngCore};
use secp256k1::{SecretKey, XOnlyPublicKey};
use sha2::Sha256;

use crate::{get_shared_point, Error};

/// The HKDF salt prefix defined by NIP-44 v3
const SALT_PREFIX: &[u8; 9] = b"nip44-v3\x00";

/// The maximum plaintext length in bytes (2^31 - 1)
const MAX_PLAINTEXT_LEN: u64 = 0x7FFF_FFFF;

/// The minimum length of a decoded v3 payload:
/// version(1) + nonce(32) + mac(32) + kind(4) + scope_len(4) + ciphertext(>=4)
const MIN_PAYLOAD_LEN: usize = 77;

/// The minimum padded message size
const MINIMUM_SIZE: usize = 32;

/// Message sizes at or above this use the larger chunk subdivision
const CHUNK_LARGE_THRESHOLD: usize = 32768;

pub(crate) struct MessageKeysV3 {
    pub(crate) encryption: [u8; 32],
    pub(crate) mac: [u8; 32],
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) prk: [u8; 32],
}

/// A v3 conversation key is the long-term secret that two nostr identities share.
/// For v3 this is the raw ECDH shared secret (the x coordinate); the HKDF
/// extraction happens per-message because the salt includes the message nonce.
pub fn get_conversation_key_v3(
    private_key_a: SecretKey,
    x_only_public_key_b: XOnlyPublicKey,
) -> [u8; 32] {
    get_shared_point(private_key_a, x_only_public_key_b)
}

pub(crate) fn get_message_keys_v3(
    conversation_key: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<MessageKeysV3, Error> {
    let mut salt: [u8; 41] = [0; 41];
    salt[0..9].copy_from_slice(SALT_PREFIX);
    salt[9..41].copy_from_slice(nonce);
    let (prk, hk) = Hkdf::<Sha256>::extract(Some(&salt), conversation_key.as_slice());
    let mut encryption: [u8; 32] = [0; 32];
    if hk.expand(b"encryption_key", &mut encryption).is_err() {
        return Err(Error::HkdfLength(encryption.len()));
    }
    let mut mac: [u8; 32] = [0; 32];
    if hk.expand(b"mac_key", &mut mac).is_err() {
        return Err(Error::HkdfLength(mac.len()));
    }
    Ok(MessageKeysV3 {
        encryption,
        mac,
        prk: prk.into(),
    })
}

/// The v3 padding target size for a prefixed plaintext of length `len`.
pub(crate) fn calc_padded_len_v3(len: usize) -> usize {
    if len == 0 {
        return MINIMUM_SIZE;
    }
    let next_power = len.next_power_of_two();
    let chunk_subdivs = if next_power >= CHUNK_LARGE_THRESHOLD {
        8
    } else {
        4
    };
    let chunk_size = std::cmp::max(MINIMUM_SIZE, next_power / chunk_subdivs);
    chunk_size * len.div_ceil(chunk_size)
}

/// Encrypt a plaintext message with a v3 conversation key, binding it to the
/// given context (`kind` and `scope`).
///
/// `kind` SHOULD be the kind of the event that will carry the payload, and
/// `scope` an optional additional UTF-8 scoping string (empty when unused).
/// The output is a base64 encoded string that can be placed into message contents.
#[inline]
pub fn encrypt_v3(
    conversation_key: &[u8; 32],
    plaintext: &[u8],
    kind: u32,
    scope: &[u8],
) -> Result<String, Error> {
    encrypt_v3_inner(conversation_key, plaintext, kind, scope, None)
}

pub(crate) fn encrypt_v3_inner(
    conversation_key: &[u8; 32],
    plaintext: &[u8],
    kind: u32,
    scope: &[u8],
    override_random_nonce: Option<&[u8; 32]>,
) -> Result<String, Error> {
    if std::str::from_utf8(scope).is_err() {
        return Err(Error::ScopeInvalidUtf8);
    }
    if scope.len() as u64 > u32::MAX as u64 {
        return Err(Error::ScopeLengthOutOfBounds);
    }
    if plaintext.len() as u64 > MAX_PLAINTEXT_LEN {
        return Err(Error::MessageIsTooLong);
    }

    let nonce = match override_random_nonce {
        Some(nonce) => nonce.to_owned(),
        None => {
            let mut nonce: [u8; 32] = [0; 32];
            OsRng.try_fill_bytes(&mut nonce)?;
            nonce
        }
    };

    let keys = get_message_keys_v3(conversation_key, &nonce)?;

    // Length-prefixed plaintext, padded with zeroes to the target size
    let prefixed_len = 4 + plaintext.len();
    let mut buffer: Vec<u8> = Vec::with_capacity(calc_padded_len_v3(prefixed_len));
    buffer.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    buffer.extend_from_slice(plaintext);
    buffer.resize(calc_padded_len_v3(prefixed_len), 0);

    // ChaCha20 with an all-zeroes 96-bit nonce, counter starting at zero
    let mut cipher = ChaCha20::new(&keys.encryption.into(), &[0u8; 12].into());
    cipher.apply_keystream(&mut buffer);

    let kind_bytes = kind.to_be_bytes();
    let scope_len_bytes = (scope.len() as u32).to_be_bytes();

    let mut mac = Hmac::<Sha256>::new_from_slice(&keys.mac)?;
    mac.update(&nonce);
    mac.update(&kind_bytes);
    mac.update(&scope_len_bytes);
    mac.update(scope);
    mac.update(&buffer);
    let mac_bytes = mac.finalize().into_bytes();

    let mut pre_base64: Vec<u8> = Vec::with_capacity(73 + scope.len() + buffer.len());
    pre_base64.push(3);
    pre_base64.extend_from_slice(&nonce);
    pre_base64.extend_from_slice(&mac_bytes);
    pre_base64.extend_from_slice(&kind_bytes);
    pre_base64.extend_from_slice(&scope_len_bytes);
    pre_base64.extend_from_slice(scope);
    pre_base64.extend_from_slice(&buffer);

    Ok(base64::engine::general_purpose::STANDARD.encode(&pre_base64))
}

pub(crate) struct ParsedV3<'a> {
    pub(crate) nonce: [u8; 32],
    pub(crate) mac: &'a [u8],
    pub(crate) kind: u32,
    pub(crate) scope: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
}

fn decode_payload(base64_ciphertext: &str) -> Result<Vec<u8>, Error> {
    if base64_ciphertext.is_empty() {
        return Err(Error::PayloadTooShort);
    }
    if base64_ciphertext.as_bytes()[0] == b'#' {
        return Err(Error::UnsupportedFutureVersion);
    }
    Ok(base64::engine::general_purpose::STANDARD.decode(base64_ciphertext)?)
}

pub(crate) fn parse_v3(decoded: &[u8]) -> Result<ParsedV3<'_>, Error> {
    if decoded.len() < MIN_PAYLOAD_LEN {
        return Err(Error::PayloadTooShort);
    }
    if decoded[0] != 3 {
        return Err(Error::UnknownVersion);
    }
    let nonce: [u8; 32] = decoded[1..33].try_into().unwrap();
    let mac = &decoded[33..65];
    let kind = u32::from_be_bytes(decoded[65..69].try_into().unwrap());
    let scope_len = u32::from_be_bytes(decoded[69..73].try_into().unwrap()) as usize;
    if scope_len > decoded.len() - 73 {
        return Err(Error::ScopeLengthOutOfBounds);
    }
    let scope = &decoded[73..73 + scope_len];
    let ciphertext = &decoded[73 + scope_len..];
    if ciphertext.len() < 4 {
        return Err(Error::CiphertextTooShort);
    }
    Ok(ParsedV3 {
        nonce,
        mac,
        kind,
        scope,
        ciphertext,
    })
}

fn decrypt_v3_inner(
    conversation_key: &[u8; 32],
    base64_ciphertext: &str,
    expected_context: Option<(u32, &[u8])>,
) -> Result<(Vec<u8>, u32, Vec<u8>), Error> {
    if let Some((_, expected_scope)) = expected_context {
        if std::str::from_utf8(expected_scope).is_err() {
            return Err(Error::ScopeInvalidUtf8);
        }
    }

    let decoded = decode_payload(base64_ciphertext)?;
    let parsed = parse_v3(&decoded)?;

    // Check the context. The context found in the message must never be
    // trusted; the caller supplies the expected values.
    match expected_context {
        Some((expected_kind, expected_scope)) => {
            if parsed.kind != expected_kind {
                return Err(Error::KindMismatch);
            }
            if parsed.scope != expected_scope {
                return Err(Error::ScopeMismatch);
            }
        }
        None => {
            if std::str::from_utf8(parsed.scope).is_err() {
                return Err(Error::ScopeInvalidUtf8);
            }
        }
    }

    let keys = get_message_keys_v3(conversation_key, &parsed.nonce)?;

    let mut calculated_mac = Hmac::<Sha256>::new_from_slice(&keys.mac)?;
    calculated_mac.update(&parsed.nonce);
    calculated_mac.update(&parsed.kind.to_be_bytes());
    calculated_mac.update(&(parsed.scope.len() as u32).to_be_bytes());
    calculated_mac.update(parsed.scope);
    calculated_mac.update(parsed.ciphertext);
    let calculated_mac_bytes = calculated_mac.finalize().into_bytes();
    if !constant_time_eq::constant_time_eq(parsed.mac, calculated_mac_bytes.as_slice()) {
        return Err(Error::InvalidMac);
    }

    let mut buffer = parsed.ciphertext.to_owned();
    let mut cipher = ChaCha20::new(&keys.encryption.into(), &[0u8; 12].into());
    cipher.apply_keystream(&mut buffer);

    let plaintext_len = u32::from_be_bytes(buffer[0..4].try_into().unwrap());
    if plaintext_len as u64 + 4 > buffer.len() as u64 {
        return Err(Error::InvalidPadding);
    }
    if plaintext_len as u64 > MAX_PLAINTEXT_LEN {
        return Err(Error::MessageIsTooLong);
    }
    let plaintext_len = plaintext_len as usize;

    // Validate that the padding is all zeroes, in constant time.
    // No other check on the padding length is allowed.
    let padding = &buffer[4 + plaintext_len..];
    let zeroes: Vec<u8> = vec![0; padding.len()];
    if !constant_time_eq::constant_time_eq(padding, zeroes.as_slice()) {
        return Err(Error::InvalidPadding);
    }

    let plaintext = buffer[4..4 + plaintext_len].to_vec();
    Ok((plaintext, parsed.kind, parsed.scope.to_vec()))
}

/// Decrypt a base64 encoded v3 payload with a v3 conversation key, verifying
/// that it was encrypted for the expected context (`kind` and `scope`).
///
/// The expected context must be determined from the outer event, never parsed
/// out of the payload itself. Returns the plaintext.
#[inline]
pub fn decrypt_v3(
    conversation_key: &[u8; 32],
    base64_ciphertext: &str,
    expected_kind: u32,
    expected_scope: &[u8],
) -> Result<Vec<u8>, Error> {
    decrypt_v3_inner(
        conversation_key,
        base64_ciphertext,
        Some((expected_kind, expected_scope)),
    )
    .map(|(plaintext, _, _)| plaintext)
}

/// Decrypt a base64 encoded v3 payload with a v3 conversation key WITHOUT
/// verifying the context, returning `(plaintext, kind, scope)`.
///
/// DANGER: The returned `kind` and `scope` come from the message and must not
/// be used for trust decisions. This is intended for tools that inspect
/// encrypted data. Normal use cases must call [`decrypt_v3`] with the expected
/// context instead.
#[inline]
pub fn decrypt_v3_unverified_context(
    conversation_key: &[u8; 32],
    base64_ciphertext: &str,
) -> Result<(Vec<u8>, u32, Vec<u8>), Error> {
    decrypt_v3_inner(conversation_key, base64_ciphertext, None)
}

/// Report the NIP-44 version of a base64 encoded payload, for dispatching to
/// [`crate::decrypt`] (version 2) or [`decrypt_v3`] (version 3).
///
/// Note that v2 and v3 use different conversation keys; see
/// [`crate::get_conversation_key`] and [`get_conversation_key_v3`].
pub fn payload_version(base64_ciphertext: &str) -> Result<u8, Error> {
    let decoded = decode_payload(base64_ciphertext)?;
    match decoded.first() {
        Some(2) => Ok(2),
        Some(3) => Ok(3),
        Some(_) => Err(Error::UnknownVersion),
        None => Err(Error::PayloadTooShort),
    }
}
