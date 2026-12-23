use thiserror::Error;

#[derive(Clone, Error, Debug, PartialEq)]
pub enum Error {
    /// Base64 Decode
    #[error("Base64 decode: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    /// Ciphertext portion of a v3 payload is too short
    #[error("Ciphertext is too short")]
    CiphertextTooShort,

    /// HKDF Length
    #[error("Invalid Length for HKDF: {0}")]
    HkdfLength(usize),

    /// HMAC Length
    #[error("Invalid Length for HMAC: {0}")]
    HmacLength(#[from] chacha20::cipher::InvalidLength),

    /// Invalid MAC
    #[error("Invalid MAC")]
    InvalidMac,

    /// Invalid padding
    #[error("Invalid Padding")]
    InvalidPadding,

    /// Invalid payload size
    #[error("Invalid Payload Size")]
    InvalidPayloadSize,

    /// Kind does not match the expected kind (v3)
    #[error("Kind mismatch")]
    KindMismatch,

    /// Message is empty
    #[error("Message is empty")]
    MessageIsEmpty,

    /// Message is too long (v2 max len 4_294_967_296 - 128, v3 max len 2^31 - 1)
    #[error("Message is too long")]
    MessageIsTooLong,

    /// Payload is too short (v3)
    #[error("Payload is too short")]
    PayloadTooShort,

    /// Random source failed
    #[error("Random source failed")]
    RandOsError(rand_core::OsError),

    /// Scope is not valid UTF-8 (v3)
    #[error("Scope is not valid UTF-8")]
    ScopeInvalidUtf8,

    /// Scope length is out of bounds (v3)
    #[error("Scope length out of bounds")]
    ScopeLengthOutOfBounds,

    /// Scope does not match the expected scope (v3)
    #[error("Scope mismatch")]
    ScopeMismatch,

    /// Unsupported future version
    #[error("Encryption format is not yet supported")]
    UnsupportedFutureVersion,

    /// Unknown version
    #[error("Encryption format is unknown")]
    UnknownVersion,

    /// The decrypted message is not valid UTF-8. This deliberately does not hold
    /// a `FromUtf8Error`, which would carry the decrypted message into logs.
    #[error("UTF8 Decode: {0}")]
    Utf8Decode(#[from] std::str::Utf8Error),
}

impl From<rand_core::OsError> for Error {
    fn from(err: rand_core::OsError) -> Self {
        Error::RandOsError(err)
    }
}
