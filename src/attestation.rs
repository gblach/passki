// Copyright 2026 Grzegorz Blach
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Attestation statement verification.
//!
//! An attestation statement is the authenticator's signed claim about what kind of hardware
//! it is. Each vendor ecosystem has its own format; this module handles `packed`, `fido-u2f`,
//! `android-key`, `tpm` and `apple`, checking the statement's signature or nonce and the structure
//! of the certificate it carries. A `compound` statement bundles several of these, all of which
//! must pass.
//!
//! Whether that certificate leads back to a root the relying party trusts is a separate question,
//! answered by [`crate::trust`] afterwards.

use ciborium::Value;
use sha2::{Digest, Sha256, Sha384};
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::der::Decode;
use x509_cert::der::asn1::OctetString;
use x509_cert::der::oid::{AssociatedOid, ObjectIdentifier};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};

use crate::registration::ParsedAttestation;
use crate::trust::validate_trust_path;
use crate::types::*;
use crate::{Passki, crypto};

/// id-fido-gen-ce-aaguid: the model identifier, when the certificate states one.
const OID_FIDO_AAGUID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.4");
/// Android Keystore key attestation extension.
const OID_ANDROID_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");
/// id-ce-subjectAltName.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
/// tcg-kp-AIKCertificate extended key usage, required of TPM attestation certificates.
const OID_TCG_KP_AIK: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.8.3");
/// Apple anonymous attestation extension, which carries the ceremony nonce.
const OID_APPLE_NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");

/// Public key parameters, in whichever encoding they were found, so keys from different sources
/// can be compared.
pub(crate) enum PublicKey {
    /// `crv` is the COSE curve id.
    Ec {
        crv: i64,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

/// What an attestation statement offered once its format-specific checks passed.
enum Evidence {
    /// No certificate, so there is nothing to trace back to a root.
    Unchained(AttestationType),

    /// An `x5c` certificate chain, leaf first. `anchored` is what to report if the chain reaches
    /// a trusted root, and depends on the format: `tpm` issues a certificate per device,
    /// so it is an attestation CA. `packed` may be either and the chain cannot say which,
    /// so it gets the far more common batch case.
    Chained {
        chain: Vec<Vec<u8>>,
        anchored: AttestationType,
    },
}

/// Ranks what an attestation type tells about the authenticator, so a `compound` statement can
/// report its strongest part.
fn strength(attestation_type: AttestationType) -> u8 {
    match attestation_type {
        AttestationType::None => 0,
        AttestationType::SelfAttested => 1,
        AttestationType::Unverified => 2,
        AttestationType::Basic | AttestationType::AttCa | AttestationType::AnonCa => 3,
    }
}

impl Passki {
    /// Applies the configured trust policy to the evidence of every statement, giving the
    /// attestation type to record on the credential: the strongest one. Every chain must pass,
    /// and [`AttestationTrustPolicy::Required`] needs at least one.
    fn resolve_attestation_type(&self, evidence: Vec<Evidence>) -> Result<AttestationType> {
        let mut chained = false;
        let mut strongest = AttestationType::None;

        for item in evidence {
            let attestation_type = match item {
                Evidence::Unchained(attestation_type) => attestation_type,
                Evidence::Chained { chain, anchored } => {
                    chained = true;
                    if self.attestation_policy == AttestationTrustPolicy::Ignore {
                        AttestationType::Unverified
                    } else {
                        validate_trust_path(&chain, &self.attestation_anchors)?;
                        anchored
                    }
                }
            };
            if strength(attestation_type) > strength(strongest) {
                strongest = attestation_type;
            }
        }

        if !chained && self.attestation_policy == AttestationTrustPolicy::Required {
            return Err(PasskiError::MissingAttestationChain);
        }
        Ok(strongest)
    }

    /// Parses an attestation object and verifies its statement, dispatching on the format
    /// the authenticator used.
    pub(crate) fn verify_attestation(
        &self,
        attestation_bytes: &[u8],
        client_data_hash: &[u8],
    ) -> Result<ParsedAttestation> {
        let (fmt, auth_data, att_stmt) = Self::split_attestation_object(attestation_bytes)?;
        let mut parsed = self.parse_auth_data(&auth_data)?;
        let fmt =
            fmt.ok_or_else(|| PasskiError::InvalidAttestationObject("Missing fmt".to_string()))?;

        let evidence = match fmt.as_str() {
            "compound" => verify_compound(&att_stmt, &auth_data, &parsed, client_data_hash)?,
            other => vec![verify_statement(
                other,
                &att_stmt,
                &auth_data,
                &parsed,
                client_data_hash,
            )?],
        };

        parsed.attestation_type = self.resolve_attestation_type(evidence)?;

        Ok(parsed)
    }
}

const MAX_COMPOUND_LEN: usize = 8;

/// Verifies one statement in any format but `compound`.
fn verify_statement(
    fmt: &str,
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Evidence> {
    match fmt {
        "none" => Ok(Evidence::Unchained(AttestationType::None)),
        "packed" => verify_packed(att_stmt, auth_data, parsed, client_data_hash),
        "fido-u2f" => verify_fido_u2f(att_stmt, auth_data, parsed, client_data_hash),
        "android-key" => verify_android_key(att_stmt, auth_data, parsed, client_data_hash),
        "tpm" => verify_tpm(att_stmt, auth_data, parsed, client_data_hash),
        "apple" => verify_apple(att_stmt, auth_data, parsed, client_data_hash),
        other => Err(PasskiError::UnsupportedAttestationFormat(other.to_string())),
    }
}

/// Verifies a `compound` statement: an array of at least two `{fmt, attStmt}` statements in
/// other formats, every one of which must verify.
fn verify_compound(
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Vec<Evidence>> {
    let entries = att_stmt.as_array().ok_or_else(|| {
        PasskiError::InvalidAttestation("compound attStmt is not an array".to_string())
    })?;
    if entries.len() < 2 {
        return Err(PasskiError::InvalidAttestation(
            "compound attStmt holds fewer than two statements".to_string(),
        ));
    }
    // Each statement can cost several signature checks, so a client must not choose how many.
    if entries.len() > MAX_COMPOUND_LEN {
        return Err(PasskiError::InvalidAttestation(format!(
            "compound attStmt holds more than {MAX_COMPOUND_LEN} statements"
        )));
    }

    entries
        .iter()
        .map(|entry| {
            let map = entry.as_map().ok_or_else(|| {
                PasskiError::InvalidAttestation("compound statement is not a map".to_string())
            })?;
            let fmt = att_text(map, "fmt")?;
            if fmt == "compound" {
                return Err(PasskiError::InvalidAttestation(
                    "compound statement nested in compound".to_string(),
                ));
            }
            let sub_stmt = cbor_text(map, "attStmt")
                .ok_or_else(|| PasskiError::MissingAttStmtField("attStmt".to_string()))?;
            verify_statement(fmt, sub_stmt, auth_data, parsed, client_data_hash)
        })
        .collect()
}

/// Verifies a `packed` statement, the modern general-purpose format. With an `x5c` a separate
/// attestation key signed; without one the credential key signed for itself.
fn verify_packed(
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Evidence> {
    let map = att_map(att_stmt)?;
    let alg = att_int(map, "alg")?;
    let sig = att_bytes(map, "sig")?;

    let mut signed_data = auth_data.to_vec();
    signed_data.extend_from_slice(client_data_hash);

    match att_x5c(map)? {
        Some(x5c) => {
            let cert = parse_cert(&x5c[0])?;
            verify_cert_signature(&cert, alg, &signed_data, sig)?;
            check_cert_version_3(&cert)?;
            check_not_ca(&cert)?;
            check_aaguid_extension(&cert, &parsed.aaguid)?;
            Ok(Evidence::Chained {
                chain: x5c,
                anchored: AttestationType::Basic,
            })
        }
        None => {
            // Self attestation, so the statement's algorithm has to be the credential key's own.
            if alg != parsed.algorithm {
                return Err(PasskiError::InvalidAttestation(
                    "packed self-attestation algorithm does not match credential key".to_string(),
                ));
            }
            Passki::verify_signature(&parsed.public_key, alg, &signed_data, sig)?;
            Ok(Evidence::Unchained(AttestationType::SelfAttested))
        }
    }
}

/// Verifies a `fido-u2f` statement, the legacy format of pre-WebAuthn security keys. Always exactly
/// one certificate and always ES256.
fn verify_fido_u2f(
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Evidence> {
    let map = att_map(att_stmt)?;
    let sig = att_bytes(map, "sig")?;
    let x5c = att_x5c(map)?.ok_or_else(|| {
        PasskiError::InvalidAttestation("fido-u2f attestation is missing x5c".to_string())
    })?;
    if x5c.len() != 1 {
        return Err(PasskiError::InvalidAttestation(
            "fido-u2f attestation must contain exactly one certificate".to_string(),
        ));
    }
    let cert = parse_cert(&x5c[0])?;

    let (x, y) = match cose_public_key(&parsed.public_key)? {
        PublicKey::Ec { x, y, .. } => (x, y),
        PublicKey::Rsa { .. } => {
            return Err(PasskiError::InvalidAttestation(
                "fido-u2f credential key must be an EC key".to_string(),
            ));
        }
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(PasskiError::InvalidAttestation(
            "fido-u2f requires 32-byte P-256 coordinates".to_string(),
        ));
    }

    // The U2F signature is over a fixed byte layout, assembled here exactly as the format
    // prescribes: publicKeyU2F = 0x04 || x || y
    let mut public_key_u2f = Vec::with_capacity(65);
    public_key_u2f.push(0x04);
    public_key_u2f.extend_from_slice(&x);
    public_key_u2f.extend_from_slice(&y);

    // verificationData = 0x00 || rpIdHash || clientDataHash || credentialId || publicKeyU2F
    let mut verification_data = Vec::new();
    verification_data.push(0x00);
    verification_data.extend_from_slice(&auth_data[..32]);
    verification_data.extend_from_slice(client_data_hash);
    verification_data.extend_from_slice(&parsed.credential_id);
    verification_data.extend_from_slice(&public_key_u2f);

    verify_cert_signature(&cert, ALG_ES256, &verification_data, sig)?;

    Ok(Evidence::Chained {
        chain: x5c,
        anchored: AttestationType::Basic,
    })
}

/// Verifies an `android-key` statement, produced by Android's hardware keystore. Beyond
/// the signature, the certificate must describe a key that was generated in secure hardware
/// and bound to this ceremony.
fn verify_android_key(
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Evidence> {
    let map = att_map(att_stmt)?;
    let alg = att_int(map, "alg")?;
    let sig = att_bytes(map, "sig")?;
    let x5c = att_x5c(map)?.ok_or_else(|| {
        PasskiError::InvalidAttestation("android-key attestation is missing x5c".to_string())
    })?;
    let cert = parse_cert(&x5c[0])?;

    let mut signed_data = auth_data.to_vec();
    signed_data.extend_from_slice(client_data_hash);
    verify_cert_signature(&cert, alg, &signed_data, sig)?;

    // Here the attestation key and the credential key are one and the same.
    if !cert_key_matches(&cert, &cose_public_key(&parsed.public_key)?)? {
        return Err(PasskiError::InvalidAttestation(
            "android-key certificate public key does not match credential key".to_string(),
        ));
    }

    let extension = cert_extension(&cert, &OID_ANDROID_KEY).ok_or_else(|| {
        PasskiError::InvalidCertificate(
            "android-key attestation certificate is missing the key attestation extension"
                .to_string(),
        )
    })?;
    verify_android_key_description(extension, client_data_hash)?;

    Ok(Evidence::Chained {
        chain: x5c,
        anchored: AttestationType::Basic,
    })
}

/// Verifies a `tpm` statement, produced by the TPM chips Windows Hello uses. The TPM signs
/// its own description of the credential key, so most of the work is checking that description
/// against what the ceremony actually saw.
fn verify_tpm(
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Evidence> {
    let map = att_map(att_stmt)?;
    if att_text(map, "ver")? != "2.0" {
        return Err(PasskiError::InvalidAttestation(
            "Unsupported TPM version".to_string(),
        ));
    }
    let alg = att_int(map, "alg")?;
    let sig = att_bytes(map, "sig")?;
    let cert_info = att_bytes(map, "certInfo")?;
    let pub_area = att_bytes(map, "pubArea")?;
    let x5c = att_x5c(map)?.ok_or_else(|| {
        PasskiError::InvalidAttestation("tpm attestation is missing x5c".to_string())
    })?;

    // pubArea is the TPM's own description of the key it certified.
    let (name_alg, tpm_key) = parse_tpmt_public(pub_area)?;
    if !public_keys_match(&tpm_key, &cose_public_key(&parsed.public_key)?) {
        return Err(PasskiError::InvalidAttestation(
            "tpm pubArea key does not match credential key".to_string(),
        ));
    }

    let (magic, attest_type, extra_data, attested_name) = parse_tpms_attest(cert_info)?;
    if magic != 0xff54_4347 {
        return Err(PasskiError::InvalidAttestation(
            "Invalid TPM_GENERATED_VALUE".to_string(),
        ));
    }
    if attest_type != 0x8017 {
        return Err(PasskiError::InvalidAttestation(
            "certInfo is not a TPM_ST_ATTEST_CERTIFY".to_string(),
        ));
    }

    // extraData is where the TPM carries this ceremony's data, so it ties the certification to this
    // registration rather than an earlier one.
    let mut att_to_be_signed = auth_data.to_vec();
    att_to_be_signed.extend_from_slice(client_data_hash);
    if extra_data != digest_for_alg(alg, &att_to_be_signed)? {
        return Err(PasskiError::InvalidAttestation(
            "certInfo extraData mismatch".to_string(),
        ));
    }

    // The name in certInfo must be the digest of the pubArea checked above, otherwise
    // the TPM certified some other key.
    if attested_name != tpm_name(name_alg, pub_area)? {
        return Err(PasskiError::InvalidAttestation(
            "certInfo attested name mismatch".to_string(),
        ));
    }

    let cert = parse_cert(&x5c[0])?;
    verify_cert_signature(&cert, alg, cert_info, sig)?;

    check_cert_version_3(&cert)?;
    if !cert.tbs_certificate().subject().as_ref().is_empty() {
        return Err(PasskiError::InvalidCertificate(
            "tpm certificate subject must be empty".to_string(),
        ));
    }
    if cert_extension(&cert, &OID_SUBJECT_ALT_NAME).is_none() {
        return Err(PasskiError::InvalidCertificate(
            "tpm certificate is missing subjectAltName".to_string(),
        ));
    }
    check_eku_contains(&cert, &OID_TCG_KP_AIK)?;
    check_not_ca(&cert)?;
    check_aaguid_extension(&cert, &parsed.aaguid)?;

    Ok(Evidence::Chained {
        chain: x5c,
        anchored: AttestationType::AttCa,
    })
}

/// Verifies an `apple` statement, produced by Apple devices. There is no signature: Apple's CA
/// issues a certificate for the credential key that embeds a nonce over this ceremony.
fn verify_apple(
    att_stmt: &Value,
    auth_data: &[u8],
    parsed: &ParsedAttestation,
    client_data_hash: &[u8],
) -> Result<Evidence> {
    let map = att_map(att_stmt)?;
    let x5c = att_x5c(map)?.ok_or_else(|| {
        PasskiError::InvalidAttestation("apple attestation is missing x5c".to_string())
    })?;
    let cert = parse_cert(&x5c[0])?;

    let mut nonce_to_hash = auth_data.to_vec();
    nonce_to_hash.extend_from_slice(client_data_hash);
    let nonce = Sha256::digest(&nonce_to_hash);

    let extension = cert_extension(&cert, &OID_APPLE_NONCE).ok_or_else(|| {
        PasskiError::InvalidCertificate(
            "apple attestation certificate is missing the nonce extension".to_string(),
        )
    })?;
    // SEQUENCE { [1] EXPLICIT OCTET STRING }
    let (class, constructed, tag, content) =
        DerReader::new(extension).read_sequence()?.read_tlv()?;
    if class != 0x80 || !constructed || tag != 1 {
        return Err(PasskiError::InvalidCertificate(
            "apple nonce extension is malformed".to_string(),
        ));
    }
    if DerReader::new(content).read_octet_string()? != nonce.as_slice() {
        return Err(PasskiError::InvalidAttestation(
            "apple attestation nonce does not match".to_string(),
        ));
    }

    if !cert_key_matches(&cert, &cose_public_key(&parsed.public_key)?)? {
        return Err(PasskiError::InvalidAttestation(
            "apple certificate public key does not match credential key".to_string(),
        ));
    }

    Ok(Evidence::Chained {
        chain: x5c,
        anchored: AttestationType::AnonCa,
    })
}

// attStmt accessors

fn att_map(att_stmt: &Value) -> Result<&Vec<(Value, Value)>> {
    att_stmt
        .as_map()
        .ok_or_else(|| PasskiError::InvalidAttestationObject("attStmt is not a map".to_string()))
}

fn att_bytes<'a>(map: &'a [(Value, Value)], key: &str) -> Result<&'a [u8]> {
    cbor_text(map, key)
        .and_then(Value::as_bytes)
        .map(Vec::as_slice)
        .ok_or_else(|| PasskiError::MissingAttStmtField(key.to_string()))
}

fn att_int(map: &[(Value, Value)], key: &str) -> Result<i32> {
    cbor_text(map, key)
        .and_then(Value::as_integer)
        .and_then(|i| i.try_into().ok())
        .ok_or_else(|| PasskiError::MissingAttStmtField(key.to_string()))
}

fn att_text<'a>(map: &'a [(Value, Value)], key: &str) -> Result<&'a str> {
    cbor_text(map, key)
        .and_then(Value::as_text)
        .ok_or_else(|| PasskiError::MissingAttStmtField(key.to_string()))
}

const MAX_X5C_LEN: usize = 8;

/// Returns the `x5c` certificate chain from an `attStmt` map, if present and non-empty.
fn att_x5c(map: &[(Value, Value)]) -> Result<Option<Vec<Vec<u8>>>> {
    let array = match cbor_text(map, "x5c") {
        Some(value) => value
            .as_array()
            .ok_or_else(|| PasskiError::InvalidAttestation("x5c is not an array".to_string()))?,
        None => return Ok(None),
    };

    if array.is_empty() {
        return Ok(None);
    }

    // Real chains have 1 to 4 certificates. Without a cap the count is bounded only by the
    // request body size, and validating the chain costs a signature check per certificate.
    if array.len() > MAX_X5C_LEN {
        return Err(PasskiError::InvalidAttestation(format!(
            "x5c has more than {MAX_X5C_LEN} certificates"
        )));
    }

    let chain = array
        .iter()
        .map(|v| {
            v.as_bytes().cloned().ok_or_else(|| {
                PasskiError::InvalidAttestation("x5c entry is not a byte string".to_string())
            })
        })
        .collect::<Result<Vec<Vec<u8>>>>()?;

    Ok(Some(chain))
}

// Certificate helpers

/// Parses a DER-encoded X.509 certificate.
pub(crate) fn parse_cert(der: &[u8]) -> Result<Certificate> {
    Certificate::from_der(der)
        .map_err(|e| PasskiError::InvalidCertificate(format!("Failed to parse: {}", e)))
}

/// Returns the raw `tbsCertificate` bytes, the part of a certificate its issuer signed over.
///
/// Sliced out of the original encoding rather than re-encoded from the parsed structure, since
/// the signature covers the exact bytes that were emitted and re-encoding only reproduces those
/// if the input was already canonical.
pub(crate) fn tbs_der(der: &[u8]) -> Result<&[u8]> {
    DerReader::new(der)
        .read_sequence()
        .and_then(|mut certificate| certificate.read_element())
        .map_err(|_| PasskiError::InvalidCertificate("Missing tbsCertificate".to_string()))
}

/// Returns the value bytes of the extension with the given OID, if present.
pub(crate) fn cert_extension<'a>(
    cert: &'a Certificate,
    oid: &ObjectIdentifier,
) -> Option<&'a [u8]> {
    cert.tbs_certificate()
        .extensions()?
        .iter()
        .find(|ext| &ext.extn_id == oid)
        .map(|ext| ext.extn_value.as_bytes())
}

fn verify_cert_signature(
    cert: &Certificate,
    alg: i32,
    signed_data: &[u8],
    signature: &[u8],
) -> Result<()> {
    let key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| {
            PasskiError::InvalidCertificate("Invalid public key encoding".to_string())
        })?;
    verify_with_key(alg, key, signed_data, signature)
}

/// Verifies a signature given a raw public key as encoded in a `SubjectPublicKeyInfo`.
pub(crate) fn verify_with_key(
    alg: i32,
    key: &[u8],
    signed_data: &[u8],
    signature: &[u8],
) -> Result<()> {
    match alg {
        ALG_ES256 => crypto::verify_es256(key, signed_data, signature),
        ALG_ES384 => crypto::verify_es384(key, signed_data, signature),
        ALG_EDDSA => crypto::verify_ed25519(key, signed_data, signature),
        ALG_RS256 | ALG_RS384 => {
            let (n, e) = parse_rsa_public_key(key)?;
            crypto::verify_rsa(alg, &n, &e, signed_data, signature)
        }
        _ => Err(PasskiError::UnsupportedAlgorithm(alg)),
    }
}

fn check_cert_version_3(cert: &Certificate) -> Result<()> {
    if cert.tbs_certificate().version() != Version::V3 {
        return Err(PasskiError::InvalidCertificate("not version 3".to_string()));
    }
    Ok(())
}

/// Returns an error if the certificate's Basic Constraints mark it as a CA.
fn check_not_ca(cert: &Certificate) -> Result<()> {
    if let Some(value) = cert_extension(cert, &BasicConstraints::OID) {
        let bc = BasicConstraints::from_der(value).map_err(|e| {
            PasskiError::InvalidCertificate(format!("Invalid Basic Constraints: {}", e))
        })?;
        if bc.ca {
            return Err(PasskiError::InvalidCertificate(
                "must not be a CA".to_string(),
            ));
        }
    }
    Ok(())
}

/// Returns an error unless the certificate's extended key usage contains `oid`.
fn check_eku_contains(cert: &Certificate, oid: &ObjectIdentifier) -> Result<()> {
    let value = cert_extension(cert, &ExtendedKeyUsage::OID)
        .ok_or_else(|| PasskiError::InvalidCertificate("missing extended key usage".to_string()))?;
    let eku = ExtendedKeyUsage::from_der(value).map_err(|e| {
        PasskiError::InvalidCertificate(format!("Invalid extended key usage: {}", e))
    })?;
    if !eku.0.contains(oid) {
        return Err(PasskiError::InvalidCertificate(
            "wrong extended key usage".to_string(),
        ));
    }
    Ok(())
}

/// If the certificate states an AAGUID, verifies the authenticator data claims the same one.
/// The extension is optional, so its absence is not an error.
fn check_aaguid_extension(cert: &Certificate, aaguid: &[u8; 16]) -> Result<()> {
    if let Some(value) = cert_extension(cert, &OID_FIDO_AAGUID) {
        // The value is an OCTET STRING wrapping the 16 raw bytes.
        let wrapped = OctetString::from_der(value).map_err(|e| {
            PasskiError::InvalidCertificate(format!("Invalid AAGUID extension: {}", e))
        })?;
        if wrapped.as_bytes() != aaguid {
            return Err(PasskiError::InvalidCertificate(
                "AAGUID does not match authenticator data".to_string(),
            ));
        }
    }
    Ok(())
}

fn cert_key_matches(cert: &Certificate, key: &PublicKey) -> Result<bool> {
    let cert_key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| {
            PasskiError::InvalidCertificate("Invalid public key encoding".to_string())
        })?;

    Ok(match key {
        PublicKey::Ec { x, y, .. } => {
            let mut point = Vec::with_capacity(1 + x.len() + y.len());
            point.push(0x04);
            point.extend_from_slice(x);
            point.extend_from_slice(y);
            cert_key == point
        }
        PublicKey::Rsa { n, e } => {
            let (cn, ce) = parse_rsa_public_key(cert_key)?;
            be_eq(&cn, n) && be_eq(&ce, e)
        }
    })
}

// COSE / public key helpers

fn cose_public_key(cose_key_bytes: &[u8]) -> Result<PublicKey> {
    let map = Passki::cose_parse(cose_key_bytes)?;
    let kty = Passki::cose_int(&map, 1, "kty")?;

    match kty {
        KTY_EC2 => Ok(PublicKey::Ec {
            crv: Passki::cose_int(&map, -1, "crv")?,
            x: Passki::cose_field(&map, -2, "x coordinate")?.to_vec(),
            y: Passki::cose_field(&map, -3, "y coordinate")?.to_vec(),
        }),
        KTY_RSA => Ok(PublicKey::Rsa {
            n: Passki::cose_field(&map, -1, "n (modulus)")?.to_vec(),
            e: Passki::cose_field(&map, -2, "e (exponent)")?.to_vec(),
        }),
        _ => Err(PasskiError::InvalidCoseKey(
            "Unsupported key type for attestation key matching".to_string(),
        )),
    }
}

pub(crate) fn public_keys_match(tpm_key: &PublicKey, cose_key: &PublicKey) -> bool {
    match (tpm_key, cose_key) {
        (PublicKey::Rsa { n, e }, PublicKey::Rsa { n: cn, e: ce }) => be_eq(n, cn) && be_eq(e, ce),
        (
            PublicKey::Ec { crv, x, y },
            PublicKey::Ec {
                crv: ccrv,
                x: cx,
                y: cy,
            },
        ) => crv == ccrv && be_eq(x, cx) && be_eq(y, cy),
        _ => false,
    }
}

fn digest_for_alg(alg: i32, data: &[u8]) -> Result<Vec<u8>> {
    match alg {
        ALG_ES256 | ALG_RS256 => Ok(Sha256::digest(data).to_vec()),
        ALG_ES384 | ALG_RS384 => Ok(Sha384::digest(data).to_vec()),
        _ => Err(PasskiError::UnsupportedAlgorithm(alg)),
    }
}

/// Compares big-endian integers, which the encodings involved pad differently.
fn be_eq(a: &[u8], b: &[u8]) -> bool {
    strip_leading_zeros(a) == strip_leading_zeros(b)
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().take_while(|&&b| b == 0).count();
    &bytes[start..]
}

/// Parses a DER `RSAPublicKey` (`SEQUENCE { modulus INTEGER, publicExponent INTEGER }`).
fn parse_rsa_public_key(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut seq = DerReader::new(der).read_sequence()?;
    let n = seq.read_integer()?;
    let e = seq.read_integer()?;
    Ok((
        strip_leading_zeros(n).to_vec(),
        strip_leading_zeros(e).to_vec(),
    ))
}

/// Checks the certificate's `KeyDescription`: the key must have been generated in the secure
/// environment, be usable only for signing, be restricted to this app, and carry this ceremony's
/// client data hash as its challenge.
fn verify_android_key_description(extension: &[u8], client_data_hash: &[u8]) -> Result<()> {
    let mut kd = DerReader::new(extension).read_sequence()?;
    kd.skip()?; // attestationVersion
    kd.skip()?; // attestationSecurityLevel
    kd.skip()?; // keymasterVersion
    kd.skip()?; // keymasterSecurityLevel
    let challenge = kd.read_octet_string()?;
    if challenge != client_data_hash {
        return Err(PasskiError::InvalidAttestation(
            "android-key attestation challenge does not match client data hash".to_string(),
        ));
    }
    kd.skip()?; // uniqueId
    let software_enforced = kd.read_sequence_bytes()?;
    let tee_enforced = kd.read_sequence_bytes()?;

    // The key would otherwise be usable by any app on the device.
    if authz_has_all_applications(software_enforced)? || authz_has_all_applications(tee_enforced)? {
        return Err(PasskiError::InvalidAttestation(
            "android-key attestation must not allow all applications".to_string(),
        ));
    }

    // Either list will do, though only the hardware-backed one means much.
    if !authz_origin_and_purpose_ok(tee_enforced)?
        && !authz_origin_and_purpose_ok(software_enforced)?
    {
        return Err(PasskiError::InvalidAttestation(
            "android-key attestation has wrong key origin or purpose".to_string(),
        ));
    }

    Ok(())
}

// Field tags and values inside an Android KeyDescription AuthorizationList.

/// `allApplications`: the key is not restricted to one app.
const KM_TAG_ALL_APPLICATIONS: u32 = 600;
/// `origin`: where the key came from.
const KM_TAG_ORIGIN: u32 = 702;
/// `purpose`: what the key may be used for.
const KM_TAG_PURPOSE: u32 = 1;
/// The key was generated inside the secure environment, not imported.
const KM_ORIGIN_GENERATED: i64 = 0;
/// The key may sign.
const KM_PURPOSE_SIGN: i64 = 2;

fn authz_has_all_applications(list: &[u8]) -> Result<bool> {
    let mut reader = DerReader::new(list);
    while let Some((tag, _)) = reader.next_context_field()? {
        if tag == KM_TAG_ALL_APPLICATIONS {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns whether an AuthorizationList says the key was generated in place and may be used
/// for signing.
fn authz_origin_and_purpose_ok(list: &[u8]) -> Result<bool> {
    let mut origin_ok = false;
    let mut purpose_ok = false;

    let mut reader = DerReader::new(list);
    while let Some((tag, value)) = reader.next_context_field()? {
        if tag == KM_TAG_ORIGIN {
            // Explicitly tagged INTEGER.
            let origin = DerReader::new(value).read_integer_value()?;
            origin_ok = origin == KM_ORIGIN_GENERATED;
        } else if tag == KM_TAG_PURPOSE {
            // Explicitly tagged SET OF INTEGER.
            let mut set = DerReader::new(value).read_set()?;
            while let Some(int) = set.next_integer_value()? {
                if int == KM_PURPOSE_SIGN {
                    purpose_ok = true;
                }
            }
        }
    }

    Ok(origin_ok && purpose_ok)
}

// TPM structure parsing

/// `TPM_ALG_NULL`, which leaves an optional TPM field empty.
const TPM_ALG_NULL: u16 = 0x0010;

/// Skips a `TPMT_SYM_DEF_OBJECT`. Any algorithm other than NULL carries a key size and a mode.
fn skip_tpm_symmetric(reader: &mut BeReader) -> Result<()> {
    if reader.u16()? != TPM_ALG_NULL {
        reader.take(4)?;
    }
    Ok(())
}

/// Skips a `TPMT_RSA_SCHEME` or `TPMT_ECC_SCHEME`, whose detail size depends on the scheme.
fn skip_tpm_scheme(reader: &mut BeReader) -> Result<()> {
    let details = match reader.u16()? {
        // NULL, RSAES
        TPM_ALG_NULL | 0x0015 => 0,
        // RSASSA, RSAPSS, OAEP, ECDSA, ECDH, SM2, ECSCHNORR, ECMQV: a hash algorithm
        0x0014 | 0x0016 | 0x0017 | 0x0018 | 0x0019 | 0x001B | 0x001C | 0x001D => 2,
        // ECDAA: a hash algorithm and a counter
        0x001A => 4,
        _ => {
            return Err(PasskiError::InvalidAttestation(
                "Unsupported TPM key scheme".to_string(),
            ));
        }
    };
    reader.take(details)?;
    Ok(())
}

/// Skips a `TPMT_KDF_SCHEME`. Any scheme other than NULL carries a hash algorithm.
fn skip_tpm_kdf(reader: &mut BeReader) -> Result<()> {
    if reader.u16()? != TPM_ALG_NULL {
        reader.take(2)?;
    }
    Ok(())
}

/// Maps a TPM `curveID` to the COSE curve id.
fn cose_curve_for_tpm(curve_id: u16) -> Result<i64> {
    match curve_id {
        0x0003 => Ok(1), // NIST P-256
        0x0004 => Ok(2), // NIST P-384
        0x0005 => Ok(3), // NIST P-521
        _ => Err(PasskiError::InvalidAttestation(
            "Unsupported TPM curve".to_string(),
        )),
    }
}

/// Parses a `TPMT_PUBLIC`, returning the name algorithm id and the public key.
pub(crate) fn parse_tpmt_public(pub_area: &[u8]) -> Result<(u16, PublicKey)> {
    let mut reader = BeReader::new(pub_area);
    let key_type = reader.u16()?;
    let name_alg = reader.u16()?;
    reader.u32()?; // objectAttributes
    reader.sized_u16()?; // authPolicy

    let key = match key_type {
        0x0001 => {
            // TPMS_RSA_PARMS
            skip_tpm_symmetric(&mut reader)?;
            skip_tpm_scheme(&mut reader)?;
            reader.u16()?; // keyBits
            let exponent = reader.u32()?;
            let modulus = reader.sized_u16()?;
            let exponent = if exponent == 0 { 65537 } else { exponent };
            PublicKey::Rsa {
                n: modulus.to_vec(),
                e: strip_leading_zeros(&exponent.to_be_bytes()).to_vec(),
            }
        }
        0x0023 => {
            // TPMS_ECC_PARMS
            skip_tpm_symmetric(&mut reader)?;
            skip_tpm_scheme(&mut reader)?;
            let crv = cose_curve_for_tpm(reader.u16()?)?;
            skip_tpm_kdf(&mut reader)?;
            let x = reader.sized_u16()?.to_vec();
            let y = reader.sized_u16()?.to_vec();
            PublicKey::Ec { crv, x, y }
        }
        _ => {
            return Err(PasskiError::InvalidAttestation(
                "Unsupported TPM key type".to_string(),
            ));
        }
    };

    reader.finish()?;
    Ok((name_alg, key))
}

/// Parses a `TPMS_ATTEST` holding a `TPMS_CERTIFY_INFO`, returning
/// `(magic, type, extraData, attested name)`.
pub(crate) fn parse_tpms_attest(cert_info: &[u8]) -> Result<(u32, u16, Vec<u8>, Vec<u8>)> {
    let mut reader = BeReader::new(cert_info);
    let magic = reader.u32()?;
    let attest_type = reader.u16()?;
    reader.sized_u16()?; // qualifiedSigner
    let extra_data = reader.sized_u16()?.to_vec();
    reader.take(17)?; // TPMS_CLOCK_INFO (8 + 4 + 4 + 1)
    reader.take(8)?; // firmwareVersion
    let name = reader.sized_u16()?.to_vec(); // attested TPMS_CERTIFY_INFO name
    reader.sized_u16()?; // qualifiedName
    reader.finish()?;
    Ok((magic, attest_type, extra_data, name))
}

/// Computes a TPM Name, how a TPM refers to a key: the 2-byte hash algorithm id followed
/// by the digest of the key's `pub_area` under it.
fn tpm_name(name_alg: u16, pub_area: &[u8]) -> Result<Vec<u8>> {
    let digest = match name_alg {
        0x000B => Sha256::digest(pub_area).to_vec(),
        0x000C => Sha384::digest(pub_area).to_vec(),
        _ => {
            return Err(PasskiError::InvalidAttestation(
                "Unsupported TPM name algorithm".to_string(),
            ));
        }
    };
    let mut name = name_alg.to_be_bytes().to_vec();
    name.extend_from_slice(&digest);
    Ok(name)
}

/// A cursor over big-endian TPM structures.
struct BeReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BeReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| {
                PasskiError::InvalidAttestation("Truncated TPM structure".to_string())
            })?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads a TPM2B buffer: a `u16` length followed by that many bytes.
    fn sized_u16(&mut self) -> Result<&'a [u8]> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    /// Fails if any bytes are left, which would mean the structure was not what it claimed.
    fn finish(&self) -> Result<()> {
        if self.pos != self.bytes.len() {
            return Err(PasskiError::InvalidAttestation(
                "Trailing bytes after TPM structure".to_string(),
            ));
        }
        Ok(())
    }
}

// Minimal DER reader for the structures the typed x509-cert API does not cover.

/// A cursor over DER elements, each a tag, a length, then that many bytes.
struct DerReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Reads one element, returning `(class, constructed, tag number, content)`.
    fn read_tlv(&mut self) -> Result<(u8, bool, u32, &'a [u8])> {
        let first = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PasskiError::InvalidAttestation("Truncated DER element".to_string()))?;
        self.pos += 1;
        let class = first & 0xC0;
        let constructed = first & 0x20 != 0;

        let mut tag_number = (first & 0x1F) as u32;
        if tag_number == 0x1F {
            // Tags above 30 continue in following bytes, 7 bits each, with the top bit marking
            // "more to come".
            tag_number = 0;
            loop {
                let byte = *self.bytes.get(self.pos).ok_or_else(|| {
                    PasskiError::InvalidAttestation("Truncated DER tag".to_string())
                })?;
                self.pos += 1;
                tag_number = (tag_number << 7) | (byte & 0x7F) as u32;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }

        let first_len = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PasskiError::InvalidAttestation("Truncated DER length".to_string()))?;
        self.pos += 1;
        // Lengths under 128 fit in the byte itself; longer ones state how many bytes follow.
        let len = if first_len & 0x80 == 0 {
            first_len as usize
        } else {
            let count = (first_len & 0x7F) as usize;
            let mut len = 0usize;
            for _ in 0..count {
                let byte = *self.bytes.get(self.pos).ok_or_else(|| {
                    PasskiError::InvalidAttestation("Truncated DER length".to_string())
                })?;
                self.pos += 1;
                len = (len << 8) | byte as usize;
            }
            len
        };

        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| {
                PasskiError::InvalidAttestation("DER length exceeds buffer".to_string())
            })?;
        let content = &self.bytes[self.pos..end];
        self.pos = end;
        Ok((class, constructed, tag_number, content))
    }

    /// Reads one element and returns its complete encoding, header included.
    fn read_element(&mut self) -> Result<&'a [u8]> {
        let start = self.pos;
        self.read_tlv()?;
        Ok(&self.bytes[start..self.pos])
    }

    fn read_sequence(&mut self) -> Result<DerReader<'a>> {
        Ok(DerReader::new(self.read_sequence_bytes()?))
    }

    fn read_sequence_bytes(&mut self) -> Result<&'a [u8]> {
        let (class, constructed, tag, content) = self.read_tlv()?;
        if class != 0x00 || !constructed || tag != 0x10 {
            return Err(PasskiError::InvalidAttestation(
                "Expected DER SEQUENCE".to_string(),
            ));
        }
        Ok(content)
    }

    fn read_set(&mut self) -> Result<DerReader<'a>> {
        let (class, constructed, tag, content) = self.read_tlv()?;
        if class != 0x00 || !constructed || tag != 0x11 {
            return Err(PasskiError::InvalidAttestation(
                "Expected DER SET".to_string(),
            ));
        }
        Ok(DerReader::new(content))
    }

    fn read_integer(&mut self) -> Result<&'a [u8]> {
        let (class, constructed, tag, content) = self.read_tlv()?;
        if class != 0x00 || constructed || tag != 0x02 {
            return Err(PasskiError::InvalidAttestation(
                "Expected DER INTEGER".to_string(),
            ));
        }
        Ok(content)
    }

    fn read_integer_value(&mut self) -> Result<i64> {
        let content = self.read_integer()?;
        if content.is_empty() || content.len() > 8 {
            return Err(PasskiError::InvalidAttestation(
                "Unsupported DER INTEGER width".to_string(),
            ));
        }
        let mut value = if content[0] & 0x80 != 0 { -1i64 } else { 0i64 };
        for &byte in content {
            value = (value << 8) | byte as i64;
        }
        Ok(value)
    }

    fn read_octet_string(&mut self) -> Result<&'a [u8]> {
        let (class, constructed, tag, content) = self.read_tlv()?;
        if class != 0x00 || constructed || tag != 0x04 {
            return Err(PasskiError::InvalidAttestation(
                "Expected DER OCTET STRING".to_string(),
            ));
        }
        Ok(content)
    }

    fn skip(&mut self) -> Result<()> {
        self.read_tlv()?;
        Ok(())
    }

    /// Returns the next context-tagged field as `(tag number, content)`, skipping anything else.
    /// `None` at the end of the buffer.
    fn next_context_field(&mut self) -> Result<Option<(u32, &'a [u8])>> {
        while self.pos < self.bytes.len() {
            let (class, _, tag, content) = self.read_tlv()?;
            if class == 0x80 {
                return Ok(Some((tag, content)));
            }
        }
        Ok(None)
    }

    fn next_integer_value(&mut self) -> Result<Option<i64>> {
        if self.pos >= self.bytes.len() {
            return Ok(None);
        }
        Ok(Some(self.read_integer_value()?))
    }
}
