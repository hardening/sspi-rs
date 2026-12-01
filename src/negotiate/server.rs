use std::mem;

use picky_krb::constants::gss_api::{ACCEPT_COMPLETE, ACCEPT_INCOMPLETE};
use picky_krb::gss_api::{NegTokenTarg, NegTokenTarg1};

use crate::builders::FilledAcceptSecurityContext;
use crate::generator::YieldPointLocal;
use crate::negotiate::extractors::{decode_initial_neg_init, negotiate_mech_type};
use crate::negotiate::generators::{generate_final_neg_token_targ, generate_neg_token_targ, generate_neg_token_targ_1};
use crate::negotiate::{GUEST_USERNAME, NegotiateState};
use crate::{
    AcceptSecurityContextResult, BufferType, ContextNames, Error, ErrorKind, Negotiate, NegotiatedProtocol, Result,
    SecurityBuffer, SecurityStatus, ServerRequestFlags, ServerResponseFlags, SspiImpl,
};

/// The inner token of a `NegTokenResp`, without the OCTET STRING header picky-asn1-der leaves on
/// it when the optional fields before `responseToken` (`negState`, `supportedMech`) are absent,
/// as FreeRDP sends them.
///
/// No mechanism token starts with an OCTET STRING (GSS-API tokens start with `0x60`, a raw AP-REQ
/// with `0x6e`, NTLM with `NTLMSSP`): a token that is exactly one OCTET STRING is unwrapped.
fn strip_spurious_octet_string(token: Vec<u8>) -> Vec<u8> {
    let inner_start = match token.as_slice() {
        [0x04, len, ..] if *len < 0x80 => Some((2, usize::from(*len))),
        [0x04, 0x81, len, ..] => Some((3, usize::from(*len))),
        [0x04, 0x82, hi, lo, ..] => Some((4, usize::from(*hi) << 8 | usize::from(*lo))),
        _ => None,
    };
    match inner_start {
        Some((header, len)) if header + len == token.len() => token[header..].to_vec(),
        _ => token,
    }
}

/// What a client's first token is.
#[derive(Debug, PartialEq, Eq)]
enum InitialToken {
    /// SPNEGO (a GSS-API token with the SPNEGO OID): mechanisms negotiated.
    Spnego,
    /// A Kerberos token without SPNEGO (a GSS-API token with a Kerberos OID: krb5, MS krb5 or
    /// user to user), as a client with no other choice sends it.
    Kerberos,
    /// An NTLM NEGOTIATE_MESSAGE without SPNEGO (`NTLMSSP\0`), what Windows clients fall back to
    /// when they find no KDC (mstsc with a smart card, no Kerberos realm in reach).
    Ntlm,
    /// A Kerberos AP-REQ without its GSS-API header, as in DCE style.
    BareApReq,
    Unknown,
}

/// The DER encodings of the OIDs a GSS-API initial context token may start with ([RFC 2743] 3.1).
///
/// [RFC 2743]: https://www.rfc-editor.org/rfc/rfc2743#section-3.1
const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]; // 1.3.6.1.5.5.2
const KRB5_OIDS: [&[u8]; 3] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02], // 1.2.840.113554.1.2.2
    &[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02], // 1.2.840.48018.1.2.2 (MS krb5)
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x03], // 1.2.840.113554.1.2.2.3 (user to user)
];

/// Sorts a client's first token: Windows' Negotiate package accepts raw Kerberos and NTLM
/// tokens besides SPNEGO, and clients send them when they have no other choice.
fn classify_initial_token(token: &[u8]) -> InitialToken {
    if token.starts_with(b"NTLMSSP\0") {
        return InitialToken::Ntlm;
    }
    match token.first() {
        Some(0x60) => {}
        Some(0x6e) => return InitialToken::BareApReq,
        _ => return InitialToken::Unknown,
    }
    // [APPLICATION 0] length, then the mechanism's OID
    let rest = &token[1..];
    let header = match rest.first() {
        Some(len) if *len < 0x80 => 1,
        Some(len) => 1 + usize::from(len & 0x7f),
        None => return InitialToken::Unknown,
    };
    let Some([0x06, oid_len, oid @ ..]) = rest.get(header..) else {
        return InitialToken::Unknown;
    };
    let Some(oid) = oid.get(..usize::from(*oid_len)) else {
        return InitialToken::Unknown;
    };
    if oid == SPNEGO_OID {
        InitialToken::Spnego
    } else if KRB5_OIDS.contains(&oid) {
        InitialToken::Kerberos
    } else {
        InitialToken::Unknown
    }
}

/// The first step of a client that sends its mechanism's token without SPNEGO: the mechanism
/// takes it as it is, and its answers go back so ([`NegotiateState::Raw`]). No `mechListMIC`
/// exchange: there was no mechanism list to protect.
async fn accept_raw_initial(
    negotiate: &mut Negotiate,
    yield_point: &mut YieldPointLocal,
    builder: &mut FilledAcceptSecurityContext<'_, <Negotiate as SspiImpl>::CredentialsHandle>,
    kind: InitialToken,
) -> Result<AcceptSecurityContextResult> {
    match kind {
        InitialToken::Kerberos => {
            if !(negotiate.package_list.kerberos && negotiate.protocol.is_kerberos()) {
                return Err(Error::new(
                    ErrorKind::InvalidToken,
                    "the client sent a Kerberos token without SPNEGO, and Kerberos is not configured",
                ));
            }
        }
        InitialToken::Ntlm => {
            if !negotiate.package_list.ntlm {
                return Err(Error::new(
                    ErrorKind::InvalidToken,
                    "the client sent an NTLM token without SPNEGO (it found no Kerberos KDC?), and NTLM is not allowed",
                ));
            }
            if let NegotiatedProtocol::Kerberos(kerberos) = &negotiate.protocol {
                // as `negotiate_mech_type` falls back to NTLM
                negotiate.protocol = NegotiatedProtocol::Ntlm(crate::Ntlm::with_config(crate::ntlm::NtlmConfig {
                    client_computer_name: Some(kerberos.config.client_computer_name.clone()),
                }));
            }
        }
        InitialToken::Spnego | InitialToken::BareApReq | InitialToken::Unknown => {
            return Err(Error::new(ErrorKind::InvalidToken, "not a raw mechanism token"));
        }
    }
    debug!(protocol = ?kind, "The client's first token is its mechanism's, without SPNEGO");
    negotiate.mic_needed = false;
    let result = negotiate.protocol.accept_security_context(yield_point, builder).await?;
    negotiate.state = if matches!(result.status, SecurityStatus::Ok | SecurityStatus::CompleteNeeded) {
        NegotiateState::Ok
    } else {
        NegotiateState::Raw
    };
    Ok(result)
}

/// Performs one authentication step.
///
/// The user should call this function until it returns `SecurityStatus::Ok`.
#[instrument(ret, fields(protocol = negotiate.protocol_name()), skip_all)]
pub(crate) async fn accept_security_context(
    negotiate: &mut Negotiate,
    yield_point: &mut YieldPointLocal,
    mut builder: FilledAcceptSecurityContext<'_, <Negotiate as SspiImpl>::CredentialsHandle>,
) -> Result<AcceptSecurityContextResult> {
    if matches!(negotiate.protocol, NegotiatedProtocol::Pku2u(_)) {
        return negotiate
            .protocol
            .accept_security_context(yield_point, &mut builder)
            .await;
    }

    // A mechanism's token without SPNEGO: the exchange stays without it
    if negotiate.state == NegotiateState::Initial {
        let kind = {
            let input = builder
                .input
                .as_ref()
                .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "input buffers must be specified"))?;
            classify_initial_token(&SecurityBuffer::find_buffer(input, BufferType::Token)?.buffer)
        };
        match kind {
            InitialToken::Kerberos | InitialToken::Ntlm => {
                return accept_raw_initial(negotiate, yield_point, &mut builder, kind).await;
            }
            InitialToken::BareApReq => {
                return Err(Error::new(
                    ErrorKind::InvalidToken,
                    "the client sent a Kerberos AP-REQ without its GSS-API header (DCE style), which is not supported",
                ));
            }
            InitialToken::Spnego | InitialToken::Unknown => {}
        }
    }
    if negotiate.state == NegotiateState::Raw {
        let result = negotiate
            .protocol
            .accept_security_context(yield_point, &mut builder)
            .await?;
        if matches!(result.status, SecurityStatus::Ok | SecurityStatus::CompleteNeeded) {
            negotiate.state = NegotiateState::Ok;
        }
        return Ok(result);
    }

    let input = builder
        .input
        .as_mut()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "input buffers must be specified"))?;

    let input_token = SecurityBuffer::find_buffer_mut(input, BufferType::Token)?;

    let status = match negotiate.state {
        NegotiateState::Initial => {
            let (mech_token, mech_types) = decode_initial_neg_init(&input_token.buffer)?;
            let (mech_type, mech_index) = negotiate_mech_type(&mech_types, negotiate)?;
            negotiate.mech_types = picky_asn1_der::to_vec(&mech_types)?;

            let mut status = SecurityStatus::ContinueNeeded;

            let encoded_neg_token_targ = if mech_index != 0 {
                // The selected mech type is not the most preferred one by client, so MIC token exchange is required according to RFC 4178.
                //
                // [RFC 4178 5. Processing of mechListMIC](https://www.rfc-editor.org/rfc/rfc4178.html#section-5):
                // > if the accepted mechanism is the most preferred mechanism of both the initiator and the acceptor,
                // > then the MIC token exchange is OPTIONAL.
                // > In all other cases, MIC tokens MUST be exchanged after the mechanism context is fully established.
                // > ...Note that the MIC token exchange is required if a mechanism other than
                // > the initiator's first choice is chosen.
                negotiate.mic_needed = true;
                negotiate.mic_verified = false;

                negotiate.state = NegotiateState::InProgress;

                // The selected mech type is not the most preferred one by client, so we cannot use the token sent by the client.
                picky_asn1_der::to_vec(&generate_neg_token_targ(ACCEPT_INCOMPLETE.to_vec(), mech_type, None)?)?
            } else {
                // The selected mech type is the most preferred one by client.
                if negotiate.protocol.is_ntlm() {
                    // [MS-SPNG](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-spng/f377a379-c24f-4a0f-a3eb-0d835389e28a):
                    // > If NTLM authentication is most preferred by the client and the server, and the client includes a MIC
                    // > in AUTHENTICATE_MESSAGE ([MS-NLMP] section 2.2.1.3), then the mechListMIC field becomes
                    // > mandatory in order for the authentication to succeed.
                    //
                    // We always include NTLM MIC token inside AUTHENTICATE_MESSAGE. So, we need to perform
                    // SPNEGO `mechListMIC` exchange.
                    negotiate.mic_needed = true;
                    negotiate.mic_verified = false;
                } else {
                    // So, MIC exchange is not needed and we can use the token sent by the client.
                    negotiate.mic_needed = false;
                }

                let (response_token, neg_result) = if let Some(mut mech_token) = mech_token {
                    input_token.buffer = mem::take(&mut mech_token);

                    let result = negotiate
                        .protocol
                        .accept_security_context(yield_point, &mut builder)
                        .await?;

                    let neg_result =
                        if result.status == SecurityStatus::Ok || result.status == SecurityStatus::CompleteNeeded {
                            if !negotiate.mic_needed || negotiate.mic_verified {
                                negotiate.state = NegotiateState::Ok;
                                status = SecurityStatus::Ok;

                                ACCEPT_COMPLETE
                            } else {
                                negotiate.state = NegotiateState::VerifyMic;

                                ACCEPT_INCOMPLETE
                            }
                        } else {
                            negotiate.state = NegotiateState::InProgress;

                            ACCEPT_INCOMPLETE
                        };

                    let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;

                    (Some(mem::take(&mut output_token.buffer)), neg_result)
                } else {
                    (None, ACCEPT_INCOMPLETE)
                };

                picky_asn1_der::to_vec(&generate_neg_token_targ(
                    neg_result.to_vec(),
                    mech_type,
                    response_token,
                )?)?
            };

            let is_kerberos_u2u = if let NegotiatedProtocol::Kerberos(kerberos) = &negotiate.protocol {
                kerberos.krb5_user_to_user
            } else {
                false
            };
            if is_kerberos_u2u || builder.context_requirements.contains(ServerRequestFlags::USE_DCE_STYLE) {
                negotiate.mic_needed = true;
                negotiate.mic_verified = false;
            }

            let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;
            output_token.buffer = encoded_neg_token_targ;

            status
        }
        NegotiateState::InProgress => {
            let neg_token_targ: NegTokenTarg1 = picky_asn1_der::from_bytes(&input_token.buffer)?;
            let NegTokenTarg {
                neg_result,
                supported_mech: _,
                response_token,
                mech_list_mic,
            } = neg_token_targ.0;

            let input_token = SecurityBuffer::find_buffer_mut(input, BufferType::Token)?;
            let token = response_token.0.map(|token| strip_spurious_octet_string(token.0.0));
            if let Some(token) = token {
                input_token.buffer = token;
            } else {
                input_token.buffer.clear();
            }

            let mut result = negotiate
                .protocol
                .accept_security_context(yield_point, &mut builder)
                .await?;

            if result.status == SecurityStatus::Ok || result.status == SecurityStatus::CompleteNeeded {
                let mech_list_mic = mech_list_mic.0.map(|token| token.0.0);
                if mech_list_mic.is_some() && negotiate.mic_needed {
                    negotiate.set_auth_identity()?;
                    negotiate.verify_mic_token(mech_list_mic.as_deref())?;

                    negotiate.mic_verified = true;
                }

                if negotiate.mic_needed
                    && mech_list_mic.is_none()
                    && neg_result.0.as_ref().map(|neg_result| neg_result.0.0.as_slice()) == Some(&ACCEPT_COMPLETE)
                {
                    // We should skip `mechListMIC` exchange when the client tries guest logon.
                    let ContextNames { username } = negotiate.protocol.query_context_names()?;

                    if !username.inner().eq_ignore_ascii_case(GUEST_USERNAME) {
                        return Err(Error::new(
                            ErrorKind::InvalidToken,
                            "the client skipped `mechListMIC` exchange, but it is required for non-guest logon",
                        ));
                    }

                    negotiate.mic_needed = false;
                }

                let neg_result = if !negotiate.mic_needed || negotiate.mic_verified {
                    negotiate.state = NegotiateState::Ok;
                    result.status = SecurityStatus::Ok;

                    ACCEPT_COMPLETE.to_vec()
                } else {
                    negotiate.state = NegotiateState::VerifyMic;
                    result.status = SecurityStatus::ContinueNeeded;

                    ACCEPT_INCOMPLETE.to_vec()
                };

                prepare_neg_token(neg_result, negotiate, &mut builder)?;
            } else {
                // Wrap in a NegToken.
                let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;

                let spnego_token =
                    picky_asn1_der::to_vec(&generate_neg_token_targ_1(Some(mem::take(&mut output_token.buffer))))?;

                output_token.buffer = spnego_token;
            }

            result.status
        }
        NegotiateState::VerifyMic => {
            if !negotiate.mic_verified && negotiate.mic_needed {
                let neg_token_targ: NegTokenTarg1 = picky_asn1_der::from_bytes(&input_token.buffer)?;
                let NegTokenTarg {
                    neg_result: _,
                    supported_mech: _,
                    response_token: _,
                    mech_list_mic,
                } = neg_token_targ.0;

                let mech_list_mic = mech_list_mic.0.map(|token| token.0.0);
                if mech_list_mic.is_some() {
                    negotiate.set_auth_identity()?;
                    negotiate.verify_mic_token(mech_list_mic.as_deref())?;

                    // The server has already sent the `mechListMIC`, so we don't need to generate it again.
                    negotiate.mic_needed = false;
                    prepare_neg_token(ACCEPT_COMPLETE.to_vec(), negotiate, &mut builder)?;
                } else {
                    return Err(Error::new(
                        ErrorKind::InvalidToken,
                        "mech_list_mic is not present in SPNEGO message",
                    ));
                }
            }

            negotiate.state = NegotiateState::Ok;

            SecurityStatus::Ok
        }
        NegotiateState::Ok => {
            return Err(Error::new(
                ErrorKind::OutOfSequence,
                "accept_security_context called after negotiation completed",
            ));
        }
        NegotiateState::Raw => unreachable!("a raw exchange is handled above"),
    };

    Ok(AcceptSecurityContextResult {
        status,
        flags: ServerResponseFlags::empty(),
        expiry: None,
    })
}

fn prepare_neg_token(
    neg_result: Vec<u8>,
    negotiate: &mut Negotiate,
    builder: &mut FilledAcceptSecurityContext<'_, <Negotiate as SspiImpl>::CredentialsHandle>,
) -> Result<()> {
    let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;

    let response_token = if !output_token.buffer.is_empty() {
        Some(mem::take(&mut output_token.buffer))
    } else {
        None
    };

    let mic = if negotiate.mic_needed {
        Some(
            negotiate
                .protocol
                .generate_mic_token(&negotiate.mech_types, crate::private::Sealed)?,
        )
    } else {
        None
    };

    let neg_token_targ = generate_final_neg_token_targ(neg_result, response_token, mic);

    let encoded_final_neg_token_targ = picky_asn1_der::to_vec(&neg_token_targ)?;

    output_token.buffer = encoded_final_neg_token_targ;

    Ok(())
}

#[cfg(test)]
mod tests {
    use picky_krb::gss_api::NegTokenTarg1;

    use super::{InitialToken, classify_initial_token, strip_spurious_octet_string};

    #[test]
    fn initial_tokens_are_told_apart() {
        // mstsc's first CredSSP token with a smart card and no KDC in reach: a raw NEGOTIATE_MESSAGE
        let ntlm = b"NTLMSSP\0\x01\x00\x00\x00\xb7\x82\x08\xe2";
        assert_eq!(classify_initial_token(ntlm), InitialToken::Ntlm);
        // SPNEGO: [APPLICATION 0] { 1.3.6.1.5.5.2, ... }
        let spnego = [0x60, 0x0a, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x00];
        assert_eq!(classify_initial_token(&spnego), InitialToken::Spnego);
        // GSS-API Kerberos: [APPLICATION 0] { 1.2.840.113554.1.2.2, 01 00, AP-REQ }
        let krb5 = [
            0x60, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00, 0x6e, 0x00,
        ];
        assert_eq!(classify_initial_token(&krb5), InitialToken::Kerberos);
        // the MS krb5 OID, and a long-form length
        let mut ms_krb5 = vec![0x60, 0x82, 0x01, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
        ms_krb5.extend([0; 0xf5]);
        assert_eq!(classify_initial_token(&ms_krb5), InitialToken::Kerberos);
        // user to user
        let u2u = [0x60, 0x0c, 0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x03];
        assert_eq!(classify_initial_token(&u2u), InitialToken::Kerberos);
        // a bare AP-REQ, and what is none of these
        assert_eq!(classify_initial_token(&[0x6e, 0x82, 0x01, 0x00]), InitialToken::BareApReq);
        assert_eq!(classify_initial_token(&[0x60, 0x03, 0x06, 0x01, 0x2a]), InitialToken::Unknown);
        assert_eq!(classify_initial_token(&[0x60, 0x05, 0x06, 0x09, 0x2a]), InitialToken::Unknown);
        assert_eq!(classify_initial_token(&[0x30, 0x00]), InitialToken::Unknown);
        assert_eq!(classify_initial_token(&[]), InitialToken::Unknown);
    }

    #[test]
    fn response_token_without_neg_state() {
        // NegTokenResp { responseToken [2] OCTET STRING { 60 03 01 02 03 } }, as FreeRDP sends it
        let resp = [
            0xa1, 0x0b, 0x30, 0x09, 0xa2, 0x07, 0x04, 0x05, 0x60, 0x03, 0x01, 0x02, 0x03,
        ];
        let targ: NegTokenTarg1 = picky_asn1_der::from_bytes(&resp).unwrap();
        let token = targ.0.response_token.0.unwrap().0.0;
        assert_eq!(strip_spurious_octet_string(token), [0x60, 0x03, 0x01, 0x02, 0x03]);

        // tokens left as they are
        assert_eq!(strip_spurious_octet_string(vec![0x60, 0x01, 0x00]), [0x60, 0x01, 0x00]);
        assert_eq!(strip_spurious_octet_string(vec![0x04, 0x05, 0x01]), [0x04, 0x05, 0x01]);
        let mut long = vec![0x04, 0x82, 0x01, 0x00];
        long.extend([0x60; 0x100]);
        assert_eq!(strip_spurious_octet_string(long).len(), 0x100);
    }
}
