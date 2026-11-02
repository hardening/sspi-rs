use std::fmt;
use std::time::{Duration, SystemTime};

use picky_krb::constants::error_codes::KRB_AP_ERR_SKEW;
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{KrbResult, ResultExt, Ticket};
use picky_krb::messages::{AsRep, KdcReqBody, TgtReq};
use rand::rngs::{StdRng, SysRng};
use rand_core::SeedableRng as _;
use time::OffsetDateTime;

use crate::generator::{Generator, NetworkRequest, YieldPointLocal};
use crate::kerberos::client::extractors::{
    decrypt_as_rep, default_salt, extract_encryption_params_from_as_rep_with_salt, extract_preauth_hint,
};
use crate::kerberos::client::generators::{
    GenerateAsPaDataOptions, GenerateAsReqOptions, GenerateKeytabPaDataOptions, generate_as_req,
    generate_as_req_kdc_body, generate_nonce, nonce_matches,
};
use crate::kerberos::client::kdc::as_exchange::clock_offset_from_error;
use crate::kerberos::client::principal::{
    ClientPrincipalName, get_client_principal_name, get_client_principal_name_type, get_client_principal_realm,
};
use crate::kerberos::pa_datas::AsReqPaDataOptions;
use crate::kerberos::utils::serialize_message;
use secrecy::{ExposeSecret, SecretSlice, SecretString};

use crate::kerberos::{ServerProperties, TGT_SERVICE_NAME};
use crate::{ClientRequestFlags, CredentialsBuffers, Error, ErrorKind, Kerberos, KerberosConfig, Result};

/// A TGT of the service principal, for Kerberos user to user: the client asks the KDC for a
/// ticket encrypted with its session key. [`request_service_tgt`] gets one for any principal (a
/// user's, from their password): what the fields give is enough to write a credential cache.
#[derive(Clone)]
pub struct ServiceTgt {
    pub ticket: Ticket,
    pub session_key: SecretSlice<u8>,
    /// the encryption type of `session_key`
    pub key_type: i32,
    /// when the TGT expires
    pub end_time: SystemTime,
    pub realm: String,
    /// the client principal: its name type and components (in `realm`)
    pub client_name_type: i32,
    pub client_name: Vec<String>,
    /// the ticket flags, flag 0 (reserved) the most significant bit, as credential caches have it
    pub flags: u32,
    pub auth_time: SystemTime,
    pub start_time: Option<SystemTime>,
    pub renew_till: Option<SystemTime>,
}

/// A Kerberos time of a reply.
fn kerberos_time(t: &picky_krb::data_types::KerberosTime, what: &str) -> Result<SystemTime> {
    OffsetDateTime::try_from(t.0.clone())
        .map(SystemTime::from)
        .map_err(|e| Error::new(ErrorKind::InvalidToken, format!("TGT {what}: {e:?}")))
}

/// A small ASN.1 integer (a name or encryption type).
fn small_integer(i: &picky_asn1::wrapper::IntegerAsn1, what: &str) -> Result<i32> {
    let bytes = i.as_signed_bytes_be();
    if bytes.is_empty() || bytes.len() > 4 {
        return Err(Error::new(ErrorKind::InvalidToken, format!("TGT {what}: out of range")));
    }
    let fill = if bytes[0] & 0x80 != 0 { 0xff } else { 0 };
    let mut b = [fill; 4];
    b[4 - bytes.len()..].copy_from_slice(bytes);
    Ok(i32::from_be_bytes(b))
}

impl fmt::Debug for ServiceTgt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTgt")
            .field("realm", &self.realm)
            .field("client_name", &self.client_name)
            .field("end_time", &self.end_time)
            .finish_non_exhaustive()
    }
}

/// Gives the Kerberos server the TGT of its service principal for user to user, instead of an AS
/// exchange in each security context: a cache, refreshed when needed, shared by the contexts.
pub trait ServiceTgtProvider: Send + Sync + fmt::Debug {
    fn service_tgt(&self) -> Result<ServiceTgt>;
}

/// Asks the KDC of `credentials` for a TGT (an AS exchange), outside of any security context: for
/// a [`ServiceTgtProvider`]. The generator yields the network requests to the KDC.
pub fn request_service_tgt(
    config: KerberosConfig,
    credentials: CredentialsBuffers,
) -> Generator<'static, NetworkRequest, Result<Vec<u8>>, Result<ServiceTgt>> {
    Generator::new(move |mut yield_point| async move {
        // no authenticator to check: an AS exchange only
        let properties = ServerProperties::new(&[], None, Duration::from_secs(300), None, Default::default())?;
        let mut kerberos = Kerberos::new_server_from_config(config, properties)?;
        as_service_tgt(&mut kerberos, &credentials, &mut yield_point).await
    })
}

/// Requests the TGT ticket from KDC.
///
/// Basically, it performs the AS exchange (or asks the [`ServiceTgtProvider`]), saves the session
/// key, and returns the ticket.
pub(crate) async fn request_tgt(
    server: &mut Kerberos,
    credentials: Option<&CredentialsBuffers>,
    tgt_req: &TgtReq,
    yield_point: &mut YieldPointLocal,
) -> Result<Ticket> {
    let server_properties = server.server.as_ref().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidHandle,
            "Kerberos server properties are not initialized",
        )
    })?;
    let service_name = &server_properties.service_name;
    // the name components only: clients name the service as a host (NT-SRV-HST) as often as a
    // service instance (NT-SRV-INST), and by any of its principals
    if !server_properties.is_service_name(&tgt_req.server_name.0) {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            format!(
                "invalid ticket service name ({:?}): Kerberos server is configured for {:?}",
                tgt_req.server_name.0, service_name
            ),
        ));
    }

    let tgt = match (server_properties.tgt_provider.clone(), credentials) {
        (Some(provider), _) => provider.service_tgt()?,
        (None, Some(credentials)) => as_service_tgt(server, credentials, yield_point).await?,
        (None, None) => {
            return Err(Error::new(
                ErrorKind::IncompleteCredentials,
                "KRB5 U2U has been negotiated (requested by the client) but the user credentials are not preset in Kerberos server configuration",
            ));
        }
    };
    server.realm = Some(tgt.realm.clone());
    let server_props = server.server.as_mut().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidHandle,
            "Kerberos server properties are not initialized",
        )
    })?;
    server_props.ticket_decryption_key = Some(tgt.session_key);

    Ok(tgt.ticket)
}

/// The AS exchange of the service principal: its TGT.
async fn as_service_tgt(
    server: &mut Kerberos,
    credentials: &CredentialsBuffers,
    yield_point: &mut YieldPointLocal,
) -> Result<ServiceTgt> {
    // A keytab gives the long-term key of the service principal directly: the usual setup of a
    // host (computer) account, whose password nobody knows.
    let (username, password, realm, cname_type) = match credentials {
        CredentialsBuffers::AuthIdentity(auth_identity) => {
            let username = auth_identity.user.to_string();
            let domain = auth_identity.domain.to_string();
            let password = SecretString::from(auth_identity.password.expose_secret().as_ref().to_string());

            let realm = get_client_principal_realm(&username, &domain);
            let cname_type = get_client_principal_name_type(&username, &domain);

            (username, password, realm, cname_type)
        }
        #[cfg(feature = "scard")]
        CredentialsBuffers::SmartCard(_) => {
            return Err(Error::new(
                ErrorKind::UnsupportedPreAuth,
                "smart card credentials are not supported in Kerberos application server",
            ));
        }
        CredentialsBuffers::Keytab(keytab) => {
            // Same derivation as the Kerberos client.
            // A down-level name such as `TERMSRV/host.example.com` is sent as an `NT-PRINCIPAL` name
            // with two components. A UPN is sent as an `NT-ENTERPRISE` name, so write a service
            // principal in the down-level form.
            let ClientPrincipalName {
                name,
                realm_domain,
                name_type,
            } = get_client_principal_name(&keytab.principal);
            let realm = get_client_principal_realm(name, realm_domain);
            if realm.is_empty() {
                return Err(Error::new(ErrorKind::InvalidParameter, "keytab principal has no realm"));
            }

            (name.to_owned(), SecretString::default(), realm, name_type)
        }
    };
    server.realm = Some(realm.clone());

    let mut rand = StdRng::try_from_rng(&mut SysRng)?;
    let nonce = generate_nonce(&mut rand);
    let options = GenerateAsReqOptions {
        realm: &realm,
        username: &username,
        cname_type,
        snames: &[TGT_SERVICE_NAME, &realm],
        nonce,
        hostname: &server.config.client_computer_name,
        context_requirements: ClientRequestFlags::empty(),
    };
    let kdc_req_body = generate_as_req_kdc_body(&options)?;

    let pa_data_options = match credentials {
        CredentialsBuffers::AuthIdentity(auth_identity) => {
            let domain = auth_identity.domain.to_string();
            let salt = format!("{domain}{username}").into_bytes();

            AsReqPaDataOptions::AuthIdentity(GenerateAsPaDataOptions {
                password: &password,
                salt,
                enc_params: server.encryption_params.clone(),
                with_pre_auth: false,
            })
        }
        #[cfg(feature = "scard")]
        CredentialsBuffers::SmartCard(_) => {
            return Err(Error::new(
                ErrorKind::UnsupportedPreAuth,
                "smart card credentials are not supported in Kerberos application server",
            ));
        }
        CredentialsBuffers::Keytab(keytab) => AsReqPaDataOptions::Keytab(GenerateKeytabPaDataOptions {
            key: keytab.key.clone(),
            key_enctype: keytab.key_enctype.clone(),
            with_pre_auth: false,
        }),
    };

    let (as_rep, preauth_salt) = as_exchange(server, yield_point, &kdc_req_body, pa_data_options).await?;

    debug!("AS exchange finished successfully.");

    server.realm = Some(as_rep.0.crealm.0.to_string());

    let (encryption_type, salt) = extract_encryption_params_from_as_rep_with_salt(&as_rep, &preauth_salt)?;

    let encryption_type = CipherSuite::try_from(usize::from(encryption_type))?;
    server.encryption_params.encryption_type = Some(encryption_type.clone());

    // the long-term key the KDC encrypted the reply with
    let key = match credentials {
        CredentialsBuffers::Keytab(keytab) => keytab.key.clone(),
        _ => SecretSlice::from(
            encryption_type
                .cipher()
                .generate_key_from_password(password.expose_secret().as_bytes(), salt.as_bytes())?,
        ),
    };
    let part = decrypt_as_rep(&as_rep, key.expose_secret(), &server.encryption_params)?;
    // [3.1.5.  Receipt of KRB_AS_REP Message](https://www.rfc-editor.org/rfc/rfc4120#section-3.1.5)
    if !nonce_matches(&part.nonce.0, nonce) {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "AS-REP nonce does not match the AS-REQ nonce",
        ));
    }
    let flag_bytes = part.flags.0.0.as_bytes();
    let mut flags = [0u8; 4];
    // the first byte is the number of unused bits
    for (i, b) in flag_bytes.iter().skip(1).take(4).enumerate() {
        flags[i] = *b;
    }
    let cname = &as_rep.0.cname.0;

    Ok(ServiceTgt {
        ticket: as_rep.0.ticket.0.clone(),
        session_key: part.key.0.key_value.0.to_vec().into(),
        key_type: small_integer(&part.key.0.key_type.0, "key type")?,
        end_time: kerberos_time(&part.end_time.0, "end time")?,
        realm: as_rep.0.crealm.0.to_string(),
        client_name_type: small_integer(&cname.name_type.0, "client name type")?,
        client_name: cname.name_string.0.0.iter().map(|n| n.to_string()).collect(),
        flags: u32::from_be_bytes(flags),
        auth_time: kerberos_time(&part.auth_time.0, "auth time")?,
        start_time: part
            .start_time
            .0
            .as_ref()
            .map(|t| kerberos_time(&t.0, "start time"))
            .transpose()?,
        renew_till: part
            .renew_till
            .0
            .as_ref()
            .map(|t| kerberos_time(&t.0, "renew till"))
            .transpose()?,
    })
}

/// Performs the AS exchange as specified in [RFC 4120, section 3.1](https://www.rfc-editor.org/rfc/rfc4120#section-3.1).
///
/// On a KDC clock-skew error, retries pre-authentication once using the server
/// time in the error. The offset is kept on the client context for subsequent
/// TGS and AP authenticators; other errors are returned without retrying.
pub(crate) async fn as_exchange(
    client: &mut Kerberos,
    yield_point: &mut YieldPointLocal,
    kdc_req_body: &KdcReqBody,
    mut pa_data_options: AsReqPaDataOptions<'_>,
) -> Result<(AsRep, String)> {
    pa_data_options.with_pre_auth(false);
    let pa_datas = pa_data_options.generate(client.current_kdc_time()?)?;
    let as_req = generate_as_req(pa_datas, kdc_req_body.clone());

    let response = client.send(yield_point, &serialize_message(&as_req)?).await?;

    // first 4 bytes are message len. skipping them
    {
        if response.len() < 4 {
            return Err(Error::new(
                ErrorKind::InternalError,
                "the KDC reply message is too small: expected at least 4 bytes",
            ));
        }

        let mut d = picky_asn1_der::Deserializer::new_from_bytes(&response[4..]);
        let as_rep: KrbResult<AsRep> = KrbResult::deserialize(&mut d)?;

        let krb_error = match as_rep {
            Ok(as_rep) => {
                // [3.1.3.  Receipt of KRB_AS_REQ Message](https://www.rfc-editor.org/rfc/rfc4120#section-3.1.3)
                // If pre-authentication is not required, the KDC replies with the AS-REP right away.
                let salt = default_salt(&as_rep.0.crealm.0.to_string(), &as_rep.0.cname.0);
                return Ok((as_rep, salt));
            }
            Err(krb_error) => krb_error,
        };

        if let Some(hint) = extract_preauth_hint(
            &krb_error,
            kdc_req_body.realm.0.0.as_utf8(),
            kdc_req_body
                .cname
                .0
                .as_ref()
                .ok_or_else(|| Error::new(ErrorKind::InvalidParameter, "missing client name in AS-REQ"))?,
        )? {
            debug!("salt extracted successfully from the KRB_ERROR");

            pa_data_options.with_salt(hint.salt.into_bytes());
            // The KDC accepts the timestamp only in the key type of the account.
            if let Some(cipher_suite) = hint.cipher_suite {
                pa_data_options.with_encryption_type(cipher_suite);
            }
        }
    }

    pa_data_options.with_pre_auth(true);
    let mut retried_skew = false;
    loop {
        let pa_datas = pa_data_options.generate(client.current_kdc_time()?)?;
        let as_req = generate_as_req(pa_datas, kdc_req_body.clone());
        let response = client.send(yield_point, &serialize_message(&as_req)?).await?;
        let received_at = OffsetDateTime::now_utc();

        if response.len() < 4 {
            return Err(Error::new(
                ErrorKind::InternalError,
                "the KDC reply message is too small: expected at least 4 bytes",
            ));
        }

        // first 4 bytes are message len. skipping them
        let mut d = picky_asn1_der::Deserializer::new_from_bytes(&response[4..]);
        let as_rep: KrbResult<AsRep> = KrbResult::deserialize(&mut d)?;
        match as_rep {
            Ok(as_rep) => {
                return Ok((as_rep, String::from_utf8_lossy(pa_data_options.salt()).into_owned()));
            }
            Err(err) if !retried_skew && err.0.error_code.0 == KRB_AP_ERR_SKEW => {
                client.clock_offset = clock_offset_from_error(&err, received_at)?;
                retried_skew = true;
                debug!(offset = ?client.clock_offset, "Retrying AS exchange with KDC clock offset");
            }
            Err(err) => {
                error!(?err, "AS exchange error");
                return Err(err.into());
            }
        }
    }
}
