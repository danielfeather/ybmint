use anyhow::Ok;
use base64::{
    Engine, alphabet,
    engine::{self},
};
use cbor2::Value;
use fido2_rs::{
    credentials::{CoseType::ES256, Credential},
    device::DeviceList,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use webauthn_rs_proto::CreationChallengeResponse;

#[derive(Debug, Deserialize)]
struct TokenRes {
    access_token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    client_type: ClientDataType,
    challenge: String,
    origin: String,
    cross_origin: bool,
}

impl ClientData {
    pub fn new(challenge: String, origin: String) -> Self {
        ClientData {
            client_type: ClientDataType::default(),
            challenge,
            origin,
            cross_origin: false,
        }
    }
}

#[derive(Debug, Default, Serialize)]
enum ClientDataType {
    #[default]
    #[serde(rename = "webauthn.create")]
    WebAuthnCreate,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let client_id = std::env::var("CLIENT_ID")?;
    let client_secret = std::env::var("CLIENT_SECRET")?;
    let user_id = std::env::var("USER_ID")?;
    let tenant_id = std::env::var("TENANT_ID")?;

    let client = reqwest::Client::new();

    let params = [
        ("grant_type", "client_credentials"),
        ("scope", "https://graph.microsoft.com/.default"),
    ];

    let token: TokenRes = client
        .post(format!(
            "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        ))
        .form(&params)
        .basic_auth(client_id, Some(client_secret))
        .send()
        .await?
        .json()
        .await?;

    let creation_options: CreationChallengeResponse = client
        .get(format!("https://graph.microsoft.com/v1.0/users/{user_id}/authentication/fido2Methods/creationOptions"))
        .bearer_auth(&token.access_token)
        .send()
        .await?.json().await?;

    let mut devices = DeviceList::list_devices(1)?;

    let Some(device) = devices.next() else {
        println!("Could not find FIDO2 device");
        return Ok(());
    };

    let engine =
        base64::engine::GeneralPurpose::new(&alphabet::URL_SAFE, engine::general_purpose::NO_PAD);

    let client_data = ClientData::new(
        engine.encode(creation_options.public_key.challenge),
        format!("https://{}", creation_options.public_key.rp.id),
    );

    let client_data_json = serde_json::to_string(&client_data)?;

    let mut credential = Credential::new()?;

    credential.set_client_data(client_data_json.as_bytes())?;
    credential.set_rp(
        creation_options.public_key.rp.id,
        creation_options.public_key.rp.name,
    )?;
    credential.set_user(
        creation_options.public_key.user.id,
        creation_options.public_key.user.name,
        None,
        None,
    )?;
    credential.set_protection(fido2_rs::credentials::Protection::UvOptional)?;
    credential.set_attestation_format(fido2_rs::credentials::AttestationFormat::Packed)?;
    credential.set_cose_type(ES256)?;
    credential.set_rk(fido2_rs::credentials::Opt::True)?;

    let device = device.open()?;

    // PIN must be set if needed
    device.make_credential(&mut credential, None)?;

    let auth_data = credential.auth_data_raw().to_vec();
    let signature = credential.signature().to_vec();
    let certificate = credential.certificate().to_vec();

    let attestation_object = cbor2::cbor!({
        "fmt": "packed",
        "authData": cbor2::Value::Bytes(auth_data.clone()),
        "attStmt": { "alg": -7, "sig": cbor2::Value::Bytes(signature), "x5c": [ cbor2::Value::Bytes(certificate) ] }
    })?;

    let attestation_object = cbor2::to_vec(&attestation_object)?;

    let credential_id_base64 = engine.encode(credential.id());

    let cred_body = json!({
        "displayName": "Test Credential",
        "publicKeyCredential": {
            "id": credential_id_base64,
            "response": {
                "clientDataJSON": &engine.encode(client_data_json),
                "attestationObject": &engine.encode(attestation_object)
            },
            "clientExtensionResults": {}
        }
    });

    let credential: Value = client
        .post(format!(
            "https://graph.microsoft.com/v1.0/users/{user_id}/authentication/fido2Methods"
        ))
        .json(&cred_body)
        .bearer_auth(token.access_token)
        .send()
        .await?
        .json()
        .await?;

    println!("{credential:#?}");

    Ok(())
}
