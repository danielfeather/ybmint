use base64::{
    Engine, alphabet,
    engine::{self},
};
use cbor2::Value;
use fido2_rs::{
    credentials::{CoseType::ES256, Credential},
    device::DeviceList,
};
use http_body_util::Full;
use hyper::{Response, StatusCode, body::Bytes, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{convert::Infallible, net::SocketAddr};
use tokio::net::TcpListener;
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

    let engine =
        base64::engine::GeneralPurpose::new(&alphabet::URL_SAFE, engine::general_purpose::NO_PAD);

    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .build()?;

    let mut code_verifier: [u8; 32] = [0; 32];

    openssl::rand::rand_bytes(&mut code_verifier)?;

    let code_challenge = engine.encode(code_verifier);

    let addr = SocketAddr::from(([127, 0, 0, 1], 0));

    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    let redirect_uri = format!("http://localhost:{}/callback", local_addr.port());

    let params = [
        ("client_id", client_id.as_str()),
        ("response_type", "code"),
        ("code_challenge", code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("redirect_uri", redirect_uri.as_str()),
        ("scope", "https://graph.microsoft.com/.default"),
    ];

    let authorise_url =
        format!("https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize");

    let authorise_url = reqwest::Url::parse_with_params(&authorise_url, params)?;

    std::process::Command::new("open")
        .arg(authorise_url.as_str())
        .spawn()?;

    println!("Listening on {}", listener.local_addr()?);

    let mut code: Option<String> = None;

    // We start a loop to continuously accept incoming connections
    'conn: loop {
        let (stream, _) = listener.accept().await?;

        // Use an adapter to access something implementing `tokio::io` traits as if they implement
        // `hyper::rt` IO traits.
        let io = TokioIo::new(stream);

        if let Err(err) = http1::Builder::new()
            // `service_fn` converts our function in a `Service`
            .serve_connection(
                io,
                service_fn(async move |req: hyper::Request<hyper::body::Incoming>| -> Result<Response<Full<Bytes>>, Infallible> {

                    let uri = req.uri();

                    if uri.path() != "/callback" {
                        let mut response = Response::new(Full::new(Bytes::from("Not found")));

                        *response.status_mut() = StatusCode::NOT_FOUND;

                        return Ok(response);
                    }

                    let Some(query) = uri.query() else {
                        let mut response = Response::new(Full::new(Bytes::from("No auth code provided")));

                        *response.status_mut() = StatusCode::NOT_FOUND;

                        return Ok(response);
                    };

                    let url = url::Url::parse(&uri.to_string()).unwrap();

                    let Some((_, maybe_code)) = url.query_pairs().find(|pair| {
                        pair.0 == "code"
                    }) else {
                        let mut response = Response::new(Full::new(Bytes::from("No auth code provided")));

                        *response.status_mut() = StatusCode::NOT_FOUND;

                        return Ok(response);
                    };

                    code = Some(maybe_code.into_owned());

                    Ok(Response::new(Full::new(Bytes::from("Close this tab"))))
                }),
            )
            .await
        {
            eprintln!("Error serving connection: {:?}", err);
        }
    }

    drop(listener);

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
    device.make_credential(&mut credential, Some("4247"))?;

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
