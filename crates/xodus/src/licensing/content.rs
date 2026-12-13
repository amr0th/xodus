use std::collections::HashMap;

use base64::prelude::*;
use xal::cvlib::CorrelationVector;
//use xal::extensions::CorrelationVectorReqwestBuilder;

use crate::licensing::utils;
use crate::models::devicecredential::License;
use crate::models::licensing::{
    DeviceContext, LicenseContent, LicenseContentRequest, LicenseContentResponse,
    LicenseTokenRequest, LicenseTokenResponse, LicenseUserIdentity,
};

#[derive(Debug, thiserror::Error)]
pub enum LicenseContentError {
    #[error("invalid licensing response")]
    InvalidResponse,
    #[error("request error: {0}")]
    Request(#[from] reqwest::Error),

    /// Licensing answered with an error status instead of a licence, for
    /// example 401 when it does not accept the device ticket.
    #[error("licensing refused the request: HTTP {status}{}", reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default())]
    Refused {
        status: reqwest::StatusCode,
        reason: Option<String>,
    },

    /// The account has no entitlement for the requested content (not owned, or
    /// not covered by the account's current subscription tier).
    #[error("not entitled to this content: {description}")]
    NotEntitled { description: String },
}

const LICENSING_USER_AGENT: &str =
    "XboxLm-PC/Microsoft.GamingServices_32.107.4002.0_x64__8wekyb3d8bbwe";

/// A licensing request authorized by the MSA device ticket. The ticket goes
/// out in the Store's compact form: licensing answers 401 to the `d=` form
/// that delegationcompact tickets are stored in.
fn licensing_post(
    client: &reqwest::Client,
    url: &str,
    device_ms_token: String,
) -> reqwest::RequestBuilder {
    client
        .post(url)
        .header("from", "XboxLicenseManager")
        .header(
            "Authorization",
            crate::licensing::store_ticket::device_ticket(device_ms_token),
        )
        .header("user-agent", LICENSING_USER_AGENT)
}

/// Fail on an error status before the body is decoded as a licence, so the
/// caller sees "HTTP 401 (InvalidDeviceToken)" rather than a decoding error.
async fn accepted(response: reqwest::Response) -> Result<reqwest::Response, LicenseContentError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    Err(LicenseContentError::Refused {
        status,
        reason: refusal_reason(&body),
    })
}

/// The service's error code, without echoing the rest of the body.
fn refusal_reason(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let code = |v: &serde_json::Value| v.get("code")?.as_str().map(str::to_owned);
    value
        .get("innererror")
        .and_then(code)
        .or_else(|| code(&value))
        .filter(|c| !c.is_empty() && c.len() <= 64 && c.chars().all(|c| c.is_ascii_alphanumeric()))
}

// we might need a bump in xal-rs concerning reqwest,
// that might block us from using the correlationvector extension
pub async fn get_license_content(
    client: &reqwest::Client,
    device_ms_token: String,
    user_ms_token: String,
    ticket_reference: String,
    content_id: String,
    market: String,
) -> Result<(LicenseContent, License), LicenseContentError> {
    let cv = CorrelationVector::new();
    let response = licensing_post(
        client,
        "https://licensing.mp.microsoft.com/v7.0/licenses/content",
        device_ms_token,
    )
    .header("MS-CV", cv.to_string())
    .json(&LicenseContentRequest {
        content_id,
        market,
        client_challenge: "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0idXRmLTgiID8+PENsaWVudENoYWxsZW5nZSB4bWxuczp4c2k9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvWE1MU2NoZW1hLWluc3RhbmNlIiB4bWxuczp4c2Q9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvWE1MU2NoZW1hIiB4bWxucz0iaHR0cDovL3NjaGVtYXMubWljcm9zb2Z0LmNvbS9vbmVzdG9yZS9zZWN1cml0eS9ta21zL0xpY1JlcS92MSIgVmVyc2lvbj0iMiI+PExpY2Vuc2VQcm90b2NvbFZlcnNpb24+NTwvTGljZW5zZVByb3RvY29sVmVyc2lvbj48U2lnbmluZ0tleVZlcnNpb24+MTwvU2lnbmluZ0tleVZlcnNpb24+PENsaWVudFZlcnNpb24+MjwvQ2xpZW50VmVyc2lvbj48L0NsaWVudENoYWxsZW5nZT4=".into(),
        concurrency_mode: "Rude".into(),
        license_version: 4,
        need_key: true,
        key_only: true,
        device_context: DeviceContext::default(),
        users: HashMap::from_iter(
            [(utils::generate_suid(),
            vec![LicenseUserIdentity {
                identity_type: "Msa".to_string(),
                identity_value: crate::licensing::store_ticket::user_ticket(user_ms_token),
                local_ticket_reference: ticket_reference,
            }])],
        ),
    })
    .send()
    .await?;

    let content_res = accepted(response)
        .await?
        .json::<LicenseContentResponse>()
        .await?;
    let content = match content_res {
        LicenseContentResponse::Success { license } => license,
        LicenseContentResponse::SatisfactionFailure {
            satisfaction_failure,
        } => {
            return Err(LicenseContentError::NotEntitled {
                description: satisfaction_failure.description,
            });
        }
    };
    let license = &content
        .keys
        .first()
        .ok_or(LicenseContentError::InvalidResponse)?
        .value;
    let license = BASE64_STANDARD
        .decode(license)
        .map_err(|_| LicenseContentError::InvalidResponse)?;
    let license = quick_xml::de::from_str::<License>(
        std::str::from_utf8(&license).map_err(|_| LicenseContentError::InvalidResponse)?,
    )
    .map_err(|_| LicenseContentError::InvalidResponse)?;
    Ok((content, license))
}

pub async fn get_license_token(
    client: &reqwest::Client,
    device_ms_token: String,
    user_ms_token: String,
    ticket_reference: String,
    parent_product_id: String,
    products: Vec<String>,
    custom_developer_string: String,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = licensing_post(
        client,
        "https://licensing.mp.microsoft.com/v8.0/licenseToken",
        device_ms_token,
    )
    .json(&LicenseTokenRequest {
        parent_product_id,
        enforce_sellable_by: true,
        related_product_ids: products,
        custom_developer_string,
        beneficiaries: vec![LicenseUserIdentity {
            identity_type: "Msa".to_string(),
            identity_value: crate::licensing::store_ticket::user_ticket(user_ms_token),
            local_ticket_reference: ticket_reference,
        }],
    })
    .send()
    .await?;

    let token_resp: LicenseTokenResponse = accepted(response).await?.json().await?;

    Ok(token_resp.license_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delegation_device_ticket_is_sent_bare() {
        let request = licensing_post(
            &reqwest::Client::new(),
            "https://licensing.invalid/",
            "d=synthetic+/payload==".into(),
        )
        .build()
        .unwrap();
        assert_eq!(
            request.headers()["Authorization"],
            "synthetic+/payload=="
        );
    }

    #[test]
    fn a_compact_device_ticket_is_sent_unchanged() {
        let request = licensing_post(
            &reqwest::Client::new(),
            "https://licensing.invalid/",
            "t=synthetic&p=".into(),
        )
        .build()
        .unwrap();
        assert_eq!(request.headers()["Authorization"], "t=synthetic&p=");
    }

    #[test]
    fn a_refusal_reports_the_inner_error_code_only() {
        let body = r#"{"code":"Unauthorized","innererror":{"code":"InvalidDeviceToken","message":"The device token passed to collections is invalid.","source":"CollectionsFD"}}"#;
        assert_eq!(refusal_reason(body).as_deref(), Some("InvalidDeviceToken"));
        assert_eq!(
            refusal_reason(r#"{"code":"Unauthorized"}"#).as_deref(),
            Some("Unauthorized")
        );
        assert_eq!(refusal_reason(""), None);
        assert_eq!(refusal_reason(r#"{"code":"<script>"}"#), None);
    }
}
