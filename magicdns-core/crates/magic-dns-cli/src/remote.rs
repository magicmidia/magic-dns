//! Remote mode: the Control Plane public API `/api/v1` with a Sanctum token (docs/08).

use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::{CliError, exit};

#[derive(Debug, Clone)]
pub struct Remote {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Remote {
    /// # Errors
    /// HTTP client construction failure.
    pub fn new(base: &str, token: String) -> Result<Self, CliError> {
        // reqwest is built with `rustls-no-provider`: install the process-wide provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| CliError::new(exit::GENERIC, e.to_string()))?;
        Ok(Self {
            http,
            base: format!("{}/api/v1", base.trim_end_matches('/')),
            token,
        })
    }

    /// # Errors
    /// See [`Remote::send`].
    pub async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Value, CliError> {
        self.send(self.http.get(self.url(path)).query(query)).await
    }

    /// # Errors
    /// See [`Remote::send`].
    pub async fn post<B: Serialize + Sync>(&self, path: &str, body: &B) -> Result<Value, CliError> {
        self.send(self.http.post(self.url(path)).json(body)).await
    }

    /// # Errors
    /// See [`Remote::send`].
    pub async fn delete(&self, path: &str) -> Result<Value, CliError> {
        self.send(self.http.delete(self.url(path))).await
    }

    /// Percent-encodes every path segment (zone/node names come from the command line).
    fn url(&self, path: &str) -> String {
        let encoded: Vec<String> = path.split('/').map(encode_segment).collect();
        format!("{}{}", self.base, encoded.join("/"))
    }

    /// Sends the request; maps HTTP errors to exit codes (422 → validation, 409 → sync/state,
    /// transport → connectivity).
    ///
    /// # Errors
    /// Any non-2xx answer or transport failure.
    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value, CliError> {
        let request = request
            .bearer_auth(&self.token)
            .header("Accept", "application/json")
            .build()
            .map_err(|e| CliError::new(exit::GENERIC, e.to_string()))?;
        let (method, url) = (request.method().clone(), request.url().clone());
        crate::debug(2, || {
            let body = request
                .body()
                .and_then(reqwest::Body::as_bytes)
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            format!("{method} {url} body: {body}")
        });
        let started = std::time::Instant::now();
        let response = self.http.execute(request).await.map_err(|e| {
            CliError::new(
                exit::CONNECTIVITY,
                format!("control plane unreachable: {e}"),
            )
        })?;
        let status = response.status();
        crate::debug(1, || {
            format!(
                "{method} {url} → {status} ({} ms)",
                started.elapsed().as_millis()
            )
        });
        let body: Value = if status == reqwest::StatusCode::NO_CONTENT {
            Value::Null
        } else {
            response.json().await.unwrap_or(Value::Null)
        };
        crate::debug(2, || format!("response: {body}"));
        if status.is_success() {
            // Single API resources are wrapped as {"data": {...}}; lists keep their envelope.
            return Ok(match body {
                Value::Object(mut map)
                    if map.len() == 1 && map.get("data").is_some_and(Value::is_object) =>
                {
                    map.remove("data").unwrap_or(Value::Null)
                }
                other => other,
            });
        }
        let message = describe(&body).unwrap_or_else(|| status.to_string());
        let code = match status.as_u16() {
            422 => exit::VALIDATION,
            409 => exit::SYNC,
            _ => exit::GENERIC,
        };
        Err(CliError::new(
            code,
            format!("{} {message}", status.as_u16()),
        ))
    }
}

/// RFC 3986 unreserved characters pass through; everything else is `%XX`.
fn encode_segment(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `message` plus the first validation error of each field.
fn describe(body: &Value) -> Option<String> {
    let mut out = body.get("message")?.as_str()?.to_owned();
    if let Some(errors) = body.get("errors").and_then(Value::as_object) {
        for (field, list) in errors {
            if let Some(first) = list
                .as_array()
                .and_then(|l| l.first())
                .and_then(Value::as_str)
            {
                let _ = write!(out, "\n  {field}: {first}");
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_path_segments() {
        assert_eq!(encode_segment("corp.test."), "corp.test.");
        assert_eq!(encode_segment("a b/../x"), "a%20b%2F..%2Fx");
    }

    #[test]
    fn describes_validation_errors() {
        let body = serde_json::json!({"message": "invalid", "errors": {"content": ["bad AAAA"]}});
        assert_eq!(
            describe(&body).expect("text"),
            "invalid\n  content: bad AAAA"
        );
    }
}
