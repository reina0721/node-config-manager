/// Deterministic secret redactor replacing raw and JSON-escaped secret literals.
pub fn redact_text(mut text: String, secrets: &[String]) -> String {
    let mut sensitive = Vec::new();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        sensitive.push(secret.clone());
        let encoded = serde_json::Value::String(secret.clone()).to_string();
        let escaped = &encoded[1..encoded.len() - 1];
        if escaped != secret {
            sensitive.push(escaped.to_owned());
        }
    }
    sensitive.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in sensitive {
        text = text.replace(&secret, "<redacted>");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_secret_first_including_json_escaped() {
        let out = redact_text(
            r#"token="abc\"def" short="abc""#.into(),
            &["abc".into(), "abc\"def".into()],
        );
        assert_eq!(out, r#"token="<redacted>" short="<redacted>""#);
    }
}
