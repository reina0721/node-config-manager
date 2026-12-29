use nodectl_kernel::DomainError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalLink {
    pub scheme: String,
    pub raw: String,
}

/// Strict syntactic validator for operator-supplied external share links.
pub fn parse_external_link(raw: &str) -> Result<ExternalLink, DomainError> {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(DomainError::validation("external link missing scheme"));
    };
    let lower = scheme.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" | "tuic"
    ) || rest.is_empty()
    {
        return Err(DomainError::validation("unsupported external link scheme"));
    }
    if trimmed.to_ascii_lowercase().contains("allowinsecure=1")
        || trimmed.to_ascii_lowercase().contains("allowinsecure=true")
    {
        return Err(DomainError::validation(
            "external link with allowInsecure is rejected",
        ));
    }
    Ok(ExternalLink {
        scheme: lower,
        raw: trimmed.to_owned(),
    })
}
