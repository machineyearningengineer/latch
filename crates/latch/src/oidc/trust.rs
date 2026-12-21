//! IAM policy documents latch prints for a person to apply. Latch never
//! calls IAM itself: these are text, and the person decides where they go.

use serde_json::{Value, json};

use super::OidcError;

/// Name AWS gives the inline policy behind "Revoke active sessions".
pub const REVOKE_POLICY_NAME: &str = "AWSRevokeOlderSessions";

/// An IAM role ARN, split into the parts a trust policy needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleArn {
    pub partition: String,
    pub account: String,
    /// The role name, without its path.
    pub name: String,
    /// The IAM path: `/`, or `/team/` for `role/team/<name>`.
    pub path: String,
}

impl RoleArn {
    /// Accepts `arn:<aws|aws-cn|aws-us-gov>:iam::<12 digits>:role/[path/]<name>`.
    pub fn parse(raw: &str) -> Result<Self, OidcError> {
        let bad = || OidcError::Invalid(format!("not an IAM role ARN: {raw}"));
        let mut parts = raw.splitn(6, ':');
        let (Some("arn"), Some(partition), Some("iam"), Some(""), Some(account), Some(resource)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(bad());
        };
        if !matches!(partition, "aws" | "aws-cn" | "aws-us-gov")
            || account.len() != 12
            || !account.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(bad());
        }
        // IAM's own rules: the path is `/` or `/<printable ASCII>/`, at most
        // 512 characters with no empty segment; the name is 1-64 of
        // `[A-Za-z0-9+=,.@_-]`. STS refuses anything else, so a grant name
        // must never be reserved for it.
        let rest = resource.strip_prefix("role/").ok_or_else(bad)?;
        let (path, name) = match rest.rsplit_once('/') {
            None => ("/".to_owned(), rest),
            Some((dirs, name)) => (format!("/{dirs}/"), name),
        };
        let name_ok = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b));
        let path_ok = path.len() <= 512
            && !path.contains("//")
            && path.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !name_ok || !path_ok {
            return Err(bad());
        }
        Ok(Self {
            partition: partition.to_owned(),
            account: account.to_owned(),
            name: name.to_owned(),
            path,
        })
    }
}

/// The trust policy that lets latch's tokens for one grant assume `role`.
/// The provider ARN pins `iss`; the conditions pin `aud` and `sub`.
#[must_use]
pub fn aws_trust_policy(issuer: &str, role: &RoleArn, audience: &str, subject: &str) -> Value {
    let host_path = issuer.strip_prefix("https://").unwrap_or(issuer);
    let provider = format!(
        "arn:{}:iam::{}:oidc-provider/{host_path}",
        role.partition, role.account
    );
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Federated": provider },
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    format!("{host_path}:aud"): audience,
                    format!("{host_path}:sub"): subject,
                }
            }
        }]
    })
}

/// The inline policy AWS attaches for "Revoke active sessions": it denies
/// every session of the role issued before `now`, whoever holds it.
#[must_use]
pub fn aws_revoke_sessions_policy(now_unix: u64) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": ["*"],
            "Resource": ["*"],
            "Condition": {
                "DateLessThan": { "aws:TokenIssueTime": rfc3339(now_unix) }
            }
        }]
    })
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a unix time in seconds.
fn rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = "arn:aws:iam::123456789012:role/team/latch-s3-reports";

    #[test]
    fn role_arns_parse_strictly() {
        let role = RoleArn::parse(ROLE).unwrap();
        assert_eq!(role.account, "123456789012");
        assert_eq!(role.name, "latch-s3-reports");
        assert_eq!(role.path, "/team/");
        let plain = RoleArn::parse("arn:aws-us-gov:iam::123456789012:role/r").unwrap();
        assert_eq!(plain.path, "/");
        for bad in [
            "",
            "arn:aws:iam::12345678901:role/r",
            "arn:aws:iam::123456789012:user/r",
            "arn:aws:iam::123456789012:role/",
            "arn:aws:iam:eu-west-2:123456789012:role/r",
            "arn:aws:sts::123456789012:role/r",
            "arn:evil:iam::123456789012:role/r",
            "arn:aws:iam::123456789012:role/a//b",
            "arn:aws:iam::123456789012:role/r\"x",
            "arn:aws:iam::123456789012:role/r x",
            "arn:aws:iam::123456789012:role//r",
            "arn:aws:iam::123456789012:role/a/",
            "arn:aws:iam::123456789012:role/a b/r",
        ] {
            assert!(RoleArn::parse(bad).is_err(), "{bad}");
        }
        let long_path = format!("arn:aws:iam::123456789012:role/{}/r", "p".repeat(511));
        assert!(RoleArn::parse(&long_path).is_err(), "a 513 character path");
        let longest = format!("arn:aws:iam::123456789012:role/{}/r", "p".repeat(510));
        assert_eq!(RoleArn::parse(&longest).unwrap().path.len(), 512);
        let long_name = format!("arn:aws:iam::123456789012:role/{}", "n".repeat(65));
        assert!(RoleArn::parse(&long_name).is_err(), "a 65 character name");
        // IAM allows any printable ASCII in the path and long path segments.
        let odd = RoleArn::parse("arn:aws:iam::123456789012:role/team!x/r").unwrap();
        assert_eq!((odd.path.as_str(), odd.name.as_str()), ("/team!x/", "r"));
        let wide = format!("arn:aws:iam::123456789012:role/{}/r", "s".repeat(65));
        assert!(RoleArn::parse(&wide).is_ok());
    }

    #[test]
    fn the_trust_policy_pins_issuer_audience_and_subject() {
        let role = RoleArn::parse(ROLE).unwrap();
        let p = aws_trust_policy(
            "https://issuer.example.com/latch",
            &role,
            "sts.amazonaws.com",
            "latch:laptop-1:grant:s3-reports",
        );
        let st = &p["Statement"][0];
        assert_eq!(
            st["Principal"]["Federated"],
            "arn:aws:iam::123456789012:oidc-provider/issuer.example.com/latch"
        );
        assert_eq!(st["Action"], "sts:AssumeRoleWithWebIdentity");
        let eq = &st["Condition"]["StringEquals"];
        assert_eq!(eq["issuer.example.com/latch:aud"], "sts.amazonaws.com");
        assert_eq!(
            eq["issuer.example.com/latch:sub"],
            "latch:laptop-1:grant:s3-reports"
        );
        assert_eq!(eq.as_object().unwrap().len(), 2);
    }

    #[test]
    fn the_revoke_policy_denies_sessions_issued_before_now() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        let p = aws_revoke_sessions_policy(1_798_761_599);
        let st = &p["Statement"][0];
        assert_eq!(st["Effect"], "Deny");
        assert_eq!(
            st["Condition"]["DateLessThan"]["aws:TokenIssueTime"],
            "2026-12-31T23:59:59Z"
        );
    }
}
